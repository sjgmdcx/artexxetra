// Package patch ranks what to fix first: whether a patch is public, whether the
// flaw is already being used, and whether an outsider can reach the program.
// Once a patch is out, the flaw can be worked back from it, so the time left is
// short.
//
// The flaws come from OSV (https://osv.dev), and those being exploited from
// CISA's Known Exploited Vulnerabilities list.
package patch

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	osvURL    = "https://api.osv.dev/v1/"
	kevURL    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	batch     = 500
	maxVulns  = 3000 // whose details are read
	maxAnswer = 32 << 20
)

// Package is one installed package, by the name its distribution builds it from.
type Package struct{ Name, Version string }

var (
	// From apk list --installed: nginx-mod-1.2-r0 x86_64 {nginx} (BSD) [installed]
	apkLine = regexp.MustCompile(`^(\S+?)-([0-9][^-\s]*-r[0-9]+) \S+ \{([^}]+)\}`)
	named   = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9@._+/-]*$`)
)

// Installed reads a list of packages: the output of "apk list --installed", or
// lines of a name and a version, as from
// dpkg-query -W -f='${source:Package} ${source:Version}\n'.
func Installed(r io.Reader) ([]Package, error) {
	var out []Package
	seen := map[Package]bool{}
	lines := bufio.NewScanner(r)
	for n := 1; lines.Scan(); n++ {
		line := strings.TrimSpace(lines.Text())
		if line == "" || strings.HasPrefix(line, "WARNING") {
			continue
		}
		var p Package
		if m := apkLine.FindStringSubmatch(line); m != nil {
			p = Package{m[3], m[2]}
		} else if fields := strings.Fields(line); len(fields) == 2 && named.MatchString(fields[0]) {
			p = Package{fields[0], fields[1]}
		} else {
			return nil, fmt.Errorf("line %d is not a package and a version", n)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("the list holds no packages")
	}
	return out, nil
}

// Item is one package to patch, with the reason for its place.
type Item struct {
	Package
	Rank  int    // 1 is the most urgent
	CVE   string // the flaw that sets the rank
	Fixed string // the version that fixes it, or "" when there is no patch
	Flaws int
	Why   string // one line
}

// Source is where flaws are looked up.
type Source struct {
	HTTP *http.Client
}

// NewSource returns the public sources.
func NewSource() *Source { return &Source{&http.Client{Timeout: time.Minute}} }

type vuln struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Upstream []string `json:"upstream"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

var cveID = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]{4,}`)

func (v vuln) cves() []string {
	var out []string
	for _, id := range append([]string{v.ID}, append(v.Aliases, v.Upstream...)...) {
		if cve := cveID.FindString(id); cve != "" && !slices.Contains(out, cve) {
			out = append(out, cve)
		}
	}
	return out
}

func (v vuln) fixed(name, ecosystem string) string {
	for _, a := range v.Affected {
		if a.Package.Name != name || !strings.HasPrefix(a.Package.Ecosystem, ecosystem) {
			continue
		}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					return e.Fixed
				}
			}
		}
	}
	return ""
}

// rank places a flaw, and says why.
func rank(exploited, patched, reachable bool) (int, string) {
	switch {
	case exploited && reachable:
		return 1, "being exploited now, and reachable from outside"
	case patched && reachable:
		return 2, "patch is public, and reachable from outside"
	case exploited:
		return 3, "being exploited now, though not reachable from outside"
	case patched:
		return 4, "patch is public, not reachable from outside"
	case reachable:
		return 5, "reachable from outside, with no patch yet: limit who can reach it"
	}
	return 6, "no patch yet, not reachable from outside"
}

// Rank looks up the installed versions and returns the packages with known
// flaws, the most urgent first. reachable names those an outsider can reach.
func (s *Source) Rank(ctx context.Context, ecosystem string, installed []Package, reachable []string) (items []Item, warnings []string, err error) {
	var exploited struct {
		Vulnerabilities []struct {
			CVE string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	kev := map[string]bool{}
	if err := s.call(ctx, kevURL, nil, &exploited); err != nil {
		warnings = append(warnings, "The list of exploited flaws could not be read, so none are marked as exploited: "+err.Error())
	}
	for _, v := range exploited.Vulnerabilities {
		kev[v.CVE] = true
	}

	flaws, err := s.query(ctx, ecosystem, installed)
	if err != nil {
		return nil, warnings, err
	}
	known := map[string]vuln{}
	left := 0
	for i, p := range installed {
		var item *Item
		for _, id := range flaws[i] {
			v, ok := known[id]
			if !ok {
				if len(known) == maxVulns {
					left++
					continue
				}
				if err := s.call(ctx, osvURL+"vulns/"+url.PathEscape(id), nil, &v); err != nil {
					return nil, warnings, fmt.Errorf("read %s: %w", id, err)
				}
				known[id] = v
			}
			cves := v.cves()
			used := slices.IndexFunc(cves, func(c string) bool { return kev[c] })
			name := id
			if used >= 0 {
				name = cves[used]
			} else if len(cves) > 0 {
				name = cves[0]
			}
			fixed := v.fixed(p.Name, ecosystem)
			place, why := rank(used >= 0, fixed != "", slices.Contains(reachable, p.Name))
			if item == nil {
				item = &Item{Package: p, Rank: 7}
			}
			item.Flaws++
			if place < item.Rank {
				item.Rank, item.CVE, item.Fixed, item.Why = place, name, fixed, why
			}
		}
		if item != nil {
			items = append(items, *item)
		}
	}
	if left > 0 {
		warnings = append(warnings, fmt.Sprintf("Only %d flaws were read. %d were left out, so update this machine and run it again.", maxVulns, left))
	}
	slices.SortFunc(items, func(a, b Item) int {
		return cmp.Or(cmp.Compare(a.Rank, b.Rank), cmp.Compare(b.Flaws, a.Flaws), cmp.Compare(a.Name, b.Name))
	})
	return items, warnings, nil
}

// query returns the ids of the flaws in each package, in the order given.
func (s *Source) query(ctx context.Context, ecosystem string, installed []Package) ([][]string, error) {
	type pkg struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	}
	type question struct {
		Package pkg    `json:"package"`
		Version string `json:"version"`
		Page    string `json:"page_token,omitempty"`
		index   int
	}
	var ask []question
	for i, p := range installed {
		ask = append(ask, question{Package: pkg{p.Name, ecosystem}, Version: p.Version, index: i})
	}
	out := make([][]string, len(installed))
	for rounds := 0; len(ask) > 0; rounds++ {
		if rounds > 100 {
			return nil, errors.New("OSV kept answering with more pages")
		}
		now := ask[:min(batch, len(ask))]
		ask = ask[len(now):]
		var answer struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
				Next string `json:"next_page_token"`
			} `json:"results"`
		}
		if err := s.call(ctx, osvURL+"querybatch", map[string]any{"queries": now}, &answer); err != nil {
			return nil, fmt.Errorf("ask OSV: %w", err)
		}
		if len(answer.Results) != len(now) {
			return nil, errors.New("OSV did not answer every question")
		}
		for i, r := range answer.Results {
			for _, v := range r.Vulns {
				out[now[i].index] = append(out[now[i].index], v.ID)
			}
			if r.Next != "" {
				again := now[i]
				again.Page = r.Next
				ask = append(ask, again)
			}
		}
	}
	return out, nil
}

// call reads one JSON answer, posting body when there is one.
func (s *Source) call(ctx context.Context, address string, body, into any) error {
	method, send := http.MethodGet, io.Reader(nil)
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		method, send = http.MethodPost, bytes.NewReader(raw)
	}
	r, err := http.NewRequestWithContext(ctx, method, address, send)
	if err != nil {
		return err
	}
	response, err := s.HTTP.Do(r)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", r.URL.Host, response.Status)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxAnswer)).Decode(into); err != nil {
		return fmt.Errorf("%s did not answer in the expected form", r.URL.Host)
	}
	return nil
}
