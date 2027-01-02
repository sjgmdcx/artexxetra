// Command fork-watch reports public forks of ARTEX that are active and are new
// or have moved since the last report, with the names of the files that changed.
//
// It reads the GitHub API only. No fork is cloned, downloaded, built or run, and
// no file's contents are read. Names from GitHub are untrusted and are reduced to
// plain characters before they reach the report.
//
// The last report is kept in the report itself, as a comment at its end. The
// script passes that report in on standard input, so nothing else needs storing.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	upstream   = "BaaRai/ARTEX"
	ownFork    = "sjgmdcx/artex" // our fork is unmodified, so it is not reported
	perPage    = 100
	maxPages   = 5  // the newest 500 forks by creation date, at most
	maxListed  = 60 // changes in one report; the rest wait for the next one
	maxFiles   = 20 // file names shown per fork
	stateStart = "<!-- fork-watch-state: "
	stateEnd   = " -->"
)

var (
	repoName = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)
	commitID = regexp.MustCompile(`^[0-9a-f]{40}$`)
	unsafe   = regexp.MustCompile(`[^A-Za-z0-9._/ +()-]+`)
)

type fork struct {
	FullName string    `json:"full_name"`
	Branch   string    `json:"default_branch"`
	PushedAt time.Time `json:"pushed_at"`
	Archived bool      `json:"archived"`
	Disabled bool      `json:"disabled"`
}

type comparison struct {
	AheadBy int `json:"ahead_by"`
	Files   []struct {
		Filename string `json:"filename"`
		Status   string `json:"status"`
	} `json:"files"`
}

// change is a fork whose default branch is new to us, or has moved. old is empty
// for a fork that is new to us.
type change struct {
	name, old, head string
	ahead, total    int
	files           []string
	unread          bool // the comparison could not be read
}

// client reads the GitHub API. The token may be empty, since the data is public.
type client struct {
	base  string
	token string
	http  *http.Client
}

func (c client) get(path string, v any) error {
	req, err := http.NewRequest("GET", c.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "fork-watch/1.0")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 10<<20)).Decode(v)
}

// plain keeps characters that are safe in a Markdown code span.
func plain(s string) string {
	s = unsafe.ReplaceAllString(s, "?")
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// active says whether a fork has been pushed to recently enough to report.
func active(f fork, cutoff time.Time) bool {
	return !f.Archived && !f.Disabled && f.Branch != "" && !f.PushedAt.Before(cutoff) &&
		f.FullName != ownFork && repoName.MatchString(f.FullName)
}

func listForks(c client) ([]fork, error) {
	var all []fork
	for page := 1; page <= maxPages; page++ {
		var batch []fork
		if err := c.get(fmt.Sprintf("/repos/%s/forks?sort=newest&per_page=%d&page=%d", upstream, perPage, page), &batch); err != nil {
			return nil, fmt.Errorf("listing forks: %w", err)
		}
		all = append(all, batch...)
		if len(batch) < perPage {
			break
		}
	}
	return all, nil
}

// compared fills in how far a changed fork has moved and which files it touched.
func (c client) compared(ch change) change {
	var cmp comparison
	if err := c.get(fmt.Sprintf("/repos/%s/compare/%s...%s", ch.name, ch.old, ch.head), &cmp); err != nil {
		ch.unread = true
		return ch
	}
	ch.ahead = cmp.AheadBy
	ch.total = len(cmp.Files)
	for _, f := range cmp.Files {
		if len(ch.files) == maxFiles {
			break
		}
		ch.files = append(ch.files, plain(f.Filename)+" ("+plain(f.Status)+")")
	}
	return ch
}

// result is what one run found. state is what the next run should compare with.
type result struct {
	added, changed []change
	state          map[string]string
	failed         int
}

// scan compares each active fork's default branch with the baseline.
func scan(c client, now time.Time, days int, baseline map[string]string) (result, error) {
	forks, err := listForks(c)
	if err != nil {
		return result{}, err
	}
	cutoff := now.AddDate(0, 0, -days)
	res := result{state: map[string]string{}}
	var pending []change
	attempted := 0
	for _, f := range forks {
		if !active(f, cutoff) {
			continue
		}
		attempted++
		var head struct {
			SHA string `json:"sha"`
		}
		if err := c.get("/repos/"+f.FullName+"/commits/"+url.PathEscape(f.Branch), &head); err != nil || !commitID.MatchString(head.SHA) {
			// Keep what we knew, so that a slow or blocked fork is not reported as new.
			res.failed++
			if old, ok := baseline[f.FullName]; ok {
				res.state[f.FullName] = old
			}
			continue
		}
		old, known := baseline[f.FullName]
		switch {
		case !known:
			pending = append(pending, change{name: f.FullName, head: head.SHA})
		case old != head.SHA:
			pending = append(pending, change{name: f.FullName, old: old, head: head.SHA})
		default:
			res.state[f.FullName] = head.SHA
		}
	}
	if attempted > 0 && res.failed*2 > attempted {
		return res, fmt.Errorf("%d of %d forks could not be read", res.failed, attempted)
	}
	sort.Slice(pending, func(i, j int) bool { return pending[i].name < pending[j].name })
	for i, ch := range pending {
		if i >= maxListed {
			// Not listed, so not recorded either: it comes up again next time.
			if ch.old != "" {
				res.state[ch.name] = ch.old
			}
			continue
		}
		res.state[ch.name] = ch.head
		if ch.old == "" {
			res.added = append(res.added, ch)
		} else {
			res.changed = append(res.changed, c.compared(ch))
		}
	}
	return res, nil
}

// readState returns the last report's record of forks, or nothing if there is none.
func readState(r io.Reader) map[string]string {
	state := map[string]string{}
	data, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		return state
	}
	s := string(data)
	i := strings.Index(s, stateStart)
	if i < 0 {
		return state
	}
	s = s[i+len(stateStart):]
	j := strings.Index(s, stateEnd)
	if j < 0 {
		return state
	}
	var saved map[string]string
	if json.Unmarshal([]byte(s[:j]), &saved) != nil {
		return state
	}
	for name, sha := range saved {
		if repoName.MatchString(name) && commitID.MatchString(sha) {
			state[name] = sha
		}
	}
	return state
}

// render writes the report, or returns "" when nothing is new or changed.
func render(res result) (string, error) {
	if len(res.added) == 0 && len(res.changed) == 0 {
		return "", nil
	}
	var b strings.Builder
	b.WriteString("Public forks of ARTEX that are active, and are new or have moved since the last report. Only names, commit IDs and file names were read. Nothing was cloned, downloaded, built or run.\n\n")
	if len(res.added) > 0 {
		fmt.Fprintf(&b, "## New active forks (%d)\n\n", len(res.added))
		for _, ch := range res.added {
			fmt.Fprintf(&b, "- [%s](https://github.com/%s) at `%s`\n", ch.name, ch.name, ch.head[:12])
		}
		b.WriteString("\n")
	}
	if len(res.changed) > 0 {
		fmt.Fprintf(&b, "## Changed since the last report (%d)\n\n", len(res.changed))
		for _, ch := range res.changed {
			fmt.Fprintf(&b, "### %s\n\n", ch.name)
			if ch.unread {
				fmt.Fprintf(&b, "The comparison could not be read. Look at the [commits](https://github.com/%s/commits) by hand.\n\n", ch.name)
				continue
			}
			fmt.Fprintf(&b, "%d commit(s) ahead, %d file(s) changed. [Compare](https://github.com/%s/compare/%s...%s)\n\n",
				ch.ahead, ch.total, ch.name, ch.old, ch.head)
			for _, f := range ch.files {
				fmt.Fprintf(&b, "- `%s`\n", f)
			}
			if ch.total > len(ch.files) {
				fmt.Fprintf(&b, "- and %d more\n", ch.total-len(ch.files))
			}
			b.WriteString("\n")
		}
	}
	b.WriteString("Read the changes on GitHub. Never run a fork. A new name for the signature pack goes into `defensive/internal/detect/marks.go` by hand, with its source in `defensive/intel/`.\n\n")
	saved, err := json.Marshal(res.state)
	if err != nil {
		return "", err
	}
	fmt.Fprintf(&b, "%s%s%s\n", stateStart, saved, stateEnd)
	return b.String(), nil
}

func main() {
	days := flag.Int("days", 90, "leave out forks not pushed to for longer than this")
	api := flag.String("api", "https://api.github.com", "GitHub API address")
	flag.Parse()

	c := client{base: *api, token: os.Getenv("GH_TOKEN"), http: &http.Client{Timeout: 45 * time.Second}}
	baseline := readState(os.Stdin)
	res, err := scan(c, time.Now(), *days, baseline)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "%d new, %d changed, %d could not be read\n", len(res.added), len(res.changed), res.failed)
	body, err := render(res)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Print(body)
}
