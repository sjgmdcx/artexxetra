package detect

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Injection probing is one source trying altered values on one parameter until
// something gets through (ATT&CK T1190). Each value is decoded before it is
// looked at, and the rule counts how many different ones were sent, so that the
// same attack written another way counts again. One odd value is not enough.
//
// Only the address of a request is in a web log, so values sent in a body are
// not seen. The patterns are the common shapes, not every one.
const (
	injection = "injection-probing"
	// Across every parameter, this many times the limit for one also counts.
	injectionSpread = 3
	decodeTimes     = 3
	maxExample      = 100
)

func injectionRules() []Rule {
	return []Rule{{ID: injection, Name: "Injection probing", Kind: injection, Enabled: true, Severity: "high", Technique: "T1190",
		Next:  "Check the answers on the Succeeded list, and the application's errors at those times.",
		Match: Match{Log: "web"}, Per: "source", Count: "events", Window: 3600, Threshold: 3}}
}

// Shapes of text that belongs to code, not to a value. They are matched after
// decoding, in lower case, with comments turned into spaces.
var injected = []*regexp.Regexp{
	// SQL
	regexp.MustCompile(`\bunion\s+(?:all\s+)?select\b`),
	regexp.MustCompile(`(?:['"\x60)]|\d)\s*\b(?:or|and|xor)\b\s*\(?\s*(?:\d+|'[^']*'|"[^"]*")\s*(?:=|<|>|\blike\b)`),
	regexp.MustCompile(`(?:['"\x60)]|\d)\s*(?:\bor\b|\band\b|\|\||&&)\s*(?:true|false|\(\s*select\b)`),
	regexp.MustCompile(`\b(?:sleep|benchmark|pg_sleep|extractvalue|updatexml|load_file)\s*\(\s*[\d('"]`),
	regexp.MustCompile(`\bwaitfor\s+delay\b|\binformation_schema\b|\bxp_cmdshell\b|\bpg_catalog\b`),
	regexp.MustCompile(`(?:['")]|\d)\s*;\s*(?:drop|insert|update|delete|select|declare|exec)\s`),
	regexp.MustCompile(`(?:['"\x60)]|\d)\s*(?:order|group)\s+by\s+\d`),
	regexp.MustCompile(`(?:['"]\)*|\d\)+)\s*(?:--(?:\s|$|-)|#\s*$)`),
	// A value that is only a number and a stray quote or bracket.
	regexp.MustCompile(`^\d{1,10}['"\x60\\]+\)*$`),
	// Script and HTML
	regexp.MustCompile(`<\s*(?:script|svg|img|iframe|body|object)\b[^>]*(?:\bon\w+\s*=|>|src\s*=)`),
	regexp.MustCompile(`["']\s*>\s*<|\bjavascript:\s*\w|<[^>]+\bon(?:error|load|focus|mouseover|click)\s*=`),
	// Paths to files
	regexp.MustCompile(`(?:\.\.[\\/]){2,}|\.\.[\\/].*(?:etc[\\/]passwd|win\.ini)|/etc/(?:passwd|shadow)\b|\bphp://|\bfile://`),
	// Templates
	regexp.MustCompile(`(?:\{\{|\$\{|<%=?|#\{)\s*\d+\s*\*\s*\d+|\$\{jndi:|\{\{.*(?:__class__|constructor)`),
	// Commands
	regexp.MustCompile(`(?:;|\||&&|\$\(|\x60)\s*(?:cat|id|whoami|uname|ping|curl|wget|nc|bash|sh|sleep|nslookup)\b(?:\s*$|\s+[-/\d$]|\)|\x60)`),
}

var (
	comment = regexp.MustCompile(`/\*!?\d*|\*/`)
	spaces  = regexp.MustCompile(`\s+`)
)

// decode undoes the layers a value may be wrapped in to get past a filter.
func decode(value string) string {
	for range decodeTimes {
		next, err := url.QueryUnescape(value)
		if err != nil {
			// One bad escape must not hide the rest.
			next = strings.NewReplacer("%20", " ", "%27", "'", "%22", `"`, "%3C", "<", "%3c", "<", "%3E", ">", "%3e", ">", "%2F", "/", "%2f", "/").Replace(value)
		}
		if next == value {
			break
		}
		value = next
	}
	value = strings.ToLower(html.UnescapeString(value))
	value = comment.ReplaceAllString(value, " ")
	return strings.TrimSpace(spaces.ReplaceAllString(value, " "))
}

func looksInjected(decoded string) bool {
	return slices.ContainsFunc(injected, func(p *regexp.Regexp) bool { return p.MatchString(decoded) })
}

// probe is one altered value sent to one place.
type probe struct{ at, sent, decoded string }

// probes returns the altered values in one request.
func probes(e store.Record) []probe {
	var found []probe
	if e.Query != "" {
		for _, param := range strings.Split(e.Query, "&") {
			name, value, ok := strings.Cut(param, "=")
			if !ok {
				name, value = "", param
			}
			if d := decode(value); looksInjected(d) {
				found = append(found, probe{e.Path + " " + name, value, d})
			}
		}
	}
	// A path can carry a value too. The plus is not a space there.
	if d := decode(strings.ReplaceAll(e.Path, "+", "%2B")); e.Path != "" && looksInjected(d) {
		found = append(found, probe{"(path)", e.Path, d})
	}
	return found
}

func injectionEpisodes(r Rule, events []store.Record) ([]episode, int) {
	window := time.Duration(r.Window) * time.Second
	places := []string{}
	byPlace := map[string]bool{}
	all := make([][]probe, len(events))
	for i, e := range events {
		all[i] = probes(e)
		for _, p := range all[i] {
			if !byPlace[p.at] {
				byPlace[p.at] = true
				places = append(places, p.at)
			}
		}
	}
	// Each parameter on its own, then all of them together at a higher limit.
	var episodes []episode
	peak := 0
	for _, place := range places {
		found, most := slide(events, window, r.Threshold, func(i int, _ store.Record) []any {
			var keys []any
			for _, p := range all[i] {
				if p.at == place {
					keys = append(keys, p.sent)
				}
			}
			return keys
		})
		episodes, peak = append(episodes, found...), max(peak, most)
	}
	found, _ := slide(events, window, r.Threshold*injectionSpread, func(i int, _ store.Record) []any {
		var keys []any
		for _, p := range all[i] {
			keys = append(keys, p.at+" "+p.sent)
		}
		return keys
	})
	episodes = merge(append(episodes, found...))
	for i := range episodes {
		describeProbes(&episodes[i])
	}
	return episodes, peak
}

// merge joins the stretches that share some time.
func merge(episodes []episode) []episode {
	slices.SortStableFunc(episodes, func(a, b episode) int { return a.first.Compare(b.first) })
	var out []episode
	for _, e := range episodes {
		n := len(out)
		if n == 0 || e.first.After(out[n-1].last) {
			out = append(out, e)
			continue
		}
		last := &out[n-1]
		have := map[int64]bool{}
		for _, r := range last.events {
			have[r.ID] = true
		}
		for _, r := range e.events {
			if !have[r.ID] {
				last.events = append(last.events, r)
			}
		}
		if e.last.After(last.last) {
			last.last = e.last
		}
		last.triggered = earliest(last.triggered, e.triggered)
		last.count = max(last.count, e.count)
	}
	return out
}

func describeProbes(found *episode) {
	seen := map[string]bool{}
	found.examples, found.found = []string{}, []string{}
	for _, e := range found.events {
		for _, p := range probes(e) {
			text := p.at + " = " + p.decoded
			if len(text) > maxExample {
				text = strings.ToValidUTF8(text[:maxExample], "")
			}
			if len(found.examples) < maxSamples && !seen[text] {
				seen[text] = true
				found.examples = append(found.examples, text)
			}
			// An answer that worked is the one to look at first.
			if ok := "answered " + text; e.Status >= 200 && e.Status < 300 && len(found.found) < maxSamples && !seen[ok] {
				seen[ok] = true
				found.found = append(found.found, text)
			}
		}
	}
}

func init() {
	kinds[injection] = kind{
		episodes: injectionEpisodes,
		relevant: func(e store.Record) bool { return len(probes(e)) > 0 },
		counted:  "altered values",
		foundAs:  "Succeeded",
		keepQuery: func(q string) string {
			var keep []string
			for i, param := range strings.Split(q, "&") {
				if _, value, ok := strings.Cut(param, "="); ok && looksInjected(decode(value)) {
					keep = append(keep, param)
				} else if ok {
					name, _, _ := strings.Cut(param, "=")
					keep = append(keep, fmt.Sprintf("%s=%d", name, i))
				}
			}
			return strings.Join(keep, "&")
		},
	}
	practices[injection] = func(p *practiceSet) {
		for i, q := range []string{"id=7%27", "id=7+AND+1%3D1", "id=7%27+UNION+SELECT+null--", "id=7%252527%2520OR%2520sleep%25285%2529"} {
			p.web(true, time.Duration(i)*5*time.Second, "203.0.113.50", "GET", "/product", q, 500)
		}
		for v, q := range []string{"name=O%27Brien", "q=rock+%27n%27+roll", "q=cats+and+dogs", "q=select+a+union+rep", "q=5%27+10%22+tall",
			"name=D%27Angelo&city=Coeur+d%27Alene", "q=how+to+cat+a+file", "next=%2Faccount%2Forders", "q=a%3Cb+and+c%3Ed", "q=drop+leaf+table"} {
			for i := range 4 {
				p.web(false, time.Duration(v*60+i)*time.Second, fmt.Sprintf("198.51.100.%d", v+1), "GET", "/search", q, 200)
			}
		}
	}
}
