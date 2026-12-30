package detect

import (
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A quick check for SQL injection sends one parameter its normal value with a
// stray quote, then with the quote balanced, or with a double quote instead
// (ATT&CK T1190). None of those values looks like code, so injection probing
// stays quiet. What gives the check away is the same value coming back with
// different endings. A number can be checked with sums instead of quotes: the
// number, then the number with a dash, then with a dash and a zero.
//
// The endings come from reading ARTEX's check. The limit has not been tuned on a
// lab run.
const quoteProbing = "quote-probing"

// Longest first, so that two quotes are not read as one.
var quoteEndings = []string{`'||'`, `' '`, `'+'`, `''`, `""`, `-0`, `'`, `"`, `-`}

func quoteRules() []Rule {
	return []Rule{{ID: quoteProbing, Name: "Quote checks on a parameter", Kind: quoteProbing, Enabled: true, Severity: "medium", Technique: "T1190",
		Next:  "Check how the application builds its query from that parameter, and its errors at those times.",
		Match: Match{Log: "web"}, Per: "source", Count: "events", Window: 600, Threshold: 2}}
}

// quoted is one value with one of the endings, such as 7'.
type quoted struct{ at, base, ending string }

func quotedValues(e store.Record) []quoted {
	var found []quoted
	for _, param := range strings.Split(e.Query, "&") {
		name, raw, ok := strings.Cut(param, "=")
		if !ok {
			continue
		}
		// Decoded once: a second time would turn a plus sign into a space.
		value, err := url.QueryUnescape(raw)
		if err != nil {
			continue
		}
		for _, ending := range quoteEndings {
			base, ok := strings.CutSuffix(value, ending)
			if ok && base != "" && !strings.HasSuffix(base, "'") && !strings.HasSuffix(base, `"`) {
				found = append(found, quoted{e.Path + " " + name, base, ending})
				break
			}
		}
	}
	return found
}

func isNumber(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// bareSent reports whether the value with no ending was sent to the parameter
// in the stretch, which is how a sum check starts.
func bareSent(events []store.Record, from, to time.Time, at, base string) bool {
	for _, e := range events {
		if e.Time.Before(from) || e.Time.After(to) {
			continue
		}
		for _, param := range strings.Split(e.Query, "&") {
			name, raw, ok := strings.Cut(param, "=")
			if !ok || e.Path+" "+name != at {
				continue
			}
			if value, err := url.QueryUnescape(raw); err == nil && value == base {
				return true
			}
		}
	}
	return false
}

func quoteEpisodes(r Rule, events []store.Record) ([]episode, int) {
	type target struct{ at, base string }
	var targets []target
	byTarget := map[target]bool{}
	for _, e := range events {
		for _, q := range quotedValues(e) {
			if t := (target{q.at, q.base}); !byTarget[t] {
				byTarget[t] = true
				targets = append(targets, t)
			}
		}
	}
	var episodes []episode
	peak := 0
	for _, t := range targets {
		endings := func(e store.Record) []any {
			var keys []any
			for _, q := range quotedValues(e) {
				if q.at == t.at && q.base == t.base {
					keys = append(keys, q.ending)
				}
			}
			return keys
		}
		found, most := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(_ int, e store.Record) []any { return endings(e) })
		peak = max(peak, most)
		for _, ep := range found {
			// Without a lone quote it is more likely a date or a range being typed.
			// A number is also judged by its sums: the number sent first, then the
			// same number with a dash, then with a dash and a zero (7, 7-, 7-0).
			// The database reads 7-0 as 7, so a page that answers both the same
			// way has been tested.
			var sent []string
			endingSeen := map[string]bool{}
			for _, e := range ep.events {
				for _, key := range endings(e) {
					endingSeen[key.(string)] = true
					if text := t.at + " = " + t.base + key.(string); !slices.Contains(sent, text) {
						sent = append(sent, text)
					}
				}
			}
			lone := endingSeen["'"] || endingSeen[`"`]
			sum := isNumber(t.base) && endingSeen["-"] && endingSeen["-0"] && bareSent(events, ep.first.Add(-time.Duration(r.Window)*time.Second), ep.last, t.at, t.base)
			if !lone && !sum {
				continue
			}
			ep.examples = sent[:min(len(sent), maxSamples)]
			ep.found = []string{}
			episodes = append(episodes, ep)
		}
	}
	return merge(episodes), peak
}

func init() {
	kinds[quoteProbing] = kind{
		episodes: quoteEpisodes,
		relevant: func(e store.Record) bool { return len(quotedValues(e)) > 0 },
		counted:  "endings on one value",
		keepQuery: func(q string) string {
			var keep []string
			for _, param := range strings.Split(q, "&") {
				if len(quotedValues(store.Record{Query: param})) > 0 {
					keep = append(keep, param)
				}
			}
			return strings.Join(keep, "&")
		},
	}
	practices[quoteProbing] = func(p *practiceSet) {
		for i, q := range []string{"id=7", "id=7%27", "id=7%27%27", "id=7%22"} {
			p.web(true, time.Duration(i)*2*time.Second, "203.0.113.52", "GET", "/product", q, 500)
		}
		// Sums: the number, then with a dash, then with a dash and a zero.
		for i, q := range []string{"id=7", "id=7-", "id=7-0"} {
			p.web(true, time.Duration(i)*3*time.Second, "203.0.113.53", "GET", "/product", q, 500)
		}
		for v, q := range []string{"size=12%27", "name=O%27", "from=2026-12-", "from=2026-12-0", "q=the+80%27s", "height=5%27+10%22"} {
			p.web(false, time.Duration(v)*time.Minute, "198.51.100.3", "GET", "/search", q, 200)
		}
	}
}
