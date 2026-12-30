package detect

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A timed check sends one parameter a value that makes the database wait, then
// a value that makes it wait twice as long, with a normal answer in between.
// The waits double each time, so the answers come back as 1 s, 2 s, 4 s and so
// on, and the normal answers come back fast (ATT&CK T1190). The rule needs the
// response time, which only the JSON web log carries (elapsedMs).
//
// The thresholds are guesses from how ARTEX's check is written, not from a lab run.
const (
	delayProbing = "delay-probing"
	// An answer this slow waited. Answers this fast did not.
	delaySlowMs = 800
	delayFastMs = 200
	// Each wait must be at least this many times the one before it.
	delayRatio = 1.7
)

func delayRules() []Rule {
	return []Rule{{ID: delayProbing, Name: "Timed injection checks", Kind: delayProbing, Enabled: true, Severity: "high", Technique: "T1190",
		Next:  "Check the database's slow queries at those times, and which parameter the waits came from.",
		Match: Match{Log: "web"}, Per: "source", Count: "events", Window: 600, Threshold: 3}}
}

// paramPlaces returns "path name" for each parameter of a request.
func paramPlaces(e store.Record) []string {
	var places []string
	for _, param := range strings.Split(e.Query, "&") {
		if name, _, ok := strings.Cut(param, "="); ok {
			places = append(places, e.Path+" "+name)
		}
	}
	return places
}

func delayEpisodes(r Rule, events []store.Record) ([]episode, int) {
	var places []string
	seen := map[string]bool{}
	for _, e := range events {
		if e.Elapsed <= 0 {
			continue
		}
		for _, p := range paramPlaces(e) {
			if !seen[p] {
				seen[p] = true
				places = append(places, p)
			}
		}
	}
	var episodes []episode
	peak := 0
	for _, place := range places {
		var chain []store.Record // the waits, each about twice the one before
		var lastWait int64
		fast := false
		open := -1 // the episode the chain is in
		for _, e := range events {
			if e.Elapsed <= 0 || !slices.Contains(paramPlaces(e), place) {
				continue
			}
			switch {
			case e.Elapsed >= delaySlowMs:
				if len(chain) > 0 && fast && float64(e.Elapsed) >= delayRatio*float64(lastWait) {
					chain = append(chain, e)
				} else {
					chain, open = []store.Record{e}, -1
				}
				lastWait, fast = e.Elapsed, false
			case e.Elapsed <= delayFastMs:
				fast = true
			}
			peak = max(peak, len(chain))
			if len(chain) < r.Threshold {
				continue
			}
			if open < 0 {
				episodes = append(episodes, episode{first: chain[0].Time, triggered: e.Time})
				open = len(episodes) - 1
			}
			ep := &episodes[open]
			ep.last, ep.count = chain[len(chain)-1].Time, len(chain)
			ep.events = append([]store.Record(nil), chain...)
			ep.examples, ep.found = []string{}, []string{}
			for _, w := range chain {
				ep.examples = append(ep.examples, fmt.Sprintf("%s answered in %d ms", place, w.Elapsed))
			}
		}
	}
	return episodes, peak
}

func init() {
	kinds[delayProbing] = kind{
		episodes: delayEpisodes,
		relevant: func(e store.Record) bool { return e.Elapsed > 0 && e.Query != "" },
		counted:  "slow answers in a row",
		keepQuery: func(q string) string {
			var keep []string
			for _, param := range strings.Split(q, "&") {
				if _, raw, ok := strings.Cut(param, "="); ok {
					if _, err := url.QueryUnescape(raw); err == nil {
						keep = append(keep, param)
					}
				}
			}
			return strings.Join(keep, "&")
		},
	}
	practices[delayProbing] = func(p *practiceSet) {
		// Normal answer, then waits of about 1, 2 and 4 seconds, from one address.
		waits := []int64{90, 1100, 95, 2200, 92, 4300}
		for i, ms := range waits {
			q := "id=7"
			if ms > delaySlowMs {
				q = "id=7%20AND%20SLEEP(" + fmt.Sprint(ms/1000) + ")"
			}
			p.add(true, time.Duration(i)*30*time.Second, "203.0.113.70", store.Record{Kind: "web", Method: "GET", Path: "/product", Query: q, Status: 200, Elapsed: ms})
		}
		// A report that is sometimes slow, but not in a doubling run.
		for v, ms := range []int64{120, 950, 1100, 110, 1500, 130} {
			p.add(false, time.Duration(v)*time.Minute, "198.51.100.9", store.Record{Kind: "web", Method: "GET", Path: "/report", Query: "from=2026-01", Status: 200, Elapsed: ms})
		}
	}
}
