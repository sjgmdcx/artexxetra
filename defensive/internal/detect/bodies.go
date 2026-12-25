package detect

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Learning what a JSON API accepts means sending one address its request with a
// field left out, added or given another type, and reading the refusals (ATT&CK
// T1595.002). A web log has no bodies, so the refusals are what show. The limit
// comes from reading ARTEX's tool, not from a lab run.
const (
	bodyProbing = "body-probing"
	// Where the log says how long each body was, a client sending one broken
	// request over and over is told apart by this many different lengths.
	bodyShapes = 4
)

// refusedBody is a request whose body the server would not take.
func refusedBody(e store.Record) bool {
	return (e.Status == 400 || e.Status == 422) && (e.Method == "POST" || e.Method == "PUT" || e.Method == "PATCH")
}

func bodyRules() []Rule {
	return []Rule{{ID: bodyProbing, Name: "Probing what an API accepts", Kind: bodyProbing, Enabled: true, Severity: "low", Technique: "T1595.002",
		Next:  "Check that the address ignores fields it does not expect, and that its errors do not list what it wants.",
		Match: Match{Log: string(event.KindWeb)}, Per: "source", Count: "events", Window: 300, Threshold: 12}}
}

func bodyEpisodes(r Rule, events []store.Record) ([]episode, int) {
	byAddress := map[string][]store.Record{}
	var addresses []string
	for _, e := range events {
		if !refusedBody(e) {
			continue
		}
		at := e.Method + " " + e.Path
		if byAddress[at] == nil {
			addresses = append(addresses, at)
		}
		byAddress[at] = append(byAddress[at], e)
	}
	var episodes []episode
	peak := 0
	for _, at := range addresses {
		found, most := slide(byAddress[at], time.Duration(r.Window)*time.Second, r.Threshold, func(i int, _ store.Record) []any { return []any{i} })
		peak = max(peak, most)
		for _, ep := range found {
			lengths := []string{}
			for _, e := range ep.events {
				if e.ContentLength != "" && !slices.Contains(lengths, e.ContentLength) {
					lengths = append(lengths, e.ContentLength)
				}
			}
			if len(lengths) > 0 && len(lengths) < bodyShapes {
				continue
			}
			ep.examples, ep.found = []string{strings.TrimSpace(at)}, []string{}
			episodes = append(episodes, ep)
		}
	}
	return merge(episodes), peak
}

func init() {
	kinds[bodyProbing] = kind{episodes: bodyEpisodes, relevant: refusedBody, counted: "request bodies refused at one address"}
	practices[bodyProbing] = func(p *practiceSet) {
		add := func(hostile bool, at time.Duration, source, path, length string, status int) {
			p.web(hostile, at, source, "POST", path, "", status)
			p.events[len(p.events)-1].ContentLength = length
		}
		for i := range 20 {
			add(true, time.Duration(i)*time.Second, "203.0.113.64", "/api/users", fmt.Sprint(40+i), 422)
		}
		// A broken client sending the same thing again, and people mistyping forms.
		for i := range 30 {
			add(false, time.Duration(i)*2*time.Second, "198.51.100.7", "/api/sync", "118", 400)
		}
		for v := range 8 {
			for i := range 3 {
				add(false, time.Duration(v*30+i*10)*time.Second, fmt.Sprintf("198.51.100.%d", v+20), "/api/users", fmt.Sprint(60+i), 422)
			}
		}
	}
}
