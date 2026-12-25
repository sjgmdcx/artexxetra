package detect

import (
	"fmt"
	"slices"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Testing who can reach what means sending one request as its owner, again with
// no sign-in and again as other accounts (ATT&CK T1078, T1190). One address
// then appears as several people on the same record, and some are turned away.
// The limits come from reasoning, not from a lab run.
const replayedAccess = "access-replayed"

func replayRules() []Rule {
	return []Rule{{ID: replayedAccess, Name: "One request tried under several identities", Kind: replayedAccess, Enabled: true, Severity: "high", Technique: "T1078",
		Next:  "Check the answers on the Succeeded list: an account or nobody may have reached what is not theirs.",
		Match: Match{Log: string(event.KindApp)}, Per: "source", Count: "objects", Window: 300, Threshold: 3}}
}

// target is what an application event acted on.
func target(e store.Record) string {
	if e.Object != "" {
		return e.Object
	}
	if e.Path != "" {
		return e.Method + " " + e.Path
	}
	return ""
}

func replayEpisodes(r Rule, events []store.Record) ([]episode, int) {
	window := time.Duration(r.Window) * time.Second
	byTarget := map[string][]store.Record{}
	for _, e := range events {
		// Sign-ins try several accounts by nature, and the password rules read them.
		if t := target(e); t != "" && e.Action != "sign-in" {
			byTarget[t] = append(byTarget[t], e)
		}
	}
	// The events by which a target had been tried by two identities close
	// together, and somebody turned away. No sign-in at all is an identity too.
	// Only what came before counts, so that a saved test stops where the rule fired.
	tried := map[int64]bool{}
	for _, same := range byTarget {
		from := 0
		for to := range same {
			for same[to].Time.Sub(same[from].Time) > window {
				from++
			}
			near := same[from : to+1]
			other := slices.ContainsFunc(near, func(e store.Record) bool { return e.User != near[0].User })
			turnedAway := slices.ContainsFunc(near, func(e store.Record) bool { return e.Result != event.Success })
			if other && turnedAway {
				tried[same[to].ID] = true
			}
		}
	}
	episodes, peak := slide(events, window, r.Threshold, func(_ int, e store.Record) []any {
		if tried[e.ID] {
			return []any{target(e)}
		}
		return nil
	})
	for i := range episodes {
		found := &episodes[i]
		found.examples, found.found = []string{}, []string{}
		for _, e := range found.events {
			t := target(e)
			if !slices.Contains(found.examples, t) && len(found.examples) < maxSamples {
				found.examples = append(found.examples, t)
			}
		}
		for _, t := range found.examples {
			for _, e := range byTarget[t] {
				who := e.User
				if who == "" {
					who = "no sign-in"
				}
				near := !e.Time.Before(found.first.Add(-window)) && !e.Time.After(found.last)
				if text := who + " reached " + t; near && success(e) && len(found.found) < maxSamples && !slices.Contains(found.found, text) {
					found.found = append(found.found, text)
				}
			}
		}
	}
	return episodes, peak
}

func init() {
	kinds[replayedAccess] = kind{
		episodes: replayEpisodes,
		relevant: func(e store.Record) bool { return target(e) != "" },
		counted:  "records tried as more than one identity",
		foundAs:  "Succeeded",
	}
	practices[replayedAccess] = func(p *practiceSet) {
		for i := range 5 {
			at, object := time.Duration(i)*3*time.Second, fmt.Sprintf("order/%d", 40+i*7)
			p.app(true, at, "203.0.113.63", "alice", "read", object, "success")
			p.app(true, at+time.Second, "203.0.113.63", "", "read", object, "denied")
			p.app(true, at+2*time.Second, "203.0.113.63", "mallory", "read", object, "success")
		}
		normalRecordUse(p)
		// An office behind one address, sharing pages and now and then turned away.
		for i := range 20 {
			at := time.Duration(i) * time.Minute
			p.app(false, at, "198.51.100.210", "ann", "read", "report/1", "success")
			p.app(false, at, "198.51.100.210", "ben", "read", "report/1", "success")
			p.app(false, at, "198.51.100.210", "ben", "read", fmt.Sprintf("payroll/%d", i), "denied")
		}
	}
}
