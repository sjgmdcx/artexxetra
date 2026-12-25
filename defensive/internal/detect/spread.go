package detect

import (
	"slices"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// One attack can arrive from many addresses, each doing too little to be noticed
// alone. These rules add up what a whole site received, but only from addresses
// that got nothing but failures, and only what few of them asked for: an attacker
// who splits a list between addresses asks for each entry once, while the bots
// that trouble every website all ask for the same ones.
//
// The limits come from reasoning about ordinary traffic. They have not been
// tuned on real attacks or a lab run.
const (
	spreadPaths = "spread-paths"
	spreadSpray = "spread-spray"

	// An entry that more addresses than this asked for is not part of one split list.
	spreadOwners = 2
	// An address that does this much is left to the rules about one source.
	spreadPathsMost    = 20
	spreadAccountsMost = 5
	// Failed accounts must be at least one in this many of all accounts that
	// tried to sign in, so that the usual failures of a busy site do not count.
	sprayShare = 5
)

func spreadRules() []Rule {
	return []Rule{
		{ID: spreadPaths, Name: "Path sweep from many addresses", Kind: spreadPaths, Enabled: true, Severity: "medium", Technique: "T1090.003",
			Next:  "Check that nothing on the Found list should be private. Blocking single addresses will not stop this, so limit unknown paths at the proxy or web firewall.",
			Match: Match{Log: "web"}, Per: "host", Count: "paths", Window: 6 * 3600, Threshold: 60, Sources: 10},
		{ID: spreadSpray, Name: "Sign-in spray from many addresses", Kind: spreadSpray, Enabled: true, Severity: "high", Technique: "T1110.003",
			Next:  "Require a second factor or a challenge for sign-ins, and check whether any of these accounts then signed in.",
			Match: Match{Log: "app", Action: "sign-in"}, Per: "host", Count: "accounts", Window: 3600, Threshold: 30, Sources: 10},
	}
}

func init() {
	kinds[spreadPaths] = kind{
		episodes: spreadPathEpisodes,
		relevant: func(e store.Record) bool { return e.Status == 404 || e.Status == 410 },
		query: func(q *store.Records) {
			q.Exists, q.MissingOnly = true, true
		},
		counted: "paths that don't exist, asked by only one or two addresses",
		foundAs: "Found",
	}
	kinds[spreadSpray] = kind{
		episodes: sprayEpisodes,
		relevant: func(e store.Record) bool { return e.Result == "failure" },
		counted:  "accounts that failed to sign in",
	}
}

// attempt is one thing an address tried.
type attempt struct {
	event  store.Record
	asked  string // what it tried, whatever came of it
	failed string // what it tried and did not get, or empty
	among  string // counted for the share of failures, or empty
}

func spreadPathEpisodes(r Rule, events []store.Record) ([]episode, int) {
	// Judged one address at a time, as a link from a page it was given excuses a
	// missing path.
	bySource := map[any][]store.Request{}
	place := map[any][]int{}
	for i, e := range events {
		source := store.ActorPrefix(e.Source)
		if e.Path == "" || e.Status == 429 {
			continue
		}
		bySource[source] = append(bySource[source], store.Request{Time: e.Time, Path: e.Path, Referer: e.Referer, Status: e.Status,
			Exists: e.Exists || e.Status == 304})
		place[source] = append(place[source], i)
	}
	attempts := make([]attempt, len(events))
	for source, requests := range bySource {
		for k, j := range judge(requests) {
			i := place[source][k]
			attempts[i] = attempt{event: events[i], asked: j.key}
			// One address asks too little to tell a guess from a link on another
			// site, so anything that names where it came from is left out.
			if j.absent && !j.linked && events[i].Referer == "" {
				attempts[i].failed = j.key
			}
		}
	}
	return spread(r, attempts, spreadPathsMost, 1, 0)
}

func sprayEpisodes(r Rule, events []store.Record) ([]episode, int) {
	// Someone who mistypes and then gets in is not part of an attack, and is
	// left out altogether.
	type pair struct {
		source any
		user   string
	}
	got := map[pair]time.Time{} // the last success
	for _, e := range events {
		if e.Result == "success" {
			got[pair{store.ActorPrefix(e.Source), e.User}] = e.Time
		}
	}
	attempts := make([]attempt, len(events))
	for i, e := range events {
		if e.User == "" || e.Result == "failure" && got[pair{store.ActorPrefix(e.Source), e.User}].After(e.Time.Add(-time.Second)) {
			continue
		}
		attempts[i] = attempt{event: e, asked: e.Result + " " + e.User, among: e.User}
		if e.Result == "failure" {
			attempts[i].failed = e.User
		}
	}
	return spread(r, attempts, spreadAccountsMost, 1, sprayShare)
}

// source is what one address did within the window.
type source struct{ asked, failed counts }

// spread finds the stretches in which enough addresses that mostly fail have
// between them failed at enough different things. An address takes part when its
// failures are at least one in share of what it asked (one in one is all of
// it), and fewer than most.
func spread(r Rule, attempts []attempt, most, share, ofAll int) (episodes []episode, peak int) {
	window := time.Duration(r.Window) * time.Second
	sources := map[any]*source{}
	owners := map[string]int{} // how many taking part failed at each thing
	all := counts{}            // everything anyone tried, for ofAll
	rare, taking := 0, 0
	takes := func(s *source) bool {
		return len(s.failed) > 0 && len(s.failed) < most && len(s.failed)*share >= len(s.asked)
	}
	// count adds or removes one address's part in the totals.
	count := func(s *source, by int) {
		if !takes(s) {
			return
		}
		taking += by
		for key := range s.failed {
			before := owners[key]
			after := before + by
			if before >= 1 && before <= spreadOwners {
				rare--
			}
			if after >= 1 && after <= spreadOwners {
				rare++
			}
			if owners[key] = after; after == 0 {
				delete(owners, key)
			}
		}
	}
	change := func(a attempt, by int) *source {
		key := store.ActorPrefix(a.event.Source)
		s := sources[key]
		if s == nil {
			s = &source{counts{}, counts{}}
			sources[key] = s
		}
		count(s, -1)
		s.asked.add(a.asked, by)
		if a.failed != "" {
			s.failed.add(a.failed, by)
		}
		count(s, 1)
		if a.among != "" {
			all.add(a.among, by)
		}
		return s
	}
	var recent []attempt
	for _, a := range attempts {
		if a.asked == "" {
			continue
		}
		recent = append(recent, a)
		s := change(a, 1)
		for a.event.Time.Sub(recent[0].event.Time) > window {
			change(recent[0], -1)
			recent = recent[1:]
		}
		peak = max(peak, rare)
		if a.failed == "" || !takes(s) || rare < r.Threshold || taking < r.Sources || rare*ofAll < len(all) {
			continue
		}
		part := func(a attempt) bool {
			return a.failed != "" && owners[a.failed] <= spreadOwners && takes(sources[store.ActorPrefix(a.event.Source)])
		}
		if n := len(episodes); n > 0 && !recent[0].event.Time.After(episodes[n-1].last) {
			if !part(a) {
				continue
			}
			last := &episodes[n-1]
			last.last, last.count = a.event.Time, max(last.count, rare)
			last.events = append(last.events, a.event)
			continue
		}
		next := episode{last: a.event.Time, triggered: a.event.Time, count: rare}
		for _, k := range recent {
			if part(k) {
				next.events = append(next.events, k.event)
			}
		}
		next.first = next.events[0].Time
		next.events = slices.Clip(next.events)
		episodes = append(episodes, next)
	}
	// An address can look like part of it on its first request, and turn out
	// to be a visitor. Judged on everything it did, it is taken out again.
	overall := map[any]*source{}
	for _, a := range attempts {
		if a.asked == "" {
			continue
		}
		key := store.ActorPrefix(a.event.Source)
		if overall[key] == nil {
			overall[key] = &source{counts{}, counts{}}
		}
		overall[key].asked.add(a.asked, 1)
		if a.failed != "" {
			overall[key].failed.add(a.failed, 1)
		}
	}
	for i := range episodes {
		episodes[i].events = slices.DeleteFunc(episodes[i].events, func(e store.Record) bool {
			s := overall[store.ActorPrefix(e.Source)]
			// Its limit on failures is for one window, so only the share is checked.
			return len(s.failed)*share < len(s.asked)
		})
	}
	return slices.DeleteFunc(episodes, func(e episode) bool { return len(e.events) == 0 }), peak
}
