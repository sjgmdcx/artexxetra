package detect

import (
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Our web firewall serves decoys and says in its log who used them. Nobody has a
// reason to, so once is enough, and there are no names to fill in here.
const (
	trapPage  = "trap-page"
	trapLogin = "trap-login"
)

func trapRules() []Rule {
	rule := func(id, name, severity, technique, next string) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: severity, Technique: technique, Next: next,
			Match: Match{Log: string(event.KindWeb)}, Per: "source", Count: "events", Window: 3600, Threshold: 1}
	}
	return []Rule{
		rule(trapPage, "Web firewall decoy requested", "medium", "T1595.003",
			"Nothing real is there, so treat the source as hostile. See what else it asked for."),
		rule(trapLogin, "Bait login used", "critical", "T1552.001",
			"The source read the decoy settings file and tried its account. Block it, and see what else it read."),
	}
}

func (r Rule) isTrap() bool { return r.Kind == trapPage || r.Kind == trapLogin }

func (r Rule) sprung(e store.Record) bool {
	return e.Trap != "" && "trap-"+e.Trap == r.Kind && !r.leftOut(e.Source)
}

func trapEpisodes(r Rule, events []store.Record) ([]episode, int) {
	episodes, peak := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(i int, e store.Record) []any {
		if r.sprung(e) {
			return []any{i}
		}
		return nil
	})
	for i := range episodes {
		found := &episodes[i]
		found.examples = []string{}
		for _, e := range found.events {
			if !r.sprung(e) {
				continue
			}
			text := strings.TrimSpace(e.Method + " " + e.Path)
			if len(found.examples) < maxSamples && !slices.Contains(found.examples, text) {
				found.examples = append(found.examples, text)
			}
		}
	}
	return episodes, peak
}

func init() {
	for _, id := range []string{trapPage, trapLogin} {
		kinds[id] = kind{
			episodes: trapEpisodes, counted: "requests",
			relevantTo: func(r Rule, e store.Record) bool { return r.sprung(e) },
		}
	}
}
