package detect

import (
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// What our web firewall says about a request. It has already judged it with the
// OWASP Core Rule Set, so one is enough to raise an alert.
const (
	firewallFlagged = "firewall-flagged"
	firewallRefused = "firewall-refused"
	firewallLimited = "firewall-limited"
)

func firewallRules() []Rule {
	rule := func(id, name, severity, next string) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: severity, Technique: "T1190", Next: next,
			Match: Match{Log: string(event.KindWeb)}, Per: "source", Count: "events", Window: 3600, Threshold: 1}
	}
	return []Rule{
		rule(firewallFlagged, "Attack let through by the web firewall", "high",
			"The application received it. Check what it answered, then block the source. Once you trust the flags, start the firewall with -block."),
		rule(firewallRefused, "Attack refused by the web firewall", "medium",
			"The application never saw it. Block the source if it keeps trying. If it was a real visitor, exclude the rule that matched."),
		rule(firewallLimited, "Source slowed by the web firewall", "low",
			"It asked more often than -rate allows. Challenge or block it, or if it is one of your own clients, give it -unlimited."),
	}
}

func (r Rule) isFirewall() bool {
	return r.Kind == firewallFlagged || r.Kind == firewallRefused || r.Kind == firewallLimited
}

func (r Rule) refusedOrFlagged(e store.Record) bool {
	return e.Firewall != "" && "firewall-"+e.Firewall == r.Kind && !r.leftOut(e.Source)
}

func firewallEpisodes(r Rule, events []store.Record) ([]episode, int) {
	episodes, peak := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(i int, e store.Record) []any {
		if r.refusedOrFlagged(e) {
			return []any{i}
		}
		return nil
	})
	for i := range episodes {
		found := &episodes[i]
		found.examples = []string{}
		for _, e := range found.events {
			if !r.refusedOrFlagged(e) {
				continue
			}
			text := strings.TrimSpace(e.Method + " " + e.Path)
			if e.FirewallRules != "" {
				text += " (rules " + e.FirewallRules + ")"
			}
			if len(found.examples) < maxSamples && !slices.Contains(found.examples, text) {
				found.examples = append(found.examples, text)
			}
		}
	}
	return episodes, peak
}

func init() {
	for _, id := range []string{firewallFlagged, firewallRefused, firewallLimited} {
		kinds[id] = kind{
			episodes: firewallEpisodes, counted: "requests",
			relevantTo: func(r Rule, e store.Record) bool { return r.refusedOrFlagged(e) },
		}
	}
}
