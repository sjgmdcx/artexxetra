package detect

import (
	"context"

	"github.com/sjgmdcx/artexxetra/defensive/internal/agents"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// An AI attack tool that starts on a machine of yours is either yours or an
// intruder's. The person lists their own lab under the rule.
const attackTool = "attack-tool"

func toolRules() []Rule {
	return []Rule{{ID: attackTool, Name: "AI attack tool started", Kind: attackTool, Enabled: true, Severity: "high",
		Next:  "If you did not start it, cut the machine off and find how it got there. If you did, list it as expected.",
		Match: Match{Log: string(event.KindHost)}, Per: "host", Count: "events", Window: 30, Threshold: 1}}
}

func init() {
	hostRules[attackTool] = hostRule{
		counted: "attack tools started",
		alone:   func(store.HostEvent) bool { return true },
		linked:  func(e store.HostEvent) bool { return servesWeb(e.Parent) },
		match: func(_ context.Context, _ *store.Store, r Rule, e store.HostEvent) (string, bool, error) {
			if e.Type != event.Process || r.allowed(e.Program, e.Command) {
				return "", false, nil
			}
			what, _, ok := agents.Recognise(e.Program, e.Command)
			return what + ": " + e.Command, ok, nil
		},
	}
	kinds[attackTool] = kind{}
}
