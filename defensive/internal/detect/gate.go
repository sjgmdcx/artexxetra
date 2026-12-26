package detect

import (
	"context"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/gate"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A call that the gate refused. One held for a person is not an alert: asking is
// what the policy wants.
const gateRefused = "gate-refused"

func gateRules() []Rule {
	return []Rule{{ID: gateRefused, Name: "Agent's tool call was refused", Kind: gateRefused, Enabled: true, Severity: "high",
		Next:  "Read what the agent was asked to do. A refused call can mean that something it read is steering it.",
		Match: Match{Log: string(event.KindApp)}, Per: "source", Count: "events", Window: 3600, Threshold: 1}}
}

func init() {
	kinds[gateRefused] = kind{}
	queryRules[gateRefused] = checkGate
}

func checkGate(ctx context.Context, s *store.Store, r Rule) error {
	return eachNew(ctx, s, r.ID, event.KindApp, time.Time{}, func(e store.Record) error {
		if e.Action != "tool-call" || e.Result != event.Denied || e.Reason == gate.Held || r.leftOut(e.Source) || r.allowed(e.Object) {
			return nil
		}
		d := store.Detection{Rule: r.ID, Source: sourceName(e.Source), Host: e.Host, First: e.Time, Last: e.Time, Triggered: e.Time}
		d.Requests, d.FoundAs, d.Counted = 1, "Refused", "tools refused"
		d.Found, d.Examples, d.Addresses = []string{e.Object + ": " + e.Reason}, []string{}, []string{e.Source.String()}
		known, err := s.Overlapping(ctx, d)
		if err != nil {
			return err
		}
		for _, old := range known {
			d.First, d.Triggered = earliest(d.First, old.First), earliest(d.Triggered, old.Triggered)
			d.Last = latest(d.Last, old.Last)
			d.Requests += old.Requests
			for _, text := range old.Found {
				if len(d.Found) < maxSamples && text != d.Found[0] {
					d.Found = append(d.Found, text)
				}
			}
		}
		d.Count = len(d.Found)
		return s.SaveDetection(ctx, d, known)
	})
}
