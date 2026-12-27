package detect

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A chain rule joins what other rules noticed about one source or account: each
// of its steps in order, all within its window. One step on its own may be
// nothing much, where the run of them is an attack.
const (
	// KindChain is the kind of a chain rule.
	KindChain = "chain"

	probedThenInjected = "probed-then-injected"
	mostSteps          = 5
)

func chainRules() []Rule {
	return []Rule{{ID: probedThenInjected, Name: "Paths guessed, then injection tried", Kind: KindChain, Enabled: true, Severity: "high", Technique: "T1190",
		Next:  "Block the source, then check what the requests after the guessing got back.",
		Match: Match{Log: "web"}, Per: "source", Count: "events", Window: 86400, Threshold: 2,
		Steps: []string{pathGuessing, injection}}}
}

func init() {
	queryRules[KindChain] = checkChain
}

// validateChain reports what is wrong with a chain rule's own settings.
func (r Rule) validateChain() error {
	if r.Window < 1 || r.Window > longestLong {
		return errors.New("the window must be from 1 second to 90 days")
	}
	if len(r.Steps) < 2 || len(r.Steps) > mostSteps {
		return errors.New("a chain has from 2 to 5 steps")
	}
	for _, step := range r.Steps {
		built, isBuiltin := builtin(step)
		// A rule a person made only counts, so it is never a chain itself.
		if step == r.ID || isBuiltin && built.Kind == KindChain || step == "" {
			return errors.New("a step must be a rule that is not a chain")
		}
	}
	return nil
}

func checkChain(ctx context.Context, s *store.Store, r Rule) error {
	found, err := s.DetectionsByRules(ctx, r.Steps)
	if err != nil {
		return err
	}
	rules, err := Rules(ctx, s)
	if err != nil {
		return err
	}
	names := map[string]string{}
	for _, rule := range rules {
		names[rule.ID] = rule.Name
		if slices.Contains(r.Steps, rule.ID) && rule.Kind == KindChain {
			return errors.New("a step of this chain is itself a chain")
		}
	}
	byActor := map[string][]store.Detection{} // in the order they were noticed
	for _, d := range found {
		actor := store.ActorOf(d)
		byActor[actor] = append(byActor[actor], d)
	}
	for actor, detections := range byActor {
		for _, steps := range chains(r, detections) {
			if err := saveChain(ctx, s, r, actor, names, steps); err != nil {
				return err
			}
		}
	}
	return nil
}

// chains finds each run of the steps in order. For each last step it takes the
// latest earlier ones, so the window is judged at its tightest.
func chains(r Rule, detections []store.Detection) [][]store.Detection {
	// held[n] is the latest run of the first n+1 steps.
	held := make([][]store.Detection, len(r.Steps))
	var found [][]store.Detection
	for _, d := range detections {
		// Later steps first, so that one detection fills one step.
		for n := len(r.Steps) - 1; n >= 0; n-- {
			if d.Rule != r.Steps[n] {
				continue
			}
			var run []store.Detection
			if n > 0 {
				if held[n-1] == nil || d.Triggered.Sub(held[n-1][0].Triggered) > r.window() {
					continue
				}
				run = slices.Clone(held[n-1])
			}
			run = append(run, d)
			held[n] = run
			if n == len(r.Steps)-1 {
				found = append(found, run)
			}
			break
		}
	}
	return found
}

func saveChain(ctx context.Context, s *store.Store, r Rule, actor string, names map[string]string, steps []store.Detection) error {
	end := steps[len(steps)-1]
	d := store.Detection{Rule: r.ID, Source: actor, Host: end.Host, First: steps[0].First, Last: end.Last, Triggered: end.Triggered}
	d.Technique, d.Count, d.Counted, d.FoundAs = r.Technique, len(steps), "steps in order", "Steps"
	d.Examples, d.Found, d.Addresses = []string{}, []string{}, []string{}
	for _, step := range steps {
		d.First = earliest(d.First, step.First)
		if step.Last.After(d.Last) {
			d.Last = step.Last
		}
		d.Requests += step.Requests
		d.Found = append(d.Found, strings.TrimSpace(cmp.Or(names[step.Rule], step.Rule)+" on "+step.Host))
		for _, a := range step.Addresses {
			if !slices.Contains(d.Addresses, a) && len(d.Addresses) < maxSamples {
				d.Addresses = append(d.Addresses, a)
			}
		}
	}
	known, err := s.Overlapping(ctx, r.cooled(d))
	if err != nil {
		return err
	}
	for _, old := range known {
		// Saved by an earlier check, or covered by it.
		if !old.First.After(d.First.Truncate(time.Microsecond)) && !old.Last.Before(d.Last.Truncate(time.Microsecond)) && len(known) == 1 {
			return nil
		}
		d.First = earliest(d.First, old.First)
		d.Triggered = earliest(d.Triggered, old.Triggered)
		if old.Last.After(d.Last) {
			d.Last = old.Last
		}
		d.Requests = max(d.Requests, old.Requests)
	}
	return s.SaveDetection(ctx, d, known)
}
