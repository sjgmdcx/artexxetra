package replay

import (
	"context"
	"slices"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/replay/align"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// What a retest says about the fix, and separately about our rules.
const (
	Fixed        = "fixed"
	StillThere   = "reproduced"
	NotConfirmed = "not confirmed" // inconclusive, unfinished or failed

	RuleCaught  = "caught"
	RuleMissed  = "missed"
	RuleUnknown = "not checked" // we hold nothing from ARTEX for that time
)

// Fix is one retested finding.
type Fix struct {
	Run      string    `json:"run"`
	Finding  string    `json:"finding"`
	Name     string    `json:"name"`
	Severity string    `json:"severity"`
	Tested   time.Time `json:"tested"`
	Fix      string    `json:"fix"`
	Rule     string    `json:"rule"`
	Rules    []string  `json:"rules"` // those that noticed the retest
}

// outcome is what ARTEX found. Only a finished retest that says fixed counts as
// fixed.
func outcome(status, verdict string) string {
	if status == "completed" && verdict == "fixed" {
		return Fixed
	}
	if status == "completed" && verdict == "reproduced" {
		return StillThere
	}
	return NotConfirmed
}

// Fixes returns every retested finding, with whether a rule of ours noticed the
// attempt. ARTEX's address and clock are worked out from the run the finding
// came from. What that address did while the retest ran is taken to be the
// retest, so other tests run at the same time would be counted with it.
func Fixes(ctx context.Context, s *store.Store) ([]Fix, error) {
	retests, err := s.Retests(ctx)
	if err != nil {
		return nil, err
	}
	runs := map[int64]align.Alignment{}
	out := []Fix{}
	for _, t := range retests {
		f := Fix{Run: t.RunName, Finding: t.Finding, Name: t.Name, Severity: t.Severity, Tested: t.Started,
			Fix: outcome(t.Status, t.Verdict), Rule: RuleUnknown, Rules: []string{}}
		a, ok := runs[t.Run]
		if !ok {
			run, err := s.RunSteps(ctx, t.Run)
			if err != nil {
				return nil, err
			}
			if a, err = align.Run(ctx, s, run, nil); err != nil {
				return nil, err
			}
			runs[t.Run] = a
		}
		if a.Aligned && !t.Started.IsZero() && !t.Finished.IsZero() {
			if f.Rule, f.Rules, err = noticed(ctx, s, a, t.Started.Add(a.Offset-5*time.Second), t.Finished.Add(a.Offset+5*time.Second)); err != nil {
				return nil, err
			}
		}
		out = append(out, f)
	}
	return out, nil
}

// noticed says whether any detection covers what ARTEX's addresses asked for in a time.
func noticed(ctx context.Context, s *store.Store, a align.Alignment, from, to time.Time) (string, []string, error) {
	rules := []string{}
	detections, err := s.DetectionsBetween(ctx, from, to)
	if err != nil {
		return RuleUnknown, rules, err
	}
	seen := false
	for _, source := range a.Sources {
		events, err := s.Records(ctx, store.Records{Kind: "web", Source: store.ActorPrefix(source), From: from, To: to})
		if err != nil {
			return RuleUnknown, rules, err
		}
		for _, e := range events {
			seen = true
			logged := store.Logged{ID: e.ID, Time: e.Time, Source: e.Source, Host: e.Host, Method: e.Method, Path: e.Path, Status: e.Status}
			for _, d := range detections {
				if covers(d, logged) && !slices.Contains(rules, d.Rule) {
					rules = append(rules, d.Rule)
				}
			}
		}
	}
	slices.Sort(rules)
	switch {
	case len(rules) > 0:
		return RuleCaught, rules, nil
	case seen:
		return RuleMissed, rules, nil
	}
	return RuleUnknown, rules, nil
}
