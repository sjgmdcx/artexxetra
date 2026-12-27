// Package detect looks for attacks in the collected events.
package detect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

const (
	// Events are checked as they arrive. This is how often when none do, for
	// the rules about silence, and for events another process stored.
	checkEvery = 10 * time.Second
	checkGap   = time.Second // the least time between checks
	batchSize  = 100_000
	maxSamples = 10
	// The most addresses kept for a detection that is about many of them.
	maxAddresses = 1000
)

// Run checks events as they arrive, until ctx ends.
func Run(ctx context.Context, s *store.Store, sites Sites) {
	running = time.Now()
	for {
		started := time.Now()
		if err := Check(ctx, s, sites); err != nil && ctx.Err() == nil {
			slog.Error("could not check new events for attacks", "error", err)
		}
		done := time.Now()
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkEvery):
		case <-s.NewEvents():
			// Events that keep coming are checked together. A slow check waits
			// longer, so checking takes a fifth of the time at most.
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause(done.Sub(started))):
			}
		}
	}
}

// pause is how long to wait after a check that took this long.
func pause(took time.Duration) time.Duration {
	return min(max(checkGap, 4*took), checkEvery)
}

// Check looks at every event stored since the last check, with every rule that
// is on. Progress is saved after the detections, so a failed check is repeated,
// and repeating is harmless.
func Check(ctx context.Context, s *store.Store, sites Sites) error {
	rules, err := Rules(ctx, s)
	if err != nil {
		return err
	}
	before, err := s.RuleFailures(ctx)
	if err != nil {
		return err
	}
	failing := map[string]bool{}
	for _, f := range before {
		failing[f.Rule] = true
	}
	// A rule that fails must not stop the others, or the alerts they raise.
	// Chains run after the rules they join, and the health rules run last, to
	// see what failed this time.
	var failed []error
	for stage := range 3 {
		for _, rule := range rules {
			if !rule.Enabled || rule.stage() != stage {
				continue
			}
			err := run(ctx, s, rule, sites)
			switch {
			case ctx.Err() != nil:
				return ctx.Err()
			case err != nil:
				failed = append(failed, fmt.Errorf("rule %s: %w", rule.ID, err))
				if err := s.SetRuleFailure(ctx, rule.ID, err.Error()); err != nil {
					failed = append(failed, err)
				}
			case failing[rule.ID]:
				if err := s.SetRuleFailure(ctx, rule.ID, ""); err != nil {
					failed = append(failed, err)
				}
			}
		}
	}
	severity := map[string]int{}
	for _, rule := range rules {
		severity[rule.ID] = slices.Index(Severities, rule.Severity)
	}
	if err := s.GroupAlerts(ctx, severity); err != nil {
		failed = append(failed, fmt.Errorf("group alerts: %w", err))
	}
	return errors.Join(failed...)
}

// run runs one rule, and turns a crash in it into an error.
func run(ctx context.Context, s *store.Store, rule Rule, sites Sites) (err error) {
	defer func() {
		if crash := recover(); crash != nil {
			err = fmt.Errorf("it crashed: %v", crash)
		}
	}()
	switch {
	case queryRules[rule.Kind] != nil:
		return queryRules[rule.Kind](ctx, s, rule)
	case rule.onHost():
		return checkHost(ctx, s, rule, sites)
	case rule.Kind == KindPaths:
		return checkPaths(ctx, s, rule)
	}
	return checkCount(ctx, s, rule)
}

func checkPaths(ctx context.Context, s *store.Store, rule Rule) error {
	after, err := s.RuleProgress(ctx, rule.ID)
	if err != nil {
		return err
	}
	for {
		missing, last, err := s.Missing(ctx, after, batchSize)
		if err != nil {
			return err
		}
		if last == after {
			return nil
		}
		for actor, times := range missing {
			requests, err := s.Requests(ctx, actor, times.First.Add(-longWindow), times.Last)
			if err != nil {
				return err
			}
			for _, found := range findPathGuessing(requests, rule.limits()) {
				if found.last.Before(times.First) { // saved by an earlier check
					continue
				}
				if err := savePathGuessing(ctx, s, rule, actor, found); err != nil {
					return err
				}
			}
		}
		if err := s.SetRuleProgress(ctx, rule.ID, last); err != nil {
			return err
		}
		after = last
	}
}

// savePathGuessing joins the new stretch with those already known, so that one
// attack is one detection however often it is checked.
func savePathGuessing(ctx context.Context, s *store.Store, rule Rule, actor store.Actor, found span) error {
	d := store.Detection{Rule: pathGuessing, Source: actor.Source.String(), Host: actor.Host, First: found.first, Last: found.last, Triggered: found.triggered}
	if actor.Source.IsSingleIP() {
		d.Source = actor.Source.Addr().String()
	}
	d.Slow = found.slow
	known, err := s.Overlapping(ctx, rule.cooled(d))
	if err != nil {
		return err
	}
	for _, old := range known {
		d.First = earliest(d.First, old.First)
		d.Triggered = earliest(d.Triggered, old.Triggered)
		if old.Last.After(d.Last) {
			d.Last = old.Last
		}
		d.Slow = d.Slow && old.Slow
	}
	requests, err := s.Requests(ctx, actor, d.First, d.Last)
	if err != nil {
		return err
	}
	d.Technique = "T1595.003"
	d.Requests = len(requests)
	d.Examples, d.Found = []string{}, []string{}
	guessed, exists := map[string]bool{}, map[string]bool{}
	for _, r := range judge(requests) {
		if r.absent && !guessed[r.key] {
			guessed[r.key] = true
			if len(d.Examples) < maxSamples {
				d.Examples = append(d.Examples, r.Path)
			}
		}
		if r.Status >= 200 && r.Status < 300 && !exists[r.key] {
			exists[r.key] = true
			if len(d.Found) < maxSamples {
				d.Found = append(d.Found, r.Path)
			}
		}
	}
	d.Guesses = len(guessed)
	d.Count, d.Counted = d.Guesses, "paths that don't exist"
	return s.SaveDetection(ctx, d, known)
}

func earliest(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
