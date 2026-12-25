// Package detect looks for attacks in the collected events.
package detect

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

const (
	checkEvery = 10 * time.Second
	batchSize  = 100_000
	maxSamples = 10
	// The most addresses kept for a detection that is about many of them.
	maxAddresses = 1000
)

// Run checks new events until ctx ends.
func Run(ctx context.Context, s *store.Store, sites Sites) {
	for {
		if err := Check(ctx, s, sites); err != nil && ctx.Err() == nil {
			slog.Error("could not check new events for attacks", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkEvery):
		}
	}
}

// Check looks at every event stored since the last check, with every rule that
// is on. Progress is saved after the detections, so a failed check is repeated,
// and repeating is harmless.
func Check(ctx context.Context, s *store.Store, sites Sites) error {
	rules, err := Rules(ctx, s)
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		switch {
		case queryRules[rule.Kind] != nil:
			err = queryRules[rule.Kind](ctx, s, rule)
		case rule.onHost():
			err = checkHost(ctx, s, rule, sites)
		case rule.Kind == KindPaths:
			err = checkPaths(ctx, s, rule)
		default:
			err = checkCount(ctx, s, rule)
		}
		if err != nil {
			return fmt.Errorf("rule %s: %w", rule.ID, err)
		}
	}
	severity := map[string]int{}
	for _, rule := range rules {
		severity[rule.ID] = slices.Index(Severities, rule.Severity)
	}
	if err := s.GroupAlerts(ctx, severity); err != nil {
		return fmt.Errorf("group alerts: %w", err)
	}
	return nil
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
				if err := savePathGuessing(ctx, s, actor, found); err != nil {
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
func savePathGuessing(ctx context.Context, s *store.Store, actor store.Actor, found span) error {
	d := store.Detection{Rule: pathGuessing, Source: actor.Source.String(), Host: actor.Host, First: found.first, Last: found.last, Triggered: found.triggered}
	if actor.Source.IsSingleIP() {
		d.Source = actor.Source.Addr().String()
	}
	d.Slow = found.slow
	known, err := s.Overlapping(ctx, d)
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
