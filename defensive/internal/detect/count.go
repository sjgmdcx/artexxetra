package detect

import (
	"context"
	"net/netip"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// group is one source or account on one host, which a rule judges as one actor.
type group struct {
	source netip.Prefix
	user   string
	host   string
}

func (r Rule) groupOf(e store.Record) (group, bool) {
	if r.Per == "account" {
		return group{user: e.User, host: e.Host}, e.User != ""
	}
	return group{source: store.ActorPrefix(e.Source), host: e.Host}, true
}

func (g group) name() string {
	switch {
	case g.user != "":
		return "account " + g.user
	case g.source.IsSingleIP():
		return g.source.Addr().String()
	}
	return g.source.String()
}

// counted is what a count rule tells apart. Events that lack it are not counted.
func (r Rule) counted(e store.Record, i int) (any, bool) {
	switch r.Count {
	case "paths":
		return e.Path, e.Path != ""
	case "accounts":
		return e.User, e.User != ""
	case "objects":
		return e.Object, e.Object != ""
	}
	return i, true
}

// episode is one stretch over the limit.
type episode struct {
	first, last, triggered time.Time
	count                  int // the most reached in one window
	events                 []store.Record
}

// countEpisodes runs a count rule over one group's events, which must be in time
// order. It also returns the most that any window held, which is under the limit
// when there are no episodes.
func countEpisodes(r Rule, events []store.Record) (episodes []episode, peak int) {
	window := time.Duration(r.Window) * time.Second
	type kept struct {
		event store.Record
		key   any
	}
	var recent []kept
	held := map[any]int{}
	for i, e := range events {
		if !r.Match.matches(e) {
			continue
		}
		key, ok := r.counted(e, i)
		if !ok {
			continue
		}
		recent = append(recent, kept{e, key})
		held[key]++
		for e.Time.Sub(recent[0].event.Time) > window {
			if held[recent[0].key]--; held[recent[0].key] == 0 {
				delete(held, recent[0].key)
			}
			recent = recent[1:]
		}
		peak = max(peak, len(held))
		if len(held) < r.Threshold {
			continue
		}
		if n := len(episodes); n > 0 && !recent[0].event.Time.After(episodes[n-1].last) {
			episodes[n-1].last = e.Time
			episodes[n-1].count = max(episodes[n-1].count, len(held))
			episodes[n-1].events = append(episodes[n-1].events, e)
			continue
		}
		found := episode{first: recent[0].event.Time, last: e.Time, triggered: e.Time, count: len(held)}
		for _, k := range recent {
			found.events = append(found.events, k.event)
		}
		episodes = append(episodes, found)
	}
	return episodes, peak
}

func checkCount(ctx context.Context, s *store.Store, rule Rule) error {
	after, err := s.RuleProgress(ctx, rule.ID)
	if err != nil {
		return err
	}
	last, err := s.LastEvent(ctx)
	if err != nil || last <= after {
		return err
	}
	for after < last {
		upTo := min(after+batchSize, last)
		fresh, err := s.Records(ctx, store.Records{After: after, UpTo: upTo, Kind: rule.Match.Log})
		if err != nil {
			return err
		}
		spans := map[group][2]time.Time{}
		for _, e := range fresh {
			g, ok := rule.groupOf(e)
			if !ok || !rule.Match.matches(e) {
				continue
			}
			span, seen := spans[g]
			if !seen {
				span = [2]time.Time{e.Time, e.Time}
			}
			span[1] = e.Time // records are in time order
			spans[g] = span
		}
		window := time.Duration(rule.Window) * time.Second
		for g, span := range spans {
			events, err := s.Records(ctx, store.Records{Kind: rule.Match.Log, Source: g.source, User: g.user, Host: g.host,
				From: span[0].Add(-window), To: span[1].Add(window)})
			if err != nil {
				return err
			}
			episodes, _ := countEpisodes(rule, events)
			for _, found := range episodes {
				if found.last.Before(span[0]) { // saved by an earlier check
					continue
				}
				if err := saveCount(ctx, s, rule, g, found); err != nil {
					return err
				}
			}
		}
		if err := s.SetRuleProgress(ctx, rule.ID, upTo); err != nil {
			return err
		}
		after = upTo
	}
	return nil
}

// saveCount joins a stretch with those already known, as savePathGuessing does.
func saveCount(ctx context.Context, s *store.Store, rule Rule, g group, found episode) error {
	d := store.Detection{Rule: rule.ID, Source: g.name(), Host: g.host, First: found.first, Last: found.last, Triggered: found.triggered}
	d.Technique, d.Requests, d.Count, d.Counted = rule.Technique, len(found.events), found.count, rule.Count
	d.Examples, d.Found = []string{}, []string{}
	seen := map[string]bool{}
	for _, e := range found.events {
		if e.Path != "" && !seen[e.Path] && len(d.Examples) < maxSamples {
			seen[e.Path] = true
			d.Examples = append(d.Examples, e.Path)
		}
		if a := e.Source.String(); g.user != "" && !seen["from "+a] && len(d.Addresses) < maxSamples {
			seen["from "+a] = true
			d.Addresses = append(d.Addresses, a)
		}
	}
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
		d.Count, d.Requests = max(d.Count, old.Count), max(d.Requests, old.Requests)
	}
	return s.SaveDetection(ctx, d, known)
}
