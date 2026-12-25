package detect

import (
	"context"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// What is older than this is what an identity usually does. Anything newer is
// still being judged, so an attack does not teach the rule that it is normal
// while it goes on.
const usualAfter = 24 * time.Hour

// loader returns the events to judge an account's new ones with, or none when
// they can't matter, so that history is only read when it is needed. read
// returns the account's events from a time, or all of them for the zero time.
type loader func(r Rule, fresh []store.Record, read func(from time.Time) ([]store.Record, error)) ([]store.Record, error)

// checkHistory runs a rule that judges what one account does against what it
// did before. judge gets all the account's events, in time order, and the time
// from which the rule has learned enough to say what is new.
func checkHistory(ctx context.Context, s *store.Store, r Rule, kind event.Kind, load loader, judge func(r Rule, learned time.Time, events []store.Record) []episode) error {
	added := map[group][]store.Record{} // each account's new events
	seen := map[string]time.Time{}      // and each host's
	after, err := s.RuleProgress(ctx, r.ID)
	if err != nil {
		return err
	}
	last, err := s.LastEvent(ctx)
	if err != nil || last <= after {
		return err
	}
	fresh, err := s.Records(ctx, store.Records{After: after, UpTo: min(after+batchSize, last), Kind: string(kind)})
	if err != nil {
		return err
	}
	for _, e := range fresh { // in time order
		g := group{user: e.User, host: e.Host}
		if e.User != "" {
			added[g] = append(added[g], e)
		}
		if _, ok := seen[e.Host]; !ok {
			seen[e.Host] = e.Time
		}
	}
	learned := map[string]time.Time{}
	for host, at := range seen {
		since, _, err := s.Remember(ctx, r.ID, host, "", at)
		if err != nil {
			return err
		}
		learned[host] = since.Add(time.Duration(r.LearnDays) * 24 * time.Hour)
	}
	for g, fresh := range added {
		from := fresh[0].Time
		if r.allowed(g.user) {
			continue
		}
		events, err := load(r, fresh, func(from time.Time) ([]store.Record, error) {
			return s.Records(ctx, store.Records{Kind: string(kind), User: g.user, Host: g.host, From: from})
		})
		if err != nil {
			return err
		}
		for _, found := range judge(r, learned[g.host], events) {
			if found.last.Before(from) { // saved by an earlier check
				continue
			}
			if err := saveCount(ctx, s, r, g, found); err != nil {
				return err
			}
		}
	}
	return s.SetRuleProgress(ctx, r.ID, min(after+batchSize, last))
}
