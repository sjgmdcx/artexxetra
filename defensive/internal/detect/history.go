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

// checkHistory runs a rule that judges what one account does against what it
// did before. judge gets all the account's events, in time order, and the time
// from which the rule has learned enough to say what is new.
func checkHistory(ctx context.Context, s *store.Store, r Rule, kind event.Kind, judge func(r Rule, learned time.Time, events []store.Record) []episode) error {
	spans := map[group]time.Time{} // each account's earliest new event
	seen := map[string]time.Time{} // and each host's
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
		if _, ok := spans[g]; !ok && e.User != "" {
			spans[g] = e.Time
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
	for g, from := range spans {
		if r.allowed(g.user) {
			continue
		}
		events, err := s.Records(ctx, store.Records{Kind: string(kind), User: g.user, Host: g.host})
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
