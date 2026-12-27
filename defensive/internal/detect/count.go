package detect

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// group is one source or account on one host, which a rule judges as one actor.
type group struct {
	source netip.Prefix
	user   string
	host   string
}

// A rule that counts per host looks at everyone on the site together.
func (r Rule) groupOf(e store.Record) (group, bool) {
	switch r.Per {
	case "account":
		return group{user: e.User, host: e.Host}, e.User != ""
	case "host":
		return group{host: e.Host}, true
	}
	return group{source: store.ActorPrefix(e.Source), host: e.Host}, true
}

func (g group) name() string {
	switch {
	case g.user != "":
		return "account " + g.user
	case !g.source.IsValid():
		return "several addresses on " + g.host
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
	// These are set by rules that need other than the usual.
	user     string   // the account, when the group is a whole host
	examples []string // in place of the paths of the events
	found    []string // what the attacker got
}

// countEpisodes runs a count rule over one group's events, which must be in time
// order. It also returns the most that any window held, which is under the limit
// when there are no episodes.
func countEpisodes(r Rule, events []store.Record) (episodes []episode, peak int) {
	return slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(i int, e store.Record) []any {
		if !r.Match.matches(e) || e.User != "" && r.exempt(e.User) {
			return nil
		}
		if key, ok := r.counted(e, i); ok {
			return []any{key}
		}
		return nil
	})
}

// slide finds the stretches in which the events of one window hold at least
// threshold different keys. An event with no keys is not looked at.
func slide(events []store.Record, window time.Duration, threshold int, keys func(int, store.Record) []any) (episodes []episode, peak int) {
	type kept struct {
		event store.Record
		keys  []any
	}
	var recent []kept
	held := map[any]int{}
	for i, e := range events {
		found := keys(i, e)
		if len(found) == 0 {
			continue
		}
		recent = append(recent, kept{e, found})
		for _, key := range found {
			held[key]++
		}
		for e.Time.Sub(recent[0].event.Time) > window {
			for _, key := range recent[0].keys {
				if held[key]--; held[key] == 0 {
					delete(held, key)
				}
			}
			recent = recent[1:]
		}
		peak = max(peak, len(held))
		if len(held) < threshold {
			continue
		}
		if n := len(episodes); n > 0 && !recent[0].event.Time.After(episodes[n-1].last) {
			episodes[n-1].last = e.Time
			episodes[n-1].count = max(episodes[n-1].count, len(held))
			episodes[n-1].events = append(episodes[n-1].events, e)
			continue
		}
		next := episode{first: recent[0].event.Time, last: e.Time, triggered: e.Time, count: len(held)}
		for _, k := range recent {
			next.events = append(next.events, k.event)
		}
		episodes = append(episodes, next)
	}
	return episodes, peak
}

// exempt reports whether the rule is told to leave this account alone.
func (r Rule) exempt(user string) bool { return slices.Contains(r.Exempt, user) }

// run runs a rule that is not path guessing over one group's events.
func (r Rule) run(events []store.Record) ([]episode, int) {
	if k, ok := kinds[r.Kind]; ok {
		matching := make([]store.Record, 0, len(events))
		for _, e := range events {
			if r.Match.matches(e) && !(e.User != "" && r.exempt(e.User)) {
				matching = append(matching, e)
			}
		}
		return k.episodes(r, matching)
	}
	return countEpisodes(r, events)
}

func checkCount(ctx context.Context, s *store.Store, rule Rule) error {
	progress := rule.ID
	if rule.long() {
		// Changing what a long rule counts makes it count the stored events again.
		progress = rule.holding()
		if err := s.PruneTallies(ctx, rule.ID, progress, time.Now().Add(-rule.window())); err != nil {
			return err
		}
	}
	after, err := s.RuleProgress(ctx, progress)
	if err == nil && after == 0 && rule.long() {
		after, err = s.RuleProgress(ctx, rule.ID) // where it was when first saved
	}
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
		kind := kinds[rule.Kind]
		spans := map[group][2]time.Time{}
		for _, e := range fresh {
			g, ok := rule.groupOf(e)
			// Only an event that could add to a detection is worth looking back from.
			if !ok || !rule.Match.matches(e) || kind.relevant != nil && !kind.relevant(e) || kind.relevantTo != nil && !kind.relevantTo(rule, e) {
				continue
			}
			span, seen := spans[g]
			if !seen {
				span = [2]time.Time{e.Time, e.Time}
			}
			span[1] = e.Time // records are in time order
			spans[g] = span
		}
		var events func(group) ([]store.Record, error)
		if !rule.long() {
			if events, err = lookBack(ctx, s, rule, spans); err != nil {
				return err
			}
		}
		for g, span := range spans {
			var episodes []episode
			if rule.long() {
				episodes, err = countLong(ctx, s, rule, g, fresh)
			} else {
				var found []store.Record
				found, err = events(g)
				episodes, _ = rule.run(found)
			}
			if err != nil {
				return err
			}
			for _, found := range episodes {
				if found.last.Before(span[0]) { // saved by an earlier check
					continue
				}
				if err := saveCount(ctx, s, rule, g, found); err != nil {
					return err
				}
			}
		}
		if err := s.SetRuleProgress(ctx, progress, upTo); err != nil {
			return err
		}
		after = upTo
	}
	return nil
}

// Above this many groups, one read shared between them is quicker than one each.
const readEachGroup = 20

// lookBack returns a way to get each group's earlier events, from a window
// before its new ones to a window after.
func lookBack(ctx context.Context, s *store.Store, rule Rule, spans map[group][2]time.Time) (func(group) ([]store.Record, error), error) {
	window := time.Duration(rule.Window) * time.Second
	read := func(g group, from, to time.Time) ([]store.Record, error) {
		query := store.Records{Kind: rule.Match.Log, Source: g.source, User: g.user, Host: g.host, From: from.Add(-window), To: to.Add(window)}
		if narrow := kinds[rule.Kind].query; narrow != nil {
			narrow(&query)
		}
		return s.Records(ctx, query)
	}
	if len(spans) <= readEachGroup || rule.Per == "host" {
		return func(g group) ([]store.Record, error) { return read(g, spans[g][0], spans[g][1]) }, nil
	}
	hosts := map[string][2]time.Time{}
	for g, span := range spans {
		all, seen := hosts[g.host]
		if !seen {
			all = span
		}
		all[0] = earliest(all[0], span[0])
		if span[1].After(all[1]) {
			all[1] = span[1]
		}
		hosts[g.host] = all
	}
	grouped := map[group][]store.Record{}
	for host, span := range hosts {
		events, err := read(group{host: host}, span[0], span[1])
		if err != nil {
			return nil, err
		}
		for _, e := range events {
			if g, ok := rule.groupOf(e); ok {
				if _, wanted := spans[g]; wanted {
					grouped[g] = append(grouped[g], e)
				}
			}
		}
	}
	return func(g group) ([]store.Record, error) { return grouped[g], nil }, nil
}

// saveCount joins a stretch with those already known, as savePathGuessing does.
func saveCount(ctx context.Context, s *store.Store, rule Rule, g group, found episode) error {
	kind := kinds[rule.Kind]
	if found.user != "" {
		g.user = found.user
	}
	d := store.Detection{Rule: rule.ID, Source: g.name(), Host: g.host, First: found.first, Last: found.last, Triggered: found.triggered}
	d.Technique, d.Requests, d.Count, d.Counted = rule.Technique, len(found.events), found.count, cmp.Or(kind.counted, rule.Count)
	d.Examples, d.Found, d.FoundAs = append([]string{}, found.examples...), append([]string{}, found.found...), kind.foundAs
	// A replay marks a request as detected by its address, so a rule about many
	// addresses keeps them all.
	addresses := maxSamples
	if rule.Per == "host" {
		addresses = maxAddresses
	}
	seen := map[string]bool{}
	address := func(a string) {
		if (g.user != "" || rule.Per == "host") && !seen["from "+a] && len(d.Addresses) < addresses {
			seen["from "+a] = true
			d.Addresses = append(d.Addresses, a)
		}
	}
	for _, e := range found.events {
		if found.examples == nil && e.Path != "" && !seen[e.Path] && len(d.Examples) < maxSamples {
			seen[e.Path] = true
			d.Examples = append(d.Examples, e.Path)
		}
		if e.Source.IsValid() { // some logs don't say
			address(e.Source.String())
		}
	}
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
		d.Count, d.Requests = max(d.Count, old.Count), max(d.Requests, old.Requests)
		if rule.Per == "host" {
			for _, a := range old.Addresses {
				address(a)
			}
		}
	}
	return s.SaveDetection(ctx, d, known)
}
