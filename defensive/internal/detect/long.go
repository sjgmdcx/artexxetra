package detect

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A count rule with a window of more than a day does not read the events again
// each time. It holds what it has counted, so a restart loses nothing and the
// window can be longer than events are kept.
const (
	longOver    = 86400      // seconds
	longestLong = 90 * 86400 // the longest window
	mostHeld    = 10_000     // kept for one group, which is the highest limit
)

func (r Rule) long() bool { return r.Kind == KindCount && r.Window > longOver }

func (r Rule) window() time.Duration { return time.Duration(r.Window) * time.Second }

// holding names what a long rule holds. It changes with anything that changes
// what is counted.
func (r Rule) holding() string {
	counts, _ := json.Marshal([]any{r.Match, r.Per, r.Count, r.Window, r.Exempt})
	sum := sha256.Sum256(counts)
	return fmt.Sprintf("%s@%x", r.ID, sum[:6])
}

// countLong adds one group's new events to what the rule holds for it, and
// returns the stretches over the limit. An episode here may hold fewer events
// than happened: only the latest of each thing counted is kept.
func countLong(ctx context.Context, s *store.Store, r Rule, g group, fresh []store.Record) ([]episode, error) {
	name, err := json.Marshal([]string{g.source.String(), g.user, g.host})
	if err != nil {
		return nil, err
	}
	rule := r.holding()
	held, err := s.Tallies(ctx, rule, string(name))
	if err != nil {
		return nil, err
	}
	type counted struct {
		store.Record
		key string
	}
	all := make([]counted, 0, len(held))
	already := map[string]bool{}
	for _, h := range held {
		all = append(all, counted{store.Record{Time: h.Time, Source: h.Source, Path: h.Path}, h.Key})
		already[h.Key] = true
	}
	var add []store.Tally
	var latest time.Time
	for i, e := range fresh {
		theirs, ok := r.groupOf(e)
		if !ok || theirs != g || !r.Match.matches(e) || e.User != "" && r.exempt(e.User) {
			continue
		}
		key, ok := r.counted(e, i)
		if !ok {
			continue
		}
		text, isText := key.(string)
		if !isText {
			// Events are told apart by their id, so one checked twice counts once.
			text = strconv.FormatInt(e.ID, 10)
			if already[text] {
				continue
			}
		}
		all = append(all, counted{e, text})
		add = append(add, store.Tally{Key: text, Time: e.Time, Source: e.Source, Path: e.Path})
		latest = e.Time // records are in time order
	}
	if len(add) == 0 {
		return nil, nil
	}
	slices.SortStableFunc(all, func(a, b counted) int { return a.Time.Compare(b.Time) })
	records := make([]store.Record, len(all))
	for i, c := range all {
		records[i] = c.Record
	}
	episodes, _ := slide(records, r.window(), r.Threshold, func(i int, _ store.Record) []any { return []any{all[i].key} })
	before := latest.Add(-r.window())
	if over := len(all) - mostHeld; over > 0 && all[over].Time.After(before) {
		before = all[over].Time
	}
	return episodes, s.AddTallies(ctx, rule, string(name), add, before)
}
