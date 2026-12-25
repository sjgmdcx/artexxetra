package detect

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Theft from a database shows as one account reading far more rows than it ever
// has (ATT&CK T1213). Extortion can end with a note written into the database
// (T1657).
//
// Backups and reports read a lot too, but the same amount each time and from the
// same place, so both are learned. The limits come from reasoning, not from a
// lab run.
const (
	bulkRead   = "db-bulk-read"
	ransomNote = "db-ransom-note"
	thousand   = 1000
	// How far above its usual biggest an account must go.
	aboveUsual = 2
)

func dbRules() []Rule {
	db := Match{Log: string(event.KindDB)}
	return []Rule{
		// The threshold is in thousands of rows.
		{ID: bulkRead, Name: "Database gave up far more records than usual", Kind: bulkRead, Enabled: true, Severity: "high", Technique: "T1213",
			Next:  "Check who holds this account and where it connected from. If it is not yours, end its sessions and change its password.",
			Match: db, Per: "account", Count: "events", Window: 600, Threshold: 100, LearnDays: 7},
		{ID: ransomNote, Name: "Ransom note written into the database", Kind: ransomNote, Enabled: true, Severity: "critical", Technique: "T1657",
			Next:  "Cut the database off, keep its logs, check your backups and do not pay before taking advice.",
			Match: db, Per: "account", Count: "events", Window: 3600, Threshold: 1},
	}
}

// reads follows how many rows an account read within one window.
type reads struct {
	window time.Duration
	recent []store.Record
	rows   int64
}

// add counts a read, and drops those that are now too old.
func (w *reads) add(e store.Record) {
	w.recent, w.rows = append(w.recent, e), w.rows+e.Rows
	for e.Time.Sub(w.recent[0].Time) > w.window {
		w.rows -= w.recent[0].Rows
		w.recent = w.recent[1:]
	}
}

// bulkEpisodes judges one account's statements, which must be in time order.
func bulkEpisodes(r Rule, learned time.Time, events []store.Record) []episode {
	window := time.Duration(r.Window) * time.Second
	var read []store.Record
	for _, e := range events {
		if isRead(e) {
			read = append(read, e)
		}
	}
	places := map[netip.Prefix]bool{} // a local socket is the empty place
	usual, now := reads{window: window}, reads{window: window}
	var biggest int64
	var episodes []episode
	old := 0
	for _, e := range read {
		for ; old < len(read) && read[old].Time.Before(e.Time.Add(-usualAfter)); old++ {
			places[store.ActorPrefix(read[old].Source)] = true
			usual.add(read[old])
			biggest = max(biggest, usual.rows)
		}
		if r.leftOut(e.Source) {
			continue
		}
		now.add(e)
		newPlace := !places[store.ActorPrefix(e.Source)]
		if e.Time.Before(learned) || now.rows < int64(r.Threshold)*thousand || !newPlace && now.rows <= aboveUsual*biggest {
			continue
		}
		count := int(now.rows / thousand)
		if n := len(episodes); n > 0 && !now.recent[0].Time.After(episodes[n-1].last) {
			found := &episodes[n-1]
			found.last, found.count = e.Time, max(found.count, count)
			found.events = append(found.events, e)
			continue
		}
		episodes = append(episodes, episode{first: now.recent[0].Time, last: e.Time, triggered: e.Time, count: count,
			events: slices.Clone(now.recent)})
	}
	for i := range episodes {
		found := &episodes[i]
		found.examples = []string{}
		for _, e := range found.events {
			if len(found.examples) < maxSamples {
				found.examples = append(found.examples, fmt.Sprintf("%s of %d rows %s", e.Action, e.Rows, e.Object))
			}
		}
	}
	return episodes
}

// dbLoad reads an account's history only when its new statements could matter.
// An application runs a great many, so most checks must cost little.
func dbLoad(r Rule, fresh []store.Record, read func(time.Time) ([]store.Record, error)) ([]store.Record, error) {
	window := time.Duration(r.Window) * time.Second
	from := fresh[0].Time.Add(-window)
	if r.Kind == ransomNote {
		if !slices.ContainsFunc(fresh, func(e store.Record) bool { return e.Note != "" }) {
			return nil, nil
		}
		return read(from)
	}
	if !slices.ContainsFunc(fresh, isRead) {
		return nil, nil
	}
	recent, err := read(from)
	if err != nil {
		return nil, err
	}
	now := reads{window: window}
	for _, e := range recent {
		if !isRead(e) {
			continue
		}
		if now.add(e); now.rows >= int64(r.Threshold)*thousand {
			return read(time.Time{})
		}
	}
	return nil, nil
}

// isRead reports whether a statement handed rows out. Changing rows is not theft.
func isRead(e store.Record) bool {
	return e.Rows > 0 && (e.Action == "SELECT" || e.Action == "COPY" || e.Action == "FETCH")
}

func ransomEpisodes(r Rule, _ time.Time, events []store.Record) []episode {
	episodes, _ := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(_ int, e store.Record) []any {
		if e.Note == "" || r.leftOut(e.Source) {
			return nil
		}
		return []any{e.Note}
	})
	for i := range episodes {
		found := &episodes[i]
		found.examples = []string{}
		for _, e := range found.events {
			if len(found.examples) < maxSamples && !slices.Contains(found.examples, e.Note) {
				found.examples = append(found.examples, e.Note)
			}
		}
	}
	return episodes
}

func init() {
	for id, judge := range map[string]func(Rule, time.Time, []store.Record) []episode{bulkRead: bulkEpisodes, ransomNote: ransomEpisodes} {
		counted := "thousand rows read"
		if id == ransomNote {
			counted = "ransom texts written"
		}
		kinds[id] = kind{counted: counted}
		queryRules[id] = func(ctx context.Context, s *store.Store, r Rule) error {
			return checkHistory(ctx, s, r, event.KindDB, dbLoad, judge)
		}
	}
}
