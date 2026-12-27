package store

import (
	"context"
	"database/sql"
	"net/netip"
	"time"
)

// NewEvents says when this process has stored events, so they can be checked at
// once. Events stored by another process are found by checking now and then.
func (s *Store) NewEvents() <-chan struct{} { return s.arrived }

// NewAlerts says when alerts were raised or have grown.
func (s *Store) NewAlerts() <-chan struct{} { return s.grown }

// signal wakes whoever waits, without waiting for them.
func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// Tally is something a rule with a long window has counted. It is kept apart from
// the events, so a window can be longer than the events are kept.
type Tally struct {
	Key    string
	Time   time.Time
	Source netip.Addr
	Path   string
}

// Tallies returns what rule holds for one group, oldest first.
func (s *Store) Tallies(ctx context.Context, rule, group string) ([]Tally, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT key, time, source, path FROM tally WHERE rule = ? AND grp = ? ORDER BY time, key", rule, group)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tallies []Tally
	for rows.Next() {
		var h Tally
		var at int64
		var source string
		if err := rows.Scan(&h.Key, &at, &source, &h.Path); err != nil {
			return nil, err
		}
		h.Time = time.UnixMicro(at).UTC()
		h.Source, _ = netip.ParseAddr(source) // some logs don't say
		tallies = append(tallies, h)
	}
	return tallies, rows.Err()
}

// AddTallies saves what a group's new events added, keeping the latest time of each,
// and drops what is from before the time given.
func (s *Store) AddTallies(ctx context.Context, rule, group string, add []Tally, before time.Time) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		for _, h := range add {
			source := ""
			if h.Source.IsValid() {
				source = h.Source.String()
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO tally (rule, grp, key, time, source, path) VALUES (?, ?, ?, ?, ?, ?)
				ON CONFLICT (rule, grp, key) DO UPDATE SET time = excluded.time, source = excluded.source, path = excluded.path
				WHERE excluded.time > time`, rule, group, h.Key, h.Time.UnixMicro(), source, h.Path); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM tally WHERE rule = ? AND grp = ? AND time < ?", rule, group, before.UnixMicro())
		return err
	})
}

// PruneTallies drops what a rule holds from before the time given, and everything
// held under the rule's earlier settings.
func (s *Store) PruneTallies(ctx context.Context, id, current string, before time.Time) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM tally WHERE (rule = ? AND time < ?) OR (rule > ? AND rule < ? AND rule <> ?)",
		current, before.UnixMicro(), id+"@", id+"A", current)
	return err
}

// DetectionsByRules returns the detections of the given rules, in the order
// they were noticed.
func (s *Store) DetectionsByRules(ctx context.Context, rules []string) ([]Detection, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	query, args := selectDetections+"WHERE rule IN (?", []any{rules[0]}
	for _, r := range rules[1:] {
		query, args = query+", ?", append(args, r)
	}
	return s.detections(ctx, query+") ORDER BY triggered, id", args...)
}
