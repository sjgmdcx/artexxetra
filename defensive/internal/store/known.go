package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// The kinds of thing that are known to be good.
const (
	KnownOwn    = "own"    // our own ranges
	KnownShared = "shared" // a service many people come through
	KnownTest   = "test"   // where an authorised test comes from
)

// Known is one address or network that must not be blocked.
type Known struct {
	ID     int64  `json:"id"`
	Kind   string `json:"kind"`
	Prefix string `json:"prefix"`
	// Name says what it is. For a shared service it is the name of the list, and
	// for a test, who runs it and under what authority.
	Name   string     `json:"name"`
	Starts time.Time  `json:"starts"`
	Until  *time.Time `json:"until,omitempty"`
}

// Active reports whether the entry protects at a time.
func (k Known) Active(at time.Time) bool {
	return !at.Before(k.Starts) && (k.Until == nil || at.Before(*k.Until))
}

const addKnown = "INSERT INTO known_good (kind, prefix, low, name, starts, until) VALUES (?, ?, ?, ?, ?, ?)"

func until(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.UnixMicro()
}

// AddKnown records an entry.
func (s *Store) AddKnown(ctx context.Context, k Known) error {
	p, err := netip.ParsePrefix(k.Prefix)
	if err != nil {
		return err
	}
	low, _ := sourceRange(p)
	detail := k.Kind + ": " + k.Name
	if k.Until != nil {
		detail += fmt.Sprintf(", from %s until %s", k.Starts.UTC().Format(time.RFC3339), k.Until.UTC().Format(time.RFC3339))
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, addKnown, k.Kind, k.Prefix, low, k.Name, k.Starts.UnixMicro(), until(k.Until)); err != nil {
			return err
		}
		return s.record(ctx, tx, "protected from blocking", k.Prefix, detail)
	})
}

// RemoveKnown ends an entry. It reports whether there was one.
func (s *Store) RemoveKnown(ctx context.Context, id int64) (bool, error) {
	return s.acted(ctx, "removed protection from blocking", fmt.Sprintf("entry %d", id),
		"UPDATE known_good SET removed = ? WHERE id = ? AND removed IS NULL RETURNING prefix", time.Now().UnixMicro(), id)
}

// SetShared replaces a named list of shared services. No prefixes removes it.
func (s *Store) SetShared(ctx context.Context, name string, prefixes []netip.Prefix) error {
	now := time.Now().UnixMicro()
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM known_good WHERE kind = ? AND name = ?", KnownShared, name); err != nil {
			return err
		}
		add, err := tx.PrepareContext(ctx, addKnown)
		if err != nil {
			return err
		}
		defer add.Close()
		for _, p := range prefixes {
			low, _ := sourceRange(p)
			if _, err := add.ExecContext(ctx, KnownShared, p.String(), low, name, now, 0); err != nil {
				return err
			}
		}
		return s.record(ctx, tx, "set shared service list", name, fmt.Sprintf("%d addresses and networks", len(prefixes)))
	})
}

// SharedName returns the name of a shared service list that holds any of an
// address or network, or "".
func (s *Store) SharedName(ctx context.Context, p netip.Prefix) (string, error) {
	// An entry overlaps p if it holds p, or starts inside it.
	low, high := sourceRange(p)
	args := []any{KnownShared, low, high}
	for bits := 0; bits <= p.Bits(); bits++ {
		wider, err := p.Addr().Prefix(bits)
		if err != nil {
			return "", err
		}
		args = append(args, wider.String())
	}
	var name string
	// +kind keeps SQLite to the address indexes, as most rows are shared ones.
	err := s.db.QueryRowContext(ctx, `SELECT name FROM known_good WHERE +kind = ? AND (low BETWEEN ? AND ? OR prefix IN (`+
		strings.Repeat("?,", p.Bits())+`?)) LIMIT 1`, args...).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return name, err
}

// SharedList is an imported list of shared services.
type SharedList struct {
	Name    string `json:"name"`
	Entries int    `json:"entries"`
}

// SharedLists names the imported lists.
func (s *Store) SharedLists(ctx context.Context) ([]SharedList, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT name, count(*) FROM known_good WHERE kind = ? GROUP BY name ORDER BY name", KnownShared)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SharedList{}
	for rows.Next() {
		var l SharedList
		if err := rows.Scan(&l.Name, &l.Entries); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// Known returns our own ranges and the tests that have not been removed or run
// out, including tests still to start.
func (s *Store) Known(ctx context.Context) ([]Known, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, prefix, name, starts, until FROM known_good
		WHERE kind IN (?, ?) AND removed IS NULL AND (until = 0 OR until > ?) ORDER BY kind DESC, id DESC`,
		KnownOwn, KnownTest, time.Now().UnixMicro())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Known{}
	for rows.Next() {
		var k Known
		var starts, end int64
		if err := rows.Scan(&k.ID, &k.Kind, &k.Prefix, &k.Name, &starts, &end); err != nil {
			return nil, err
		}
		k.Starts = time.UnixMicro(starts).UTC()
		if end != 0 {
			t := time.UnixMicro(end).UTC()
			k.Until = &t
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// Closed counts how earlier alerts were closed, by how the reason begins.
type Closed struct {
	False    int `json:"false"`    // false alarms
	Expected int `json:"expected"` // expected activity, such as our own testing
}

// History is what closing earlier alerts said about a source and about rules.
type History struct {
	Sources map[string]Closed
	Rules   map[string]Closed
}

// The console starts each closing reason with one of these.
const counts = `count(DISTINCT CASE WHEN a.reason LIKE 'False alarm%' THEN a.id END),
	count(DISTINCT CASE WHEN a.reason LIKE 'Expected activity%' THEN a.id END)`

// History counts the closed alerts that were false alarms or expected.
func (s *Store) History(ctx context.Context) (History, error) {
	h := History{Sources: map[string]Closed{}, Rules: map[string]Closed{}}
	read := func(into map[string]Closed, query string) error {
		rows, err := s.db.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var key string
			var c Closed
			if err := rows.Scan(&key, &c.False, &c.Expected); err != nil {
				return err
			}
			if c != (Closed{}) {
				into[key] = c
			}
		}
		return rows.Err()
	}
	if err := read(h.Sources, "SELECT a.source, "+counts+" FROM alerts a WHERE a.closed IS NOT NULL GROUP BY a.source"); err != nil {
		return h, err
	}
	return h, read(h.Rules, "SELECT d.rule, "+counts+` FROM alerts a
		JOIN alert_detections l ON l.alert = a.id JOIN detections d ON d.id = l.detection
		WHERE a.closed IS NOT NULL GROUP BY d.rule`)
}
