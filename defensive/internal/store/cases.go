package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"time"
)

// Where the work on an open alert has got to. A closed alert is finished.
const (
	StatusNew           = "new"
	StatusInvestigating = "investigating"
	StatusWaiting       = "waiting"
)

// CaseEntry is one thing that happened to an alert.
type CaseEntry struct {
	At     time.Time `json:"at"`
	By     string    `json:"by,omitempty"`
	Kind   string    `json:"kind"`
	Detail string    `json:"detail,omitempty"`
}

// onCase changes an alert, and records it in the record of actions and in the
// alert's own history. The query returns what it changed, or nothing.
func (s *Store) onCase(ctx context.Context, id int64, kind, action, detail, query string, args ...any) (done bool, err error) {
	err = s.write(ctx, func(tx *sql.Tx) error {
		var subject string
		err := tx.QueryRowContext(ctx, query, args...).Scan(&subject)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		done = true
		if _, err := tx.ExecContext(ctx, "INSERT INTO case_log (alert, at, actor, kind, detail) VALUES (?, ?, ?, ?, ?)",
			id, time.Now().UnixMicro(), actorFrom(ctx), kind, detail); err != nil {
			return err
		}
		return s.record(ctx, tx, action, subject, detail)
	})
	return done && err == nil, err
}

const openAlert = " WHERE id = ? AND closed IS NULL RETURNING 'alert ' || id || ' from ' || source"

// SetStatus moves an open alert on. It reports whether it was open.
func (s *Store) SetStatus(ctx context.Context, id int64, status string) (bool, error) {
	stored := status
	if status == StatusNew {
		stored = ""
	}
	return s.onCase(ctx, id, "status", "set alert status", status, "UPDATE alerts SET status = ?"+openAlert, stored, id)
}

// SetOwner says who has an open alert, or with an empty name that nobody does.
func (s *Store) SetOwner(ctx context.Context, id int64, owner string) (bool, error) {
	return s.onCase(ctx, id, "owner", "set alert owner", owner, "UPDATE alerts SET owner = ?"+openAlert, owner, id)
}

// AddNote writes on an alert, open or closed. It reports whether there is one.
func (s *Store) AddNote(ctx context.Context, id int64, note string) (bool, error) {
	return s.onCase(ctx, id, "note", "noted on alert", note, "SELECT 'alert ' || id || ' from ' || source FROM alerts WHERE id = ?", id)
}

// Triaged keeps a model's opinion on an alert's case. It changes nothing else.
func (s *Store) Triaged(ctx context.Context, id int64, opinion string) (bool, error) {
	return s.onCase(ctx, id, "triage", "asked a model about alert", opinion, "SELECT 'alert ' || id || ' from ' || source FROM alerts WHERE id = ?", id)
}

// Investigated keeps what an investigation found on an alert's case.
func (s *Store) Investigated(ctx context.Context, id int64, report string) (bool, error) {
	return s.onCase(ctx, id, "investigation", "investigated alert", report, "SELECT 'alert ' || id || ' from ' || source FROM alerts WHERE id = ?", id)
}

// Asked keeps a question about an alert and the model's answer on its case.
func (s *Store) Asked(ctx context.Context, id int64, exchange string) (bool, error) {
	return s.onCase(ctx, id, "question", "asked a model about alert", exchange, "SELECT 'alert ' || id || ' from ' || source FROM alerts WHERE id = ?", id)
}

// Exported records that a case was taken out, with the hash of what was taken,
// so that a copy can be checked later.
func (s *Store) Exported(ctx context.Context, id int64, hash string) (bool, error) {
	return s.onCase(ctx, id, "exported", "exported case", "SHA-256 "+hash, "SELECT 'alert ' || id || ' from ' || source FROM alerts WHERE id = ?", id)
}

// Case returns one alert, when it was raised, and what people did with it. It
// reports whether there is one.
func (s *Store) Case(ctx context.Context, id int64) (Alert, time.Time, []CaseEntry, bool, error) {
	var none Alert
	found, err := s.alerts(ctx, "SELECT id, source, severity, first, last, closed, reason, status, owner FROM alerts WHERE id = ?", id)
	if err != nil || len(found) == 0 {
		return none, time.Time{}, nil, false, err
	}
	var raised int64
	if err := s.db.QueryRowContext(ctx, "SELECT raised FROM alerts WHERE id = ?", id).Scan(&raised); err != nil {
		return none, time.Time{}, nil, false, err
	}
	rows, err := s.db.QueryContext(ctx, "SELECT at, actor, kind, detail FROM case_log WHERE alert = ? ORDER BY id LIMIT 1000", id)
	if err != nil {
		return none, time.Time{}, nil, false, err
	}
	defer rows.Close()
	entries := []CaseEntry{}
	for rows.Next() {
		var e CaseEntry
		var at int64
		if err := rows.Scan(&at, &e.By, &e.Kind, &e.Detail); err != nil {
			return none, time.Time{}, nil, false, err
		}
		e.At = time.UnixMicro(at).UTC()
		entries = append(entries, e)
	}
	var when time.Time
	if raised > 0 {
		when = time.UnixMicro(raised).UTC()
	}
	return found[0], when, entries, true, rows.Err()
}

// StoredEvent is an event as it is kept, with secrets already masked.
type StoredEvent struct {
	ID      int64           `json:"id"`
	Time    time.Time       `json:"time"`
	Kind    string          `json:"kind"`
	Source  *netip.Addr     `json:"source,omitempty"`
	Host    string          `json:"host"`
	User    string          `json:"user,omitempty"`
	Path    string          `json:"path,omitempty"`
	Status  int             `json:"status,omitempty"`
	Details json.RawMessage `json:"details,omitempty"`
}

// EventsOf says which events to take: those of a source, an account or what a
// machine did, between two times.
type EventsOf struct {
	Source   netip.Prefix
	User     string
	Machine  string
	From, To time.Time
}

// StoredEvents returns up to limit events, oldest first.
func (s *Store) StoredEvents(ctx context.Context, q EventsOf, limit int) ([]StoredEvent, error) {
	query := "SELECT id, time, kind, source, host, user, coalesce(path, ''), coalesce(status, 0), details FROM events WHERE time BETWEEN ? AND ?"
	args := []any{q.From.UnixMicro(), q.To.UnixMicro()}
	switch {
	case q.Source.IsValid():
		first, last := sourceRange(q.Source)
		query += " AND source BETWEEN ? AND ?"
		args = append(args, first, last)
	case q.User != "":
		query += " AND user = ?"
		args = append(args, q.User)
	case q.Machine != "":
		query += " AND kind = 'host' AND host = ?"
		args = append(args, q.Machine)
	default:
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, query+" ORDER BY time, id LIMIT ?", append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StoredEvent{}
	for rows.Next() {
		var e StoredEvent
		var at int64
		var source, details []byte
		if err := rows.Scan(&e.ID, &at, &e.Kind, &source, &e.Host, &e.User, &e.Path, &e.Status, &details); err != nil {
			return nil, err
		}
		e.Time = time.UnixMicro(at).UTC()
		if a := address(source); a.IsValid() {
			e.Source = &a
		}
		if json.Valid(details) {
			e.Details = details
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
