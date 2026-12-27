package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// What is done when a rule fires.
const (
	PolicyNotify = "notify" // nothing beyond the alert, which is the default
	PolicyDry    = "dry"    // note what would have been blocked
	PolicyAsk    = "ask"    // propose a block for a person to approve
	PolicyAct    = "act"    // block without a person
)

// What was decided about one source.
const (
	DecidedBlock = "blocked"
	DecidedWould = "would block"
	DecidedAsk   = "asked"
	DecidedHeld  = "held"
)

// Policy is what one rule may do by itself.
type Policy struct {
	Rule    string    `json:"rule"`
	Mode    string    `json:"mode"`
	Minutes int       `json:"minutes"` // how long a block it makes lasts
	Since   time.Time `json:"since"`   // when the mode was set
}

// Decision is what was done, or would have been, about one source.
type Decision struct {
	ID      int64     `json:"id"`
	At      time.Time `json:"at"`
	Rule    string    `json:"rule"`
	Source  string    `json:"source"`
	Outcome string    `json:"outcome"`
	Detail  string    `json:"detail,omitempty"`
}

// Policies returns every rule that does more, or once did, than notify.
func (s *Store) Policies(ctx context.Context) ([]Policy, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT rule, mode, minutes, since FROM policies ORDER BY rule")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Policy{}
	for rows.Next() {
		var p Policy
		var since int64
		if err := rows.Scan(&p.Rule, &p.Mode, &p.Minutes, &since); err != nil {
			return nil, err
		}
		p.Since = time.UnixMicro(since).UTC()
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetPolicy saves one. since is kept when the mode does not change.
func (s *Store) SetPolicy(ctx context.Context, p Policy) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO policies (rule, mode, minutes, since) VALUES (?, ?, ?, ?)
			ON CONFLICT (rule) DO UPDATE SET minutes = excluded.minutes,
				since = CASE WHEN mode = excluded.mode THEN since ELSE excluded.since END, mode = excluded.mode`,
			p.Rule, p.Mode, p.Minutes, time.Now().UnixMicro()); err != nil {
			return err
		}
		return s.record(ctx, tx, "set automatic response", p.Rule, fmt.Sprintf("%s, %d minutes", p.Mode, p.Minutes))
	})
}

// Decide notes a decision.
func (s *Store) Decide(ctx context.Context, d Decision) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO decisions (at, rule, source, outcome, detail) VALUES (?, ?, ?, ?, ?)",
		time.Now().UnixMicro(), d.Rule, d.Source, d.Outcome, d.Detail)
	return err
}

// DecidedSince reports whether a rule has already been answered about a source.
func (s *Store) DecidedSince(ctx context.Context, rule, source string, since time.Time) (bool, error) {
	var found bool
	err := s.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM decisions WHERE rule = ? AND source = ? AND at >= ?)",
		rule, source, since.UnixMicro()).Scan(&found)
	return found, err
}

// BlockedSince counts the blocks made without a person.
func (s *Store) BlockedSince(ctx context.Context, since time.Time) (n int, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT count(*) FROM decisions WHERE outcome = ? AND at >= ?", DecidedBlock, since.UnixMicro()).Scan(&n)
	return n, err
}

// Decisions returns the latest, newest first.
func (s *Store) Decisions(ctx context.Context, limit int) ([]Decision, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, at, rule, source, outcome, detail FROM decisions ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Decision{}
	for rows.Next() {
		var d Decision
		var at int64
		if err := rows.Scan(&d.ID, &at, &d.Rule, &d.Source, &d.Outcome, &d.Detail); err != nil {
			return nil, err
		}
		d.At = time.UnixMicro(at).UTC()
		out = append(out, d)
	}
	return out, rows.Err()
}

// FalseAlarmsSince counts alerts holding a rule that were closed as false
// alarms after a time.
func (s *Store) FalseAlarmsSince(ctx context.Context, rule string, since time.Time) (n int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT count(DISTINCT a.id) FROM alerts a
		JOIN alert_detections l ON l.alert = a.id JOIN detections d ON d.id = l.detection
		WHERE d.rule = ? AND a.closed >= ? AND a.reason LIKE 'False alarm%'`, rule, since.UnixMicro()).Scan(&n)
	return n, err
}

// DetectionsOf returns what a rule has noticed since a time, oldest first.
func (s *Store) DetectionsOf(ctx context.Context, rule string, since time.Time) ([]Detection, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT source, details, last FROM detections WHERE rule = ? AND last >= ? ORDER BY last, id LIMIT 1000",
		rule, since.UnixMicro())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Detection
	for rows.Next() {
		d := Detection{Rule: rule}
		var details []byte
		var last int64
		if err := rows.Scan(&d.Source, &details, &last); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(details, &d.DetectionDetails); err != nil {
			return nil, errors.Join(errors.New("a detection could not be read"), err)
		}
		d.Last = time.UnixMicro(last).UTC()
		out = append(out, d)
	}
	return out, rows.Err()
}
