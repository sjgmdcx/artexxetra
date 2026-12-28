package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"time"
)

// Detections from one source belong to one alert while each follows the last
// within this long.
const alertGap = time.Hour

// Alert is related detections, to be looked at together.
type Alert struct {
	ID       int64       `json:"id"`
	Source   string      `json:"source"`
	Severity int         `json:"-"` // 0 is the least
	First    time.Time   `json:"first"`
	Last     time.Time   `json:"last"`
	Closed   *time.Time  `json:"closed,omitempty"`
	Reason   string      `json:"reason,omitempty"`
	Status   string      `json:"status"` // where the work on an open alert has got to
	Owner    string      `json:"owner,omitempty"`
	Evidence []Detection `json:"evidence"`
}

// ActorOf is who an alert is about. A rule that counts per account still names
// the address, when there is only one, so that its alerts join the others.
func ActorOf(d Detection) string {
	if len(d.Addresses) == 1 {
		if a, err := netip.ParseAddr(d.Addresses[0]); err == nil {
			if p := ActorPrefix(a); !p.IsSingleIP() {
				return p.String()
			}
			return a.String()
		}
	}
	return d.Source
}

// GroupAlerts puts each new detection into an open alert, or opens one. A closed
// alert stays closed. Activity after it was closed opens another. severity gives
// each rule's severity.
func (s *Store) GroupAlerts(ctx context.Context, severity map[string]int) error {
	grown := 0
	err := s.write(ctx, func(tx *sql.Tx) error {
		// The detections that are in no alert yet, or have moved on since.
		rows, err := tx.QueryContext(ctx, `SELECT d.id, d.rule, d.source, d.first, d.last, d.details, a.id, a.closed
			FROM detections d
			LEFT JOIN alerts a ON a.id = (SELECT max(alert) FROM alert_detections WHERE detection = d.id)
			WHERE a.id IS NULL OR d.last > CASE WHEN a.closed IS NULL THEN a.last ELSE a.through END
			ORDER BY d.first, d.id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		type pending struct {
			Detection
			alert, closed sql.NullInt64
		}
		var todo []pending
		for rows.Next() {
			var p pending
			var first, last int64
			var details []byte
			if err := rows.Scan(&p.ID, &p.Rule, &p.Source, &first, &last, &details, &p.alert, &p.closed); err != nil {
				return err
			}
			if err := json.Unmarshal(details, &p.DetectionDetails); err != nil {
				return err
			}
			p.First, p.Last = time.UnixMicro(first).UTC(), time.UnixMicro(last).UTC()
			todo = append(todo, p)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		grown = len(todo)
		for _, d := range todo {
			alert := d.alert.Int64
			if !d.alert.Valid || d.closed.Valid {
				source := ActorOf(d.Detection)
				err := tx.QueryRowContext(ctx, `SELECT id FROM alerts WHERE source = ? AND closed IS NULL AND last >= ? AND first <= ? ORDER BY last DESC LIMIT 1`,
					source, d.First.Add(-alertGap).UnixMicro(), d.Last.Add(alertGap).UnixMicro()).Scan(&alert)
				if errors.Is(err, sql.ErrNoRows) {
					var added sql.Result
					if added, err = tx.ExecContext(ctx, "INSERT INTO alerts (source, severity, first, last, raised) VALUES (?, ?, ?, ?, ?)",
						source, severity[d.Rule], d.First.UnixMicro(), d.Last.UnixMicro(), time.Now().UnixMicro()); err == nil {
						alert, err = added.LastInsertId()
					}
				}
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO alert_detections (alert, detection) VALUES (?, ?)", alert, d.ID); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, "UPDATE alerts SET severity = max(severity, ?), first = min(first, ?), last = max(last, ?) WHERE id = ?",
				severity[d.Rule], d.First.UnixMicro(), d.Last.UnixMicro(), alert); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && grown > 0 {
		signal(s.grown)
	}
	return err
}

// Alerts returns open alerts, most severe and then latest first, followed by
// those closed most recently.
func (s *Store) Alerts(ctx context.Context, limit int) ([]Alert, error) {
	return s.alerts(ctx, `SELECT id, source, severity, first, last, closed, reason, status, owner FROM alerts
		ORDER BY closed IS NOT NULL, closed DESC, severity DESC, last DESC, id DESC LIMIT ?`, limit)
}

// alerts reads those a query selects, with their evidence.
func (s *Store) alerts(ctx context.Context, query string, args ...any) ([]Alert, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	alerts := []Alert{}
	for rows.Next() {
		var a Alert
		var first, last int64
		var closed sql.NullInt64
		if err := rows.Scan(&a.ID, &a.Source, &a.Severity, &first, &last, &closed, &a.Reason, &a.Status, &a.Owner); err != nil {
			return nil, err
		}
		if a.Status == "" {
			a.Status = StatusNew
		}
		a.First, a.Last = time.UnixMicro(first).UTC(), time.UnixMicro(last).UTC()
		if closed.Valid {
			t := time.UnixMicro(closed.Int64).UTC()
			a.Closed = &t
		}
		alerts = append(alerts, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range alerts {
		alerts[i].Evidence, err = s.detections(ctx, selectDetections+
			"WHERE id IN (SELECT detection FROM alert_detections WHERE alert = ?) ORDER BY first, id LIMIT 100", alerts[i].ID)
		if err != nil {
			return nil, err
		}
	}
	return alerts, nil
}

// CloseAlert closes an open alert with a reason. It reports whether there was one.
func (s *Store) CloseAlert(ctx context.Context, id int64, reason string) (bool, error) {
	return s.onCase(ctx, id, "closed", "closed alert", reason, "UPDATE alerts SET closed = ?, through = last, reason = ? WHERE id = ? AND closed IS NULL RETURNING 'alert ' || id || ' from ' || source",
		time.Now().UnixMicro(), reason, id)
}

// ReopenAlert opens a closed alert again. It reports whether there was one.
func (s *Store) ReopenAlert(ctx context.Context, id int64) (bool, error) {
	return s.onCase(ctx, id, "reopened", "reopened alert", "", "UPDATE alerts SET closed = NULL, through = NULL, reason = '' WHERE id = ? AND closed IS NOT NULL RETURNING 'alert ' || id || ' from ' || source", id)
}

func (s *Store) changed(ctx context.Context, query string, args ...any) (bool, error) {
	result, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n > 0, err
}
