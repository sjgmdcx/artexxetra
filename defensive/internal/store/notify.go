package store

import (
	"context"
	"database/sql"
	"time"
)

// Channel is how delivery to one place stands.
type Channel struct {
	Name    string     `json:"name"`
	Waiting int        `json:"waiting"`         // alerts not yet delivered
	Sent    *time.Time `json:"sent,omitempty"`  // the last delivery
	Error   string     `json:"error,omitempty"` // why the last attempt failed
}

// SetChannels makes the channels those named. A new one starts from the next
// alert, so that turning it on does not send all the old ones. One that is no
// longer named is forgotten, with what was waiting for it.
func (s *Store) SetChannels(ctx context.Context, names []string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		keep := map[string]bool{}
		for _, name := range names {
			keep[name] = true
			if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO channels (name, seen) SELECT ?, coalesce(max(id), 0) FROM alerts", name); err != nil {
				return err
			}
		}
		rows, err := tx.QueryContext(ctx, "SELECT name FROM channels")
		if err != nil {
			return err
		}
		defer rows.Close()
		var gone []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			if !keep[name] {
				gone = append(gone, name)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, name := range gone {
			if _, err := tx.ExecContext(ctx, "DELETE FROM channels WHERE name = ?", name); err != nil {
				return err
			}
		}
		return nil
	})
}

// QueueAlerts puts each alert a channel has not seen in its queue.
func (s *Store) QueueAlerts(ctx context.Context, channel string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO deliveries (channel, alert)
			SELECT c.name, a.id FROM channels c JOIN alerts a ON a.id > c.seen WHERE c.name = ?`, channel); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE channels SET seen = max(seen, (SELECT coalesce(max(id), 0) FROM alerts)) WHERE name = ?", channel)
		return err
	})
}

// NextDelivery returns the alert to send now: the one tried least, so that one
// a place will not take does not hold up the rest.
func (s *Store) NextDelivery(ctx context.Context, channel string) (Alert, bool, error) {
	alerts, err := s.alerts(ctx, `SELECT a.id, source, severity, first, last, closed, reason, status, owner FROM deliveries d
		JOIN alerts a ON a.id = d.alert WHERE d.channel = ? ORDER BY d.attempts, a.id LIMIT 1`, channel)
	if err != nil || len(alerts) == 0 {
		return Alert{}, false, err
	}
	return alerts[0], true, nil
}

// Delivered records that an alert arrived.
func (s *Store) Delivered(ctx context.Context, channel string, alert int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM deliveries WHERE channel = ? AND alert = ?", channel, alert); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE channels SET sent = ?, error = '' WHERE name = ?", time.Now().UnixMicro(), channel)
		return err
	})
}

// NotDelivered records that an attempt failed. The alert stays in the queue.
func (s *Store) NotDelivered(ctx context.Context, channel string, alert int64, why string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE deliveries SET attempts = attempts + 1 WHERE channel = ? AND alert = ?", channel, alert); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE channels SET error = ? WHERE name = ?", why, channel)
		return err
	})
}

// Channels says how delivery stands, by name.
func (s *Store) Channels(ctx context.Context) ([]Channel, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, (SELECT count(*) FROM deliveries WHERE channel = name), sent, error
		FROM channels ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	all := []Channel{}
	for rows.Next() {
		var c Channel
		var sent int64
		if err := rows.Scan(&c.Name, &c.Waiting, &sent, &c.Error); err != nil {
			return nil, err
		}
		if sent != 0 {
			t := time.UnixMicro(sent).UTC()
			c.Sent = &t
		}
		all = append(all, c)
	}
	return all, rows.Err()
}
