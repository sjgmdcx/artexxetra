package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// EventsAfter returns up to limit events from the given time, in the order they
// were stored, starting after the id. It is for reading through all of them.
func (s *Store) EventsAfter(ctx context.Context, after int64, from, to time.Time, limit int) ([]event.Event, error) {
	// The plus keeps SQLite walking by id, not by time.
	rows, err := s.db.QueryContext(ctx, `SELECT id, time, kind, source, host, user, details FROM events
		WHERE id > ? AND +time >= ? AND +time < ? ORDER BY id LIMIT ?`, after, from.UnixMicro(), to.UnixMicro(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEvents(rows)
}

// Hunted reports whether past events have been searched for this indicator.
func (s *Store) Hunted(ctx context.Context, kind, value string) (done bool, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM hunted WHERE kind = ? AND value = ?)", kind, value).Scan(&done)
	return done, err
}

// SetHunted records indicators, given as kind and value, as searched for.
func (s *Store) SetHunted(ctx context.Context, indicators [][2]string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		for _, i := range indicators {
			if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO hunted (kind, value) VALUES (?, ?)", i[0], i[1]); err != nil {
				return err
			}
		}
		return nil
	})
}
