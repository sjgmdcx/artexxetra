package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/intel"
)

// Indicator is one threat indicator, and the feed that gave it.
type Indicator struct {
	intel.Indicator
	Feed string
}

// SaveIndicators stores what a feed held, replacing what is known of the same
// objects, unless that is newer. Ones that ended before stale are dropped.
func (s *Store) SaveIndicators(ctx context.Context, feed string, f intel.Feed, stale time.Time) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		newer := map[string]bool{}
		for id, modified := range f.Replaced {
			var known int64
			if err := tx.QueryRowContext(ctx, "SELECT coalesce(max(modified), 0) FROM indicators WHERE id = ?", id).Scan(&known); err != nil {
				return err
			}
			if known > modified.UnixMicro() {
				newer[id] = true
				continue
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM indicators WHERE id = ?", id); err != nil {
				return err
			}
		}
		for _, i := range f.Indicators {
			if newer[i.ID] {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO indicators (id, kind, value, port, name, feed, modified, starts, ends)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, i.ID, i.Kind, i.Value, i.Port, i.Name, feed, i.Modified.UnixMicro(), i.From.UnixMicro(), i.Until.UnixMicro()); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM indicators WHERE ends < ?", stale.UnixMicro())
		return err
	})
}

// Indicators returns those that had not ended at since.
func (s *Store) Indicators(ctx context.Context, since time.Time) ([]Indicator, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, kind, value, port, name, feed, starts, ends FROM indicators WHERE ends > ? ORDER BY id", since.UnixMicro())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Indicator
	for rows.Next() {
		var i Indicator
		var from, until int64
		if err := rows.Scan(&i.ID, &i.Kind, &i.Value, &i.Port, &i.Name, &i.Feed, &from, &until); err != nil {
			return nil, err
		}
		i.From, i.Until = time.UnixMicro(from).UTC(), time.UnixMicro(until).UTC()
		out = append(out, i)
	}
	return out, rows.Err()
}

// HasIndicators reports whether any had not ended at since.
func (s *Store) HasIndicators(ctx context.Context, since time.Time) (has bool, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM indicators WHERE ends > ?)", since.UnixMicro()).Scan(&has)
	return has, err
}
