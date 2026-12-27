package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Stop is the emergency stop while it is on.
type Stop struct {
	Since  time.Time `json:"since"`
	Reason string    `json:"reason"`
}

// Stopped returns the emergency stop, or nil when it is off.
func (s *Store) Stopped(ctx context.Context) (*Stop, error) {
	var since int64
	var stop Stop
	err := s.db.QueryRowContext(ctx, "SELECT since, reason FROM stops WHERE ended IS NULL LIMIT 1").Scan(&since, &stop.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	stop.Since = time.UnixMicro(since).UTC()
	return &stop, nil
}

// StartStop turns the emergency stop on. It reports false when it is on already.
func (s *Store) StartStop(ctx context.Context, reason string) (bool, error) {
	return s.acted(ctx, "emergency stop on", reason, `INSERT INTO stops (since, reason)
		SELECT ?1, ?2 WHERE NOT EXISTS (SELECT 1 FROM stops WHERE ended IS NULL) RETURNING 'all automated response'`,
		time.Now().UnixMicro(), reason)
}

// EndStop turns it off. It reports false when it is off already.
func (s *Store) EndStop(ctx context.Context) (bool, error) {
	return s.acted(ctx, "emergency stop off", "", "UPDATE stops SET ended = ? WHERE ended IS NULL RETURNING 'all automated response'",
		time.Now().UnixMicro())
}

// Released reports whether, since a time, something that was held back may
// apply again: the stop ended, or a protection ran out or was taken away.
func (s *Store) Released(ctx context.Context, since time.Time) (bool, error) {
	var released bool
	err := s.db.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM actions WHERE at > ?1 AND action IN ('emergency stop off', 'removed protection from blocking', 'set shared service list'))
		OR EXISTS (SELECT 1 FROM known_good WHERE until > ?1 AND until <= ?2)`, since.UnixMicro(), time.Now().UnixMicro()).Scan(&released)
	return released, err
}
