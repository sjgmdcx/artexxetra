package store

import (
	"context"
	"net/netip"
	"time"
)

// SetApart keeps an alert out of linked attacks, or lets it back in. It reports
// whether there is such an alert.
func (s *Store) SetApart(ctx context.Context, alert int64, apart bool) (bool, error) {
	if !apart {
		return s.acted(ctx, "let alert back into linked attacks", "", "DELETE FROM apart WHERE alert = ? RETURNING 'alert ' || alert", alert)
	}
	return s.acted(ctx, "kept alert out of linked attacks", "", "INSERT OR REPLACE INTO apart (alert, at) SELECT id, ? FROM alerts WHERE id = ? RETURNING 'alert ' || alert", time.Now().UnixMicro(), alert)
}

// Apart returns the alerts a person has split off.
func (s *Store) Apart(ctx context.Context) (map[int64]bool, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT alert FROM apart")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apart := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		apart[id] = true
	}
	return apart, rows.Err()
}

// SignedInDuring returns the accounts that an address used successfully on a
// site between two times, and the sessions it used them in.
func (s *Store) SignedInDuring(ctx context.Context, p netip.Prefix, host string, from, to time.Time) (accounts, sessions []string, err error) {
	low, high := sourceRange(p)
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT user, coalesce(details ->> 'session', '') FROM events INDEXED BY events_source
		WHERE source BETWEEN ? AND ? AND host = ? AND time BETWEEN ? AND ? AND kind = 'app' AND details ->> 'result' = 'success' LIMIT 50`,
		low, high, host, from.UnixMicro(), to.UnixMicro())
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var account, session string
		if err := rows.Scan(&account, &session); err != nil {
			return nil, nil, err
		}
		if account != "" {
			accounts = append(accounts, account)
		}
		if session != "" {
			sessions = append(sessions, session)
		}
	}
	return accounts, sessions, rows.Err()
}
