package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Kinds of containment.
const (
	IsolateMachine = "machine"
	LockAccount    = "account"
)

// Containment is one machine cut off, or one account locked, for a time.
type Containment struct {
	ID      int64      `json:"id"`
	Kind    string     `json:"kind"`
	Machine string     `json:"machine"` // for an account, the machine or site it belongs to
	Account string     `json:"account,omitempty"`
	Reason  string     `json:"reason"`
	Created time.Time  `json:"created"`
	Until   time.Time  `json:"until"`
	Lifted  *time.Time `json:"lifted,omitempty"`
}

// Active reports whether it is in force at a time.
func (c Containment) Active(at time.Time) bool { return c.Lifted == nil && at.Before(c.Until) }

// Contain records a containment. It reports false when one is already in force.
func (s *Store) Contain(ctx context.Context, c Containment, length time.Duration) (bool, error) {
	now := time.Now()
	return s.acted(ctx, "contained", fmt.Sprintf("for %s: %s", length, c.Reason), `INSERT INTO containments (kind, machine, account, reason, created, until)
		SELECT ?1, ?2, ?3, ?4, ?5, ?6 WHERE NOT EXISTS (SELECT 1 FROM containments
			WHERE kind = ?1 AND machine = ?2 AND account = ?3 AND lifted IS NULL AND until > ?5)
		RETURNING kind || ' ' || machine || ' ' || account`,
		c.Kind, c.Machine, c.Account, c.Reason, now.UnixMicro(), now.Add(length).UnixMicro())
}

// Release undoes a containment that is in force. It reports whether there was one.
func (s *Store) Release(ctx context.Context, id int64) (bool, error) {
	return s.acted(ctx, "released", fmt.Sprintf("containment %d", id), "UPDATE containments SET lifted = ?1 WHERE id = ?2 AND lifted IS NULL AND until > ?1 RETURNING kind || ' ' || machine || ' ' || account", time.Now().UnixMicro(), id)
}

// Containments returns those in force, then the latest others, up to limit.
func (s *Store) Containments(ctx context.Context, limit int) ([]Containment, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, machine, account, reason, created, until, lifted FROM containments
		ORDER BY (lifted IS NULL AND until > ?) DESC, id DESC LIMIT ?`, time.Now().UnixMicro(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Containment{}
	for rows.Next() {
		var c Containment
		var created, until int64
		var lifted sql.NullInt64
		if err := rows.Scan(&c.ID, &c.Kind, &c.Machine, &c.Account, &c.Reason, &created, &until, &lifted); err != nil {
			return nil, err
		}
		c.Created, c.Until = time.UnixMicro(created).UTC(), time.UnixMicro(until).UTC()
		if lifted.Valid {
			t := time.UnixMicro(lifted.Int64).UTC()
			c.Lifted = &t
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SenderNames lists the machines that may send us logs.
func (s *Store) SenderNames(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT name FROM senders ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

// Effect is what a containment would interrupt, judged from the last day.
type Effect struct {
	Requests int      `json:"requests"` // web requests to the sites in the last hour
	Accounts int      `json:"accounts"` // accounts that signed in
	Places   []string `json:"places"`   // some addresses the account signed in from
}

// EffectOf looks at the sites, and at one account on them when it is named.
func (s *Store) EffectOf(ctx context.Context, sites []string, account string) (Effect, error) {
	e := Effect{Places: []string{}}
	day, hour := time.Now().Add(-24*time.Hour).UnixMicro(), time.Now().Add(-time.Hour).UnixMicro()
	for _, site := range sites {
		var requests, accounts int
		if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM events WHERE time >= ? AND host = ? AND kind = 'web'", hour, site).Scan(&requests); err != nil {
			return e, err
		}
		if err := s.db.QueryRowContext(ctx, `SELECT count(DISTINCT user) FROM events WHERE time >= ? AND host = ? AND kind = 'app' AND user <> ''
			AND details ->> 'action' = 'sign-in' AND details ->> 'result' = 'success'`, day, site).Scan(&accounts); err != nil {
			return e, err
		}
		e.Requests += requests
		e.Accounts += accounts
		if account == "" {
			continue
		}
		rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT source FROM events WHERE time >= ? AND host = ? AND user = ? AND kind = 'app'
			AND details ->> 'result' = 'success' LIMIT 10`, day, site, account)
		if err != nil {
			return e, err
		}
		for rows.Next() {
			var source []byte
			if err := rows.Scan(&source); err != nil {
				rows.Close()
				return e, err
			}
			e.Places = append(e.Places, address(source).String())
		}
		if err := rows.Close(); err != nil {
			return e, err
		}
	}
	return e, nil
}
