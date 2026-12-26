package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"time"
)

// Block is one source refused, or challenged, for a time.
type Block struct {
	ID      int64      `json:"id"`
	Source  string     `json:"source"` // an address, or an IPv6 /64 network
	Reason  string     `json:"reason"`
	Created time.Time  `json:"created"`
	Until   time.Time  `json:"until"`
	Lifted  *time.Time `json:"lifted,omitempty"`
	// Challenge asks the source to prove it is a person, in place of refusing
	// it. Only blockers that can show a challenge apply these.
	Challenge bool `json:"challenge,omitempty"`
}

// Active reports whether the block is in force at a time.
func (b Block) Active(at time.Time) bool { return b.Lifted == nil && at.Before(b.Until) }

// AddBlock records a block, and ends a challenge of the source, which it
// replaces. It reports false when the source is already blocked.
func (s *Store) AddBlock(ctx context.Context, source, reason string, length time.Duration) (bool, error) {
	_, err := s.acted(ctx, "ended challenge", "to block it", "UPDATE blocks SET lifted = ?1 WHERE source = ?2 AND challenge = 1 AND lifted IS NULL AND until > ?1 RETURNING source",
		time.Now().UnixMicro(), source)
	if err != nil {
		return false, err
	}
	return s.addBlock(ctx, source, reason, length, false)
}

// AddChallenge records a challenge. It reports false when the source is already
// challenged or blocked.
func (s *Store) AddChallenge(ctx context.Context, source, reason string, length time.Duration) (bool, error) {
	return s.addBlock(ctx, source, reason, length, true)
}

func (s *Store) addBlock(ctx context.Context, source, reason string, length time.Duration, challenge bool) (bool, error) {
	now := time.Now()
	action := "blocked"
	if challenge {
		action = "challenged"
	}
	return s.acted(ctx, action, fmt.Sprintf("for %s: %s", length, reason), `INSERT INTO blocks (source, reason, created, until, challenge)
		SELECT ?1, ?2, ?3, ?4, ?5 WHERE NOT EXISTS (SELECT 1 FROM blocks WHERE source = ?1 AND lifted IS NULL AND until > ?3)
		RETURNING source`,
		source, reason, now.UnixMicro(), now.Add(length).UnixMicro(), challenge)
}

// LiftBlock undoes a block that is in force. It reports whether there was one.
func (s *Store) LiftBlock(ctx context.Context, id int64) (bool, error) {
	now := time.Now().UnixMicro()
	return s.acted(ctx, "lifted block", fmt.Sprintf("block %d", id), "UPDATE blocks SET lifted = ?1 WHERE id = ?2 AND lifted IS NULL AND until > ?1 RETURNING source", now, id)
}

// Blocks returns those in force, then the latest others up to limit in all.
func (s *Store) Blocks(ctx context.Context, limit int) ([]Block, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, source, reason, created, until, lifted, challenge FROM blocks
		ORDER BY (lifted IS NULL AND until > ?) DESC, id DESC LIMIT ?`, time.Now().UnixMicro(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	blocks := []Block{}
	for rows.Next() {
		var b Block
		var created, until int64
		var lifted sql.NullInt64
		if err := rows.Scan(&b.ID, &b.Source, &b.Reason, &created, &until, &lifted, &b.Challenge); err != nil {
			return nil, err
		}
		b.Created, b.Until = time.UnixMicro(created).UTC(), time.UnixMicro(until).UTC()
		if lifted.Valid {
			t := time.UnixMicro(lifted.Int64).UTC()
			b.Lifted = &t
		}
		blocks = append(blocks, b)
	}
	return blocks, rows.Err()
}

// Use is what else an address has been seen doing, to judge who a block would affect.
type Use struct {
	Accounts []string `json:"accounts"` // some accounts that signed in from it in 7 days
	SignedIn int      `json:"signedIn"` // how many did
	Requests int      `json:"requests"` // web requests answered normally in 24 hours
	Browsers int      `json:"browsers"` // different User-Agents among them
	Sites    []string `json:"sites"`    // the sites they were to
}

const signedIn = `FROM events INDEXED BY events_source WHERE source BETWEEN ? AND ? AND time >= ?
	AND kind = 'app' AND user <> '' AND details ->> 'action' = 'sign-in' AND details ->> 'result' = 'success'`

const answered = `FROM events INDEXED BY events_source WHERE source BETWEEN ? AND ? AND time >= ?
	AND kind = 'web' AND status BETWEEN 200 AND 399`

// UseOf returns what a source has been seen doing lately.
func (s *Store) UseOf(ctx context.Context, p netip.Prefix) (Use, error) {
	u := Use{Accounts: []string{}, Sites: []string{}}
	low, high := sourceRange(p)
	week, day := time.Now().Add(-7*24*time.Hour).UnixMicro(), time.Now().Add(-24*time.Hour).UnixMicro()
	if err := s.db.QueryRowContext(ctx, "SELECT count(DISTINCT user) "+signedIn, low, high, week).Scan(&u.SignedIn); err != nil {
		return u, err
	}
	if err := s.db.QueryRowContext(ctx, "SELECT count(*), count(DISTINCT details ->> 'userAgent') "+answered, low, high, day).
		Scan(&u.Requests, &u.Browsers); err != nil {
		return u, err
	}
	list := func(into *[]string, query string, since int64) error {
		rows, err := s.db.QueryContext(ctx, query, low, high, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var text string
			if err := rows.Scan(&text); err != nil {
				return err
			}
			*into = append(*into, text)
		}
		return rows.Err()
	}
	if err := list(&u.Accounts, "SELECT DISTINCT user "+signedIn+" ORDER BY user LIMIT 10", week); err != nil {
		return u, err
	}
	return u, list(&u.Sites, "SELECT DISTINCT host "+answered+" ORDER BY host LIMIT 10", day)
}
