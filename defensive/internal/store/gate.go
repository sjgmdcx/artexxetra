package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Held is a tool call that waits, or waited, for a person.
type Held struct {
	ID        int64      `json:"id"`
	Agent     string     `json:"agent"`
	Tool      string     `json:"tool"`
	Arguments string     `json:"arguments"` // with secrets masked
	Asked     time.Time  `json:"asked"`
	State     string     `json:"state"` // waiting, approved, refused or used
	Decided   *time.Time `json:"decided,omitempty"`
}

// HoldCall looks for a person's answer to this exact call. An approval is used
// up by the call it lets through, and is good for the time given. Without one,
// the call is noted as waiting.
func (s *Store) HoldCall(ctx context.Context, hash, agent, tool, arguments string, goodFor time.Duration) (id int64, approved bool, err error) {
	err = s.write(ctx, func(tx *sql.Tx) error {
		var state string
		var decided sql.NullInt64
		err := tx.QueryRowContext(ctx, "SELECT id, state, decided FROM held_calls WHERE hash = ? ORDER BY id DESC LIMIT 1", hash).Scan(&id, &state, &decided)
		switch {
		case err != nil && err != sql.ErrNoRows:
			return err
		case state == "waiting":
			return nil
		case state == "approved" && time.Since(time.UnixMicro(decided.Int64)) < goodFor:
			approved = true
			if _, err := tx.ExecContext(ctx, "UPDATE held_calls SET state = 'used' WHERE id = ?", id); err != nil {
				return err
			}
			return s.record(By(ctx, "agent gate"), tx, "let approved call through", fmt.Sprintf("call %d by %s to %s, %s", id, agent, tool, hash), "")
		case state == "refused" && time.Since(time.UnixMicro(decided.Int64)) < goodFor:
			return nil // no need to ask again straight away
		}
		result, err := tx.ExecContext(ctx, "INSERT INTO held_calls (hash, agent, tool, arguments, asked, state) VALUES (?, ?, ?, ?, ?, 'waiting')",
			hash, agent, tool, arguments, time.Now().UnixMicro())
		if err != nil {
			return err
		}
		if id, err = result.LastInsertId(); err != nil {
			return err
		}
		return s.record(By(ctx, "agent gate"), tx, "held tool call", fmt.Sprintf("call %d by %s to %s, %s", id, agent, tool, hash), "")
	})
	return id, approved, err
}

// HeldCalls returns the newest held calls, those waiting first.
func (s *Store) HeldCalls(ctx context.Context) ([]Held, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, agent, tool, arguments, asked, state, decided FROM held_calls
		ORDER BY state != 'waiting', id DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Held{}
	for rows.Next() {
		var h Held
		var asked int64
		var decided sql.NullInt64
		if err := rows.Scan(&h.ID, &h.Agent, &h.Tool, &h.Arguments, &asked, &h.State, &decided); err != nil {
			return nil, err
		}
		h.Asked = time.UnixMicro(asked).UTC()
		if decided.Valid {
			t := time.UnixMicro(decided.Int64).UTC()
			h.Decided = &t
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// DecideCall records a person's answer to a waiting call. It reports whether
// there was one.
func (s *Store) DecideCall(ctx context.Context, id int64, approve bool) (bool, error) {
	state := "refused"
	if approve {
		state = "approved"
	}
	// The arguments can hold secrets, so the hash of the call stands for them.
	return s.acted(ctx, state+" tool call", "", `UPDATE held_calls SET state = ?, decided = ? WHERE id = ? AND state = 'waiting'
		RETURNING 'call ' || id || ' by ' || agent || ' to ' || tool || ', ' || hash`, state, time.Now().UnixMicro(), id)
}
