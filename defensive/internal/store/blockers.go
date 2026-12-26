package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"
)

// A blocker is a program that enforces our blocks, such as a CrowdSec bouncer
// on a proxy. Its key reads the blocks and nothing else: it cannot send logs.

// Blocker is one that has been added.
type Blocker struct {
	Name string
	// Asked is when it last took the list, and zero before it ever has.
	Asked time.Time
}

// AddBlocker lets a program read the blocks, and returns its key. Only a hash of
// the key is kept. Adding a name again replaces its key.
func (s *Store) AddBlocker(ctx context.Context, name string) (string, error) {
	key := rand.Text() // too long to guess, so a plain hash is enough
	sum := sha256.Sum256([]byte(key))
	_, err := s.acted(ctx, "gave a blocker a key", "", "INSERT OR REPLACE INTO blockers (name, key, asked) VALUES (?, ?, 0) RETURNING name", name, sum[:])
	return key, err
}

// RemoveBlocker stops a program reading the blocks. It reports whether there was one.
func (s *Store) RemoveBlocker(ctx context.Context, name string) (bool, error) {
	return s.acted(ctx, "removed a blocker", "", "DELETE FROM blockers WHERE name = ? RETURNING name", name)
}

// Blocker returns the one a key belongs to, and false when it is nobody's.
func (s *Store) Blocker(ctx context.Context, key string) (Blocker, bool, error) {
	sum := sha256.Sum256([]byte(key))
	var b Blocker
	var asked int64
	err := s.db.QueryRowContext(ctx, "SELECT name, asked FROM blockers WHERE key = ?", sum[:]).Scan(&b.Name, &asked)
	if errors.Is(err, sql.ErrNoRows) {
		return b, false, nil
	}
	if asked != 0 {
		b.Asked = time.UnixMicro(asked).UTC()
	}
	return b, err == nil, err
}

// Blockers returns all of them, by name.
func (s *Store) Blockers(ctx context.Context) ([]Blocker, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT name, asked FROM blockers ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []Blocker
	for rows.Next() {
		var b Blocker
		var asked int64
		if err := rows.Scan(&b.Name, &asked); err != nil {
			return nil, err
		}
		if asked != 0 {
			b.Asked = time.UnixMicro(asked).UTC()
		}
		all = append(all, b)
	}
	return all, rows.Err()
}

// BlockerAsked records when a blocker was last given the list.
func (s *Store) BlockerAsked(ctx context.Context, name string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE blockers SET asked = ? WHERE name = ?", at.UnixMicro(), name)
	return err
}

// EndedSince returns the sources whose block was lifted or ran out after a time.
func (s *Store) EndedSince(ctx context.Context, since time.Time) ([]Block, error) {
	now := time.Now().UnixMicro()
	rows, err := s.db.QueryContext(ctx, `SELECT id, source, challenge FROM blocks
		WHERE (lifted IS NOT NULL AND lifted >= ?1) OR (lifted IS NULL AND until >= ?1 AND until <= ?2)`, since.UnixMicro(), now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ended []Block
	for rows.Next() {
		var b Block
		if err := rows.Scan(&b.ID, &b.Source, &b.Challenge); err != nil {
			return nil, err
		}
		ended = append(ended, b)
	}
	return ended, rows.Err()
}
