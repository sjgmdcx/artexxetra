package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"
)

// AddSender lets a machine send its logs, and returns its token. Only a hash of
// the token is kept, so it cannot be shown again. Adding a name again replaces
// its token.
func (s *Store) AddSender(ctx context.Context, name string) (string, error) {
	// 128 random bits or more, which cannot be guessed, so a plain hash is enough.
	token := rand.Text()
	sum := sha256.Sum256([]byte(token))
	_, err := s.db.ExecContext(ctx, "INSERT OR REPLACE INTO senders (name, token, created) VALUES (?, ?, ?)", name, sum[:], time.Now().UnixMicro())
	return token, err
}

// RemoveSender stops a machine from sending. It reports whether there was one.
func (s *Store) RemoveSender(ctx context.Context, name string) (bool, error) {
	return s.changed(ctx, "DELETE FROM senders WHERE name = ?", name)
}

// Sender returns the name that a token belongs to, or "" when it is nobody's.
func (s *Store) Sender(ctx context.Context, token string) (name string, err error) {
	sum := sha256.Sum256([]byte(token))
	err = s.db.QueryRowContext(ctx, "SELECT name FROM senders WHERE token = ?", sum[:]).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return name, err
}
