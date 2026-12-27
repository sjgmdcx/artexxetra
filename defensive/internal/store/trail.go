package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// The action trail records who or what did each thing that changes what is
// refused, allowed or watched. Each entry's hash covers the one before it, so
// an entry changed, removed or put in later no longer adds up. The hashes are
// keyed, with a key kept beside the database, so editing the database alone is
// not enough to redo them. Vigil's audit log was a design reference; none of its
// code is used.

// Entry is one recorded action.
type Entry struct {
	ID      int64     `json:"id"`
	At      time.Time `json:"at"`
	Actor   string    `json:"actor"`
	Action  string    `json:"action"`
	Subject string    `json:"subject"`
	Detail  string    `json:"detail,omitempty"`
	Hash    string    `json:"hash"`
}

type actorKey struct{}

// By returns a context in which actions are recorded as done by actor.
func By(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) string {
	if a, ok := ctx.Value(actorKey{}).(string); ok {
		return a
	}
	return "ARTEXXETRA"
}

// trailKey reads the key in dir, and makes it the first time.
func trailKey(dir string) ([]byte, error) {
	path := filepath.Join(dir, "trail.key")
	key, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		// Written whole and then named, so that two processes starting at once
		// agree on one key.
		var f *os.File
		if f, err = os.CreateTemp(dir, "trail.key.*"); err != nil {
			return nil, err
		}
		defer os.Remove(f.Name())
		_, err = f.WriteString(rand.Text() + rand.Text())
		if err = errors.Join(err, f.Close()); err != nil {
			return nil, err
		}
		if err = os.Link(f.Name(), path); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		key, err = os.ReadFile(path)
	}
	if err == nil && len(key) < 32 {
		err = fmt.Errorf("%s is too short to be the key it should hold", path)
	}
	return key, err
}

func (s *Store) sum(previous []byte, e Entry, at int64) []byte {
	mac := hmac.New(sha256.New, s.key)
	mac.Write(previous)
	number := func(n int64) { mac.Write(binary.BigEndian.AppendUint64(nil, uint64(n))) }
	number(e.ID)
	number(at)
	// Each text goes with its length, so that none can borrow from the next.
	for _, text := range []string{e.Actor, e.Action, e.Subject, e.Detail} {
		number(int64(len(text)))
		mac.Write([]byte(text))
	}
	return mac.Sum(nil)
}

// record adds an entry, within the transaction that does the thing it records.
func (s *Store) record(ctx context.Context, tx *sql.Tx, action, subject, detail string) error {
	e := Entry{Actor: actorFrom(ctx), Action: action, Subject: subject, Detail: detail}
	var previous []byte
	err := tx.QueryRowContext(ctx, "SELECT id, hash FROM actions ORDER BY id DESC LIMIT 1").Scan(&e.ID, &previous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	e.ID++
	at := time.Now().UnixMicro()
	hash := s.sum(previous, e, at)
	if _, err := tx.ExecContext(ctx, "INSERT INTO actions (id, at, actor, action, subject, detail, hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
		e.ID, at, e.Actor, e.Action, e.Subject, e.Detail, hash); err != nil {
		return err
	}
	// A copy of the hash outside the database, wherever the log goes, shows
	// later whether entries were cut from the end.
	slog.Info("action recorded", "entry", e.ID, "action", action, "hash", hex.EncodeToString(hash))
	return nil
}

// acted makes a change that returns what it changed, and records it. It reports
// whether there was anything to change.
func (s *Store) acted(ctx context.Context, action, detail, query string, args ...any) (done bool, err error) {
	err = s.write(ctx, func(tx *sql.Tx) error {
		var subject string
		err := tx.QueryRowContext(ctx, query, args...).Scan(&subject)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		done = true
		return s.record(ctx, tx, action, subject, detail)
	})
	return done && err == nil, err
}

// Trail is what checking the whole record found.
type Trail struct {
	Count int64  `json:"count"`
	Head  string `json:"head"` // the last hash, to keep somewhere else
	// Problem says where the record stops adding up, and is empty when it does.
	Problem string `json:"problem,omitempty"`
	// Latest are the newest entries, newest first.
	Latest []Entry `json:"latest"`
}

// CheckTrail recomputes every hash. seen is an entry and hash noted earlier,
// such as from the log, or zero: it must still be there.
func (s *Store) CheckTrail(ctx context.Context, keep int, seenID int64, seenHash string) (Trail, error) {
	t := Trail{Latest: []Entry{}}
	// One read transaction, so that entries added meanwhile don't confuse it.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return t, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, "SELECT id, at, actor, action, subject, detail, hash FROM actions ORDER BY id")
	if err != nil {
		return t, err
	}
	defer rows.Close()
	var previous []byte
	found := seenID == 0
	for rows.Next() {
		var e Entry
		var at int64
		var hash []byte
		if err := rows.Scan(&e.ID, &at, &e.Actor, &e.Action, &e.Subject, &e.Detail, &hash); err != nil {
			return t, err
		}
		switch {
		case t.Problem != "":
		case e.ID != t.Count+1:
			t.Problem = fmt.Sprintf("Entry %d is missing.", t.Count+1)
		case !hmac.Equal(hash, s.sum(previous, e, at)):
			t.Problem = fmt.Sprintf("Entry %d is not as it was recorded.", e.ID)
		}
		e.At, e.Hash, previous = time.UnixMicro(at).UTC(), hex.EncodeToString(hash), hash
		found = found || e.ID == seenID && e.Hash == seenHash
		t.Count, t.Head = e.ID, e.Hash
		if keep > 0 {
			t.Latest = append(t.Latest, e)
			t.Latest = t.Latest[max(len(t.Latest)-keep, 0):]
		}
	}
	if err := rows.Err(); err != nil {
		return t, err
	}
	// The database counts the ids it has given out, which shows a cut end.
	var given int64
	err = tx.QueryRowContext(ctx, "SELECT seq FROM sqlite_sequence WHERE name = 'actions'").Scan(&given)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return t, err
	}
	switch {
	case t.Problem != "":
	case given > t.Count:
		t.Problem = fmt.Sprintf("Entries after %d have been removed.", t.Count)
	case !found:
		t.Problem = fmt.Sprintf("Entry %d is not the one noted earlier.", seenID)
	}
	slices.Reverse(t.Latest)
	return t, nil
}
