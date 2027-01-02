package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Second factors: a passkey, or one authenticator app, that a person adds to their
// sign-in. Passkey credentials are stored as they are (they hold public keys only).
// An authenticator app's secret is sealed with a key derived from the trail key, so
// a copy of the database alone does not reveal it.

// Kinds of second factor.
const (
	FactorPasskey = "passkey"
	FactorTOTP    = "totp"
)

// Factor is one second factor. Secrets are never part of it.
type Factor struct {
	ID      int64     `json:"id"`
	Kind    string    `json:"kind"`
	Label   string    `json:"label"`
	Created time.Time `json:"created"`
	Last    time.Time `json:"last"` // zero until it is first used
}

// StoredPasskey is a passkey as kept: its factor ID and its credential JSON.
type StoredPasskey struct {
	Factor     int64
	Credential []byte
}

// Factors lists the second factors of one identity, oldest first.
func (s *Store) Factors(ctx context.Context, identity int64) ([]Factor, error) {
	var out []Factor
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, kind, label, created, last FROM factors WHERE identity = ? ORDER BY created, id`, identity)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f Factor
			var created, last int64
			if err := rows.Scan(&f.ID, &f.Kind, &f.Label, &created, &last); err != nil {
				return err
			}
			f.Created = time.UnixMicro(created)
			if last > 0 {
				f.Last = time.UnixMicro(last)
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// HasFactors reports whether an identity has at least one second factor.
func (s *Store) HasFactors(ctx context.Context, identity int64) (bool, error) {
	var n int
	err := s.read(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM factors WHERE identity = ?`, identity).Scan(&n)
	})
	return n > 0, err
}

// Passkeys returns the passkeys of one identity.
func (s *Store) Passkeys(ctx context.Context, identity int64) ([]StoredPasskey, error) {
	var out []StoredPasskey
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, data FROM factors WHERE identity = ? AND kind = ? ORDER BY id`, identity, FactorPasskey)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p StoredPasskey
			if err := rows.Scan(&p.Factor, &p.Credential); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// AddPasskey records a new passkey for an identity.
func (s *Store) AddPasskey(ctx context.Context, identity int64, label string, credential []byte) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := exists(ctx, tx, identity); err != nil {
			return err
		}
		now := time.Now().UnixMicro()
		if _, err := tx.ExecContext(ctx, `INSERT INTO factors (identity, kind, label, data, created) VALUES (?, ?, ?, ?, ?)`,
			identity, FactorPasskey, label, credential, now); err != nil {
			return invalid("that passkey name is already used, choose another")
		}
		return s.record(ctx, tx, "added a passkey", fmt.Sprint(identity), label)
	})
}

// UpdatePasskey stores a passkey after it was used, so its signature counter moves on.
func (s *Store) UpdatePasskey(ctx context.Context, factor int64, credential []byte) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE factors SET data = ?, last = ? WHERE id = ? AND kind = ?`,
			credential, time.Now().UnixMicro(), factor, FactorPasskey)
		return err
	})
}

// SaveTOTP sets the authenticator app of an identity, replacing any earlier one.
// The secret is stored sealed.
func (s *Store) SaveTOTP(ctx context.Context, identity int64, label string, secret []byte) error {
	sealed, err := s.seal(secret)
	if err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := exists(ctx, tx, identity); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM factors WHERE identity = ? AND kind = ?`, identity, FactorTOTP); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO factors (identity, kind, label, data, created) VALUES (?, ?, ?, ?, ?)`,
			identity, FactorTOTP, label, sealed, time.Now().UnixMicro()); err != nil {
			return err
		}
		return s.record(ctx, tx, "set up an authenticator app", fmt.Sprint(identity), label)
	})
}

// TOTP returns the authenticator app secret of an identity and its factor ID. Its
// factor ID is 0 when there is none, and its last accepted time step is returned too.
func (s *Store) TOTP(ctx context.Context, identity int64) (factor int64, secret []byte, used int64, err error) {
	var sealed []byte
	err = s.read(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT id, data, used FROM factors WHERE identity = ? AND kind = ?`, identity, FactorTOTP).
			Scan(&factor, &sealed, &used)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, 0, nil
	}
	if err != nil {
		return 0, nil, 0, err
	}
	secret, err = s.open(sealed)
	return factor, secret, used, err
}

// UseTOTPStep records that an app code for a time step was accepted. It returns
// false when that step or a later one was already used, so a code works once.
func (s *Store) UseTOTPStep(ctx context.Context, factor, step int64) (bool, error) {
	var ok bool
	err := s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE factors SET used = ?, last = ? WHERE id = ? AND kind = ? AND used < ?`,
			step, time.Now().UnixMicro(), factor, FactorTOTP, step)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		ok = n == 1
		return err
	})
	return ok, err
}

// RemoveFactor removes one second factor of an identity. It returns ErrNotFound
// when the identity has no such factor.
func (s *Store) RemoveFactor(ctx context.Context, identity, factor int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM factors WHERE id = ? AND identity = ?`, factor, identity)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return s.record(ctx, tx, "removed a second factor", fmt.Sprint(identity), fmt.Sprint(factor))
	})
}

// RemoveFactors removes every second factor of an identity, so that a person who has
// lost their devices can sign in again. Only an administrator may ask for this.
func (s *Store) RemoveFactors(ctx context.Context, identity int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := exists(ctx, tx, identity); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM factors WHERE identity = ?`, identity); err != nil {
			return err
		}
		return s.record(ctx, tx, "reset second factors", fmt.Sprint(identity), "")
	})
}

func (s *Store) sealKey() cipher.AEAD {
	sum := sha256.Sum256(append([]byte("artexxetra second factor secret\x00"), s.key...))
	block, _ := aes.NewCipher(sum[:])
	aead, _ := cipher.NewGCM(block)
	return aead
}

func (s *Store) seal(plain []byte) ([]byte, error) {
	aead := s.sealKey()
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plain, nil), nil
}

func (s *Store) open(sealed []byte) ([]byte, error) {
	aead := s.sealKey()
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("a stored second factor secret is damaged")
	}
	return aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], nil)
}
