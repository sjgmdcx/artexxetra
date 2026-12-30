package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/access"
)

// Errors the console can explain to a person.
var (
	ErrNotFound  = errors.New("that is not there any more")
	ErrLastAdmin = errors.New("at least one enabled person must stay an administrator")
	ErrUnknown   = errors.New("a role, group or policy named here does not exist")
)

// InvalidError is a request that cannot be saved as asked. Its message is for the person.
type InvalidError struct{ Message string }

func (e *InvalidError) Error() string { return e.Message }

func invalid(message string) error { return &InvalidError{Message: message} }

// Identity is someone who has signed in. Its roles are the ones given to it
// directly, and Effective holds every role it may assume, through its groups too.
type Identity struct {
	ID        int64     `json:"id"`
	Issuer    string    `json:"issuer"`
	Subject   string    `json:"subject"`
	Name      string    `json:"name"`
	Email     string    `json:"email"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	Disabled  bool      `json:"disabled"`
	Roles     []string  `json:"roles"`
	Groups    []string  `json:"groups"`
	Effective []string  `json:"effective"`
}

// Role is a named set of policies.
type Role struct {
	Name     string   `json:"name"`
	Policies []string `json:"policies"`
}

// Group gives its roles to everyone in it.
type Group struct {
	Name  string   `json:"name"`
	Roles []string `json:"roles"`
}

// Touch records a sign-in. A new identity is added with no roles, so it can do
// nothing until someone gives it some. It returns the identity as it now stands.
func (s *Store) Touch(ctx context.Context, issuer, subject, name, email string) (Identity, error) {
	var out Identity
	err := s.write(ctx, func(tx *sql.Tx) error {
		now := time.Now().UnixMicro()
		var created bool
		err := tx.QueryRowContext(ctx, `SELECT id FROM identities WHERE issuer = ? AND subject = ?`, issuer, subject).Scan(&out.ID)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			created = true
			err = tx.QueryRowContext(ctx, `INSERT INTO identities (issuer, subject, name, email, first, last) VALUES (?, ?, ?, ?, ?, ?) RETURNING id`,
				issuer, subject, name, email, now, now).Scan(&out.ID)
		case err == nil:
			_, err = tx.ExecContext(ctx, `UPDATE identities SET name = ?, email = ?, last = ? WHERE id = ?`, name, email, now, out.ID)
		}
		if err != nil {
			return err
		}
		if created {
			if err := s.record(ctx, tx, "identity first signed in", fmt.Sprint(out.ID), issuer+" "+subject); err != nil {
				return err
			}
		}
		out, err = identity(ctx, tx, out.ID)
		return err
	})
	return out, err
}

// Identity returns one identity, or ErrNotFound.
func (s *Store) Identity(ctx context.Context, id int64) (Identity, error) {
	var out Identity
	err := s.read(ctx, func(tx *sql.Tx) (err error) {
		out, err = identity(ctx, tx, id)
		return err
	})
	return out, err
}

// Identities lists everyone who has signed in, oldest first.
func (s *Store) Identities(ctx context.Context) ([]Identity, error) {
	var out []Identity
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM identities ORDER BY first, id`)
		if err != nil {
			return err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, id := range ids {
			one, err := identity(ctx, tx, id)
			if err != nil {
				return err
			}
			out = append(out, one)
		}
		return nil
	})
	return out, err
}

// Roles lists every role with its policies.
func (s *Store) Roles(ctx context.Context) ([]Role, error) {
	var out []Role
	err := s.read(ctx, func(tx *sql.Tx) error {
		names, err := column(ctx, tx, `SELECT name FROM roles ORDER BY name`)
		if err != nil {
			return err
		}
		for _, name := range names {
			policies, err := column(ctx, tx, `SELECT policy FROM role_policies WHERE role = ? ORDER BY policy`, name)
			if err != nil {
				return err
			}
			out = append(out, Role{Name: name, Policies: policies})
		}
		return nil
	})
	return out, err
}

// Groups lists every group with its roles.
func (s *Store) Groups(ctx context.Context) ([]Group, error) {
	var out []Group
	err := s.read(ctx, func(tx *sql.Tx) error {
		names, err := column(ctx, tx, `SELECT name FROM groups ORDER BY name`)
		if err != nil {
			return err
		}
		for _, name := range names {
			roles, err := column(ctx, tx, `SELECT role FROM group_roles WHERE group_name = ? ORDER BY role`, name)
			if err != nil {
				return err
			}
			out = append(out, Group{Name: name, Roles: roles})
		}
		return nil
	})
	return out, err
}

// SaveRole creates a role with these policies, or replaces the policies of one
// that exists. Policies must be ones the service knows.
func (s *Store) SaveRole(ctx context.Context, name string, policies []string) error {
	if !access.Valid(name) {
		return invalid("a role needs a name of letters, digits, spaces, dashes or underscores, up to 40 characters")
	}
	for _, p := range policies {
		if _, ok := access.PolicyPermissions(p); !ok {
			return invalid(fmt.Sprintf("%s is not a policy", p))
		}
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		adminCheck, err := keepAdmin(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO roles (name, created) VALUES (?, ?) ON CONFLICT (name) DO NOTHING`, name, time.Now().UnixMicro()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM role_policies WHERE role = ?`, name); err != nil {
			return err
		}
		for _, p := range policies {
			if _, err := tx.ExecContext(ctx, `INSERT INTO role_policies (role, policy) VALUES (?, ?)`, name, p); err != nil {
				return err
			}
		}
		if err := adminCheck(); err != nil {
			return err
		}
		return s.record(ctx, tx, "saved a role", name, fmt.Sprint(policies))
	})
}

// RemoveRole deletes a role. It refuses when that would leave nobody an administrator.
func (s *Store) RemoveRole(ctx context.Context, name string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		adminCheck, err := keepAdmin(ctx, tx)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM roles WHERE name = ?`, name)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if err := adminCheck(); err != nil {
			return err
		}
		return s.record(ctx, tx, "removed a role", name, "")
	})
}

// SaveGroup creates a group with these roles, or replaces the roles of one that exists.
func (s *Store) SaveGroup(ctx context.Context, name string, roles []string) error {
	if !access.Valid(name) {
		return invalid("a group needs a name of letters, digits, spaces, dashes or underscores, up to 40 characters")
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		adminCheck, err := keepAdmin(ctx, tx)
		if err != nil {
			return err
		}
		if err := knownRoles(ctx, tx, roles); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO groups (name, created) VALUES (?, ?) ON CONFLICT (name) DO NOTHING`, name, time.Now().UnixMicro()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM group_roles WHERE group_name = ?`, name); err != nil {
			return err
		}
		for _, r := range roles {
			if _, err := tx.ExecContext(ctx, `INSERT INTO group_roles (group_name, role) VALUES (?, ?)`, name, r); err != nil {
				return err
			}
		}
		if err := adminCheck(); err != nil {
			return err
		}
		return s.record(ctx, tx, "saved a group", name, fmt.Sprint(roles))
	})
}

// RemoveGroup deletes a group. It refuses when that would leave nobody an administrator.
func (s *Store) RemoveGroup(ctx context.Context, name string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		adminCheck, err := keepAdmin(ctx, tx)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM groups WHERE name = ?`, name)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if err := adminCheck(); err != nil {
			return err
		}
		return s.record(ctx, tx, "removed a group", name, "")
	})
}

// SetRoles replaces the roles given directly to an identity.
func (s *Store) SetRoles(ctx context.Context, id int64, roles []string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		adminCheck, err := keepAdmin(ctx, tx)
		if err != nil {
			return err
		}
		if err := knownRoles(ctx, tx, roles); err != nil {
			return err
		}
		if err := exists(ctx, tx, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM identity_roles WHERE identity = ?`, id); err != nil {
			return err
		}
		for _, r := range roles {
			if _, err := tx.ExecContext(ctx, `INSERT INTO identity_roles (identity, role) VALUES (?, ?)`, id, r); err != nil {
				return err
			}
		}
		if err := adminCheck(); err != nil {
			return err
		}
		return s.record(ctx, tx, "set the roles of a person", fmt.Sprint(id), fmt.Sprint(roles))
	})
}

// SetGroups replaces the groups an identity belongs to.
func (s *Store) SetGroups(ctx context.Context, id int64, groups []string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		adminCheck, err := keepAdmin(ctx, tx)
		if err != nil {
			return err
		}
		if err := exists(ctx, tx, id); err != nil {
			return err
		}
		for _, g := range groups {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM groups WHERE name = ?`, g).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return ErrUnknown
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM identity_groups WHERE identity = ?`, id); err != nil {
			return err
		}
		for _, g := range groups {
			if _, err := tx.ExecContext(ctx, `INSERT INTO identity_groups (identity, group_name) VALUES (?, ?)`, id, g); err != nil {
				return err
			}
		}
		if err := adminCheck(); err != nil {
			return err
		}
		return s.record(ctx, tx, "set the groups of a person", fmt.Sprint(id), fmt.Sprint(groups))
	})
}

// SetDisabled disables or enables an identity. A disabled identity is refused
// on its next request.
func (s *Store) SetDisabled(ctx context.Context, id int64, disabled bool) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		adminCheck, err := keepAdmin(ctx, tx)
		if err != nil {
			return err
		}
		if err := exists(ctx, tx, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE identities SET disabled = ? WHERE id = ?`, disabled, id); err != nil {
			return err
		}
		if err := adminCheck(); err != nil {
			return err
		}
		action := "enabled a person"
		if disabled {
			action = "disabled a person"
		}
		return s.record(ctx, tx, action, fmt.Sprint(id), "")
	})
}

// RemoveIdentity deletes an identity and everything given to it. It refuses when
// that would leave nobody an administrator.
func (s *Store) RemoveIdentity(ctx context.Context, id int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		adminCheck, err := keepAdmin(ctx, tx)
		if err != nil {
			return err
		}
		if err := exists(ctx, tx, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM identities WHERE id = ?`, id); err != nil {
			return err
		}
		if err := adminCheck(); err != nil {
			return err
		}
		return s.record(ctx, tx, "removed a person", fmt.Sprint(id), "")
	})
}

// AddMachineToken gives a machine its own token, and returns it. Only a hash is
// kept. Its permissions come from the machine policy, and nothing else.
func (s *Store) AddMachineToken(ctx context.Context, name string) (string, error) {
	if !access.Valid(name) {
		return "", invalid("a machine needs a name of letters, digits, spaces, dashes or underscores")
	}
	token := rand.Text()
	sum := sha256.Sum256([]byte(token))
	err := s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO machine_tokens (name, hash, created) VALUES (?, ?, ?)`, name, sum[:], time.Now().UnixMicro()); err != nil {
			return err
		}
		return s.record(ctx, tx, "gave a machine a token", name, "")
	})
	return token, err
}

// MachineToken returns the machine a token belongs to, or "" when it is nobody's.
func (s *Store) MachineToken(ctx context.Context, token string) (string, error) {
	sum := sha256.Sum256([]byte(token))
	var name string
	err := s.db.QueryRowContext(ctx, `SELECT name FROM machine_tokens WHERE hash = ?`, sum[:]).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return name, err
}

// keepAdmin notes whether anyone enabled is an administrator before a change. The
// returned check refuses the change when that was true and no one is now, so a
// change never leaves the console without an administrator.
func keepAdmin(ctx context.Context, tx *sql.Tx) (func() error, error) {
	had, err := anAdmin(ctx, tx)
	return func() error {
		if !had {
			return nil
		}
		now, err := anAdmin(ctx, tx)
		if err != nil {
			return err
		}
		if !now {
			return ErrLastAdmin
		}
		return nil
	}, err
}

// anAdmin reports whether an enabled identity holds the administrator permission.
func anAdmin(ctx context.Context, tx *sql.Tx) (bool, error) {
	ids, err := column(ctx, tx, `SELECT id FROM identities WHERE disabled = 0`)
	if err != nil {
		return false, err
	}
	for _, raw := range ids {
		var id int64
		if _, err := fmt.Sscan(raw, &id); err != nil {
			return false, err
		}
		roles, err := effectiveRoles(ctx, tx, id)
		if err != nil {
			return false, err
		}
		var policies []string
		for _, role := range roles {
			ps, err := column(ctx, tx, `SELECT policy FROM role_policies WHERE role = ?`, role)
			if err != nil {
				return false, err
			}
			policies = append(policies, ps...)
		}
		if access.Allows(access.Admin, policies...) {
			return true, nil
		}
	}
	return false, nil
}

func knownRoles(ctx context.Context, tx *sql.Tx, roles []string) error {
	for _, r := range roles {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM roles WHERE name = ?`, r).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrUnknown
		}
	}
	return nil
}

func exists(ctx context.Context, tx *sql.Tx, id int64) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM identities WHERE id = ?`, id).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// effectiveRoles returns the roles given directly and through groups, sorted.
func effectiveRoles(ctx context.Context, tx *sql.Tx, id int64) ([]string, error) {
	return column(ctx, tx, `SELECT role FROM identity_roles WHERE identity = ?
		UNION SELECT gr.role FROM identity_groups ig JOIN group_roles gr ON gr.group_name = ig.group_name WHERE ig.identity = ?
		ORDER BY 1`, id, id)
}

func identity(ctx context.Context, tx *sql.Tx, id int64) (Identity, error) {
	var out Identity
	var first, last int64
	err := tx.QueryRowContext(ctx, `SELECT id, issuer, subject, name, email, first, last, disabled FROM identities WHERE id = ?`, id).
		Scan(&out.ID, &out.Issuer, &out.Subject, &out.Name, &out.Email, &first, &last, &out.Disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrNotFound
	}
	if err != nil {
		return out, err
	}
	out.First = time.UnixMicro(first)
	out.Last = time.UnixMicro(last)
	if out.Roles, err = column(ctx, tx, `SELECT role FROM identity_roles WHERE identity = ? ORDER BY role`, id); err != nil {
		return out, err
	}
	if out.Groups, err = column(ctx, tx, `SELECT group_name FROM identity_groups WHERE identity = ? ORDER BY group_name`, id); err != nil {
		return out, err
	}
	out.Effective, err = effectiveRoles(ctx, tx, id)
	return out, err
}

// EffectivePolicies returns the policies an identity holds through its enabled
// roles, or none when it is disabled or unknown. It is read on every request, so
// a change takes effect on the next one.
func (s *Store) EffectivePolicies(ctx context.Context, id int64) (roles, policies []string, err error) {
	err = s.read(ctx, func(tx *sql.Tx) error {
		var disabled bool
		err := tx.QueryRowContext(ctx, `SELECT disabled FROM identities WHERE id = ?`, id).Scan(&disabled)
		if errors.Is(err, sql.ErrNoRows) || err == nil && disabled {
			return nil
		}
		if err != nil {
			return err
		}
		if roles, err = effectiveRoles(ctx, tx, id); err != nil {
			return err
		}
		for _, r := range roles {
			ps, err := column(ctx, tx, `SELECT policy FROM role_policies WHERE role = ?`, r)
			if err != nil {
				return err
			}
			policies = append(policies, ps...)
		}
		slices.Sort(policies)
		return nil
	})
	return roles, policies, err
}

// column runs a query that returns one text column.
func column(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// seed makes sure the administrator role exists, so that the first person named
// at start-up can be given it. Nothing else is seeded; roles are made in the console.
func (s *Store) seed() error {
	return s.write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO roles (name, created) VALUES (?, ?)`, "administrator", time.Now().UnixMicro()); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT OR IGNORE INTO role_policies (role, policy) VALUES (?, ?)`, "administrator", "administrator")
		return err
	})
}

// read runs do in a read-only transaction.
func (s *Store) read(ctx context.Context, do func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := do(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// HasAdministrator reports whether an enabled identity holds the administrator permission.
func (s *Store) HasAdministrator(ctx context.Context) (bool, error) {
	var ok bool
	err := s.read(ctx, func(tx *sql.Tx) (err error) {
		ok, err = anAdmin(ctx, tx)
		return err
	})
	return ok, err
}

// RolePolicies returns the policies of one role.
func (s *Store) RolePolicies(ctx context.Context, role string) ([]string, error) {
	var out []string
	err := s.read(ctx, func(tx *sql.Tx) (err error) {
		out, err = column(ctx, tx, `SELECT policy FROM role_policies WHERE role = ? ORDER BY policy`, role)
		return err
	})
	return out, err
}
