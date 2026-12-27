package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Kinds of response that can be proposed, with IsolateMachine and LockAccount.
const (
	ProposeBlock     = "block"
	ProposeChallenge = "challenge"
)

const (
	// ProposalLife is how long a proposal waits for a person.
	ProposalLife = 30 * time.Minute
	// MaxWaiting is how many proposals one proposer may have waiting.
	MaxWaiting = 20
)

// Proposal is one exact response that waits, or waited, for a person.
type Proposal struct {
	ID       int64      `json:"id"`
	Kind     string     `json:"kind"`
	Source   string     `json:"source,omitempty"`  // for a block or challenge
	Machine  string     `json:"machine,omitempty"` // for isolating or locking
	Account  string     `json:"account,omitempty"`
	Seconds  int        `json:"seconds"` // how long the response would last
	Reason   string     `json:"reason"`
	Proposer string     `json:"proposer"`
	Asked    time.Time  `json:"asked"`
	Expires  time.Time  `json:"expires"`
	State    string     `json:"state"` // waiting, approved, refused or expired
	Decided  *time.Time `json:"decided,omitempty"`
}

// Length is how long the response would last.
func (p Proposal) Length() time.Duration { return time.Duration(p.Seconds) * time.Second }

// describes says exactly what an approval of it covers.
func (p Proposal) describes() string {
	what := p.Source
	if p.Source == "" {
		what = p.Machine
		if p.Account != "" {
			what += " account " + p.Account
		}
	}
	return fmt.Sprintf("%s %s for %s", p.Kind, what, p.Length())
}

// Propose notes a proposal as waiting. The same one already waiting is not
// noted twice. It reports false when the proposer has too many waiting.
func (s *Store) Propose(ctx context.Context, p Proposal) (id int64, taken bool, err error) {
	now := time.Now()
	err = s.write(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT id FROM proposals WHERE kind = ? AND source = ? AND machine = ? AND account = ? AND seconds = ?
			AND proposer = ? AND state = 'waiting' AND expires > ?`, p.Kind, p.Source, p.Machine, p.Account, p.Seconds, p.Proposer, now.UnixMicro()).Scan(&id)
		if !errors.Is(err, sql.ErrNoRows) {
			taken = err == nil
			return err
		}
		var waiting int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM proposals WHERE proposer = ? AND state = 'waiting' AND expires > ?",
			p.Proposer, now.UnixMicro()).Scan(&waiting); err != nil || waiting >= MaxWaiting {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO proposals (kind, source, machine, account, seconds, reason, proposer, asked, expires, state)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'waiting')`, p.Kind, p.Source, p.Machine, p.Account, p.Seconds, p.Reason, p.Proposer,
			now.UnixMicro(), now.Add(ProposalLife).UnixMicro())
		if err != nil {
			return err
		}
		if id, err = result.LastInsertId(); err != nil {
			return err
		}
		taken = true
		return s.record(ctx, tx, "proposed response", p.describes(), fmt.Sprintf("proposal %d: %s", id, p.Reason))
	})
	return id, taken && err == nil, err
}

const selectProposals = `SELECT id, kind, source, machine, account, seconds, reason, proposer, asked, expires, state, decided FROM proposals `

func scanProposal(row interface{ Scan(...any) error }) (Proposal, error) {
	var p Proposal
	var asked, expires int64
	var decided sql.NullInt64
	err := row.Scan(&p.ID, &p.Kind, &p.Source, &p.Machine, &p.Account, &p.Seconds, &p.Reason, &p.Proposer, &asked, &expires, &p.State, &decided)
	p.Asked, p.Expires = time.UnixMicro(asked).UTC(), time.UnixMicro(expires).UTC()
	if decided.Valid {
		t := time.UnixMicro(decided.Int64).UTC()
		p.Decided = &t
	}
	if p.State == "waiting" && !time.Now().Before(p.Expires) {
		p.State = "expired"
	}
	return p, err
}

// Proposal returns one.
func (s *Store) Proposal(ctx context.Context, id int64) (Proposal, bool, error) {
	p, err := scanProposal(s.db.QueryRowContext(ctx, selectProposals+"WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return p, false, nil
	}
	return p, err == nil, err
}

// Proposals returns those waiting, then the latest others, up to 100.
func (s *Store) Proposals(ctx context.Context) ([]Proposal, error) {
	rows, err := s.db.QueryContext(ctx, selectProposals+"ORDER BY (state = 'waiting' AND expires > ?) DESC, id DESC LIMIT 100", time.Now().UnixMicro())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Proposal{}
	for rows.Next() {
		p, err := scanProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DecideProposal records a person's answer. An approval is good once, and only
// before the proposal expires. It reports whether there was one to answer.
func (s *Store) DecideProposal(ctx context.Context, p Proposal, approve bool) (bool, error) {
	state := "refused"
	if approve {
		state = "approved"
	}
	now := time.Now().UnixMicro()
	return s.acted(ctx, state+" proposal", fmt.Sprintf("proposal %d from %s: %s", p.ID, p.Proposer, p.Reason),
		"UPDATE proposals SET state = ?1, decided = ?2 WHERE id = ?3 AND state = 'waiting' AND expires > ?2 RETURNING ?4",
		state, now, p.ID, p.describes())
}
