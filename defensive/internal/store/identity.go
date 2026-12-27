package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ContainmentReport is what a connector says it did. The states are those of
// a block: applied, failed and removed.
type ContainmentReport struct {
	Containment int64     `json:"-"`
	Machine     string    `json:"machine"`
	State       string    `json:"state"`
	Detail      string    `json:"detail,omitempty"`
	At          time.Time `json:"at"`
}

// ReportContainments records what a connector says it did about containments
// given to it. Others are dropped.
func (s *Store) ReportContainments(ctx context.Context, machine string, reports []ContainmentReport) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		now := time.Now().UnixMicro()
		for _, r := range reports {
			var subject string
			var before sql.NullString
			err := tx.QueryRowContext(ctx, `SELECT c.kind || ' ' || c.account, r.state FROM containments c
				LEFT JOIN containment_reports r ON r.containment = c.id AND r.machine = c.machine
				WHERE c.id = ? AND c.machine = ?`, r.Containment, machine).Scan(&subject, &before)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			// Recorded when it changes, not each time it is said again.
			if before.String != r.State {
				if err := s.record(By(ctx, "machine "+machine), tx, "containment "+r.State, subject,
					fmt.Sprintf("containment %d. %s", r.Containment, r.Detail)); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO containment_reports (containment, machine, state, detail, at) VALUES (?1, ?2, ?3, ?4, ?5)
				ON CONFLICT (containment, machine) DO UPDATE SET state = ?3, detail = ?4, at = ?5`,
				r.Containment, machine, r.State, r.Detail, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// ContainmentReports returns every report, by containment.
func (s *Store) ContainmentReports(ctx context.Context) (map[int64][]ContainmentReport, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT containment, machine, state, detail, at FROM containment_reports ORDER BY containment, machine")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]ContainmentReport{}
	for rows.Next() {
		var r ContainmentReport
		var at int64
		if err := rows.Scan(&r.Containment, &r.Machine, &r.State, &r.Detail, &at); err != nil {
			return nil, err
		}
		r.At = time.UnixMicro(at).UTC()
		out[r.Containment] = append(out[r.Containment], r)
	}
	return out, rows.Err()
}
