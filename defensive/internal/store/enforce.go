package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// What a machine can say about a block.
const (
	BlockApplied = "applied"
	BlockFailed  = "failed"
	BlockRemoved = "removed"
)

// BlockReport is what one machine says it did about a block.
type BlockReport struct {
	Block   int64     `json:"-"`
	Machine string    `json:"machine"`
	State   string    `json:"state"`
	Detail  string    `json:"detail,omitempty"`
	Ended   int       `json:"ended"` // open connections it closed, in all
	At      time.Time `json:"at"`    // when it last said so
}

// ReportBlocks records what a machine says it did. Reports about blocks we
// never made are dropped.
func (s *Store) ReportBlocks(ctx context.Context, machine string, reports []BlockReport) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		now := time.Now().UnixMicro()
		for _, r := range reports {
			var before string
			err := tx.QueryRowContext(ctx, "SELECT state FROM block_reports WHERE block = ? AND machine = ?", r.Block, machine).Scan(&before)
			if err != nil && err != sql.ErrNoRows {
				return err
			}
			// Recorded when it changes, not each time a machine says it again.
			if before != r.State || r.Ended > 0 {
				var source string
				switch err := tx.QueryRowContext(ctx, "SELECT source FROM blocks WHERE id = ?", r.Block).Scan(&source); {
				case err == sql.ErrNoRows:
					continue
				case err != nil:
					return err
				}
				detail := fmt.Sprintf("block %d, connections closed: %d. %s", r.Block, r.Ended, r.Detail)
				if err := s.record(By(ctx, "machine "+machine), tx, "block "+r.State, source, detail); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO block_reports (block, machine, state, detail, ended, at, applied)
				SELECT ?1, ?2, ?3, ?4, ?5, ?6, iif(?3 = 'applied', ?6, 0) WHERE EXISTS (SELECT 1 FROM blocks WHERE id = ?1)
				ON CONFLICT (block, machine) DO UPDATE SET state = ?3, detail = ?4, ended = ended + ?5, at = ?6,
					applied = iif(applied = 0 AND ?3 = 'applied', ?6, applied)`,
				r.Block, machine, r.State, r.Detail, r.Ended, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// BlockReports returns the reports about these blocks, by block.
func (s *Store) BlockReports(ctx context.Context, blocks []Block) (map[int64][]BlockReport, error) {
	found := map[int64][]BlockReport{}
	for _, b := range blocks {
		rows, err := s.db.QueryContext(ctx,
			"SELECT machine, state, detail, ended, at FROM block_reports WHERE block = ? ORDER BY machine", b.ID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			r := BlockReport{Block: b.ID}
			var at int64
			if err := rows.Scan(&r.Machine, &r.State, &r.Detail, &r.Ended, &at); err != nil {
				rows.Close()
				return nil, err
			}
			r.At = time.UnixMicro(at).UTC()
			found[b.ID] = append(found[b.ID], r)
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return found, nil
}

// HeldBy returns the blocks a machine last said it had applied, or had failed
// to apply or remove.
func (s *Store) HeldBy(ctx context.Context, machine string) ([]Block, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT blocks.id, source FROM block_reports JOIN blocks ON blocks.id = block
		WHERE machine = ? AND state <> ? ORDER BY blocks.id DESC LIMIT ?`, machine, BlockRemoved, MaxResults)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var held []Block
	for rows.Next() {
		var b Block
		if err := rows.Scan(&b.ID, &b.Source); err != nil {
			return nil, err
		}
		held = append(held, b)
	}
	return held, rows.Err()
}
