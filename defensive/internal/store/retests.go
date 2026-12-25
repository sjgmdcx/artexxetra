package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
)

// Retest is ARTEX's latest check of one finding of an imported run.
type Retest struct {
	Run      int64
	RunName  string
	Finding  string // ARTEX's id
	Name     string // of the finding
	Severity string
	artex.Retest
}

// SaveRetest stores a finding's latest retest in place of any earlier one.
func (s *Store) SaveRetest(ctx context.Context, run int64, finding string, r artex.Retest) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO retests (run, finding, retest, status, verdict, started, finished)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, run, finding, r.ID, r.Status, r.Verdict, micros(r.Started), micros(r.Finished))
	return err
}

// Retests returns every retested finding, the latest retest first.
func (s *Store) Retests(ctx context.Context) ([]Retest, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT t.run, r.name, t.finding, f.name, f.severity, t.retest, t.status, t.verdict, t.started, t.finished
		FROM retests t JOIN runs r ON r.id = t.run JOIN run_findings f ON f.run = t.run AND f.id = t.finding
		ORDER BY t.started DESC, t.retest DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Retest
	for rows.Next() {
		var t Retest
		var started, finished sql.NullInt64
		if err := rows.Scan(&t.Run, &t.RunName, &t.Finding, &t.Name, &t.Severity, &t.ID, &t.Status, &t.Verdict, &started, &finished); err != nil {
			return nil, err
		}
		if started.Valid {
			t.Started = time.UnixMicro(started.Int64).UTC()
		}
		if finished.Valid {
			t.Finished = time.UnixMicro(finished.Int64).UTC()
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RunFindings returns the run imported for a task from an ARTEX service, the
// latest when there are several, and the ids of its findings.
func (s *Store) RunFindings(ctx context.Context, source, task string) (run int64, findings []string, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT id FROM runs WHERE source = ? AND task = ? ORDER BY started DESC LIMIT 1", source, task).Scan(&run)
	if err != nil {
		return 0, nil, err
	}
	rows, err := s.db.QueryContext(ctx, "SELECT id FROM run_findings WHERE run = ? ORDER BY time, id", run)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return 0, nil, err
		}
		findings = append(findings, id)
	}
	return run, findings, rows.Err()
}
