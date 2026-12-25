package store

import (
	"context"
	"time"
)

// LabResult is what a person saw when a technique was tried in a lab run.
type LabResult struct {
	ID        int64     `json:"id"`
	Technique string    `json:"technique"`
	Outcome   string    `json:"outcome"`
	Task      string    `json:"task"`
	Name      string    `json:"name"`
	Ran       time.Time `json:"ran"`
	Note      string    `json:"note"`
	Recorded  time.Time `json:"recorded"`
}

// AddLabResult records a result against an imported run. It reports false when
// there is no such run, so a result cannot exist without one.
func (s *Store) AddLabResult(ctx context.Context, run int64, technique, outcome, note string) (bool, error) {
	return s.changed(ctx, `INSERT INTO lab_results (technique, outcome, task, name, ran, note, recorded)
		SELECT ?, ?, task, name, started, ?, ? FROM runs WHERE id = ?`, technique, outcome, note, time.Now().UnixMicro(), run)
}

// RemoveLabResult deletes a result that was recorded by mistake.
func (s *Store) RemoveLabResult(ctx context.Context, id int64) (bool, error) {
	return s.changed(ctx, "DELETE FROM lab_results WHERE id = ?", id)
}

// LabResults returns every result, the latest run first.
func (s *Store) LabResults(ctx context.Context) ([]LabResult, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, technique, outcome, task, name, ran, note, recorded
		FROM lab_results ORDER BY ran DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := []LabResult{}
	for rows.Next() {
		var r LabResult
		var ran, recorded int64
		if err := rows.Scan(&r.ID, &r.Technique, &r.Outcome, &r.Task, &r.Name, &ran, &r.Note, &recorded); err != nil {
			return nil, err
		}
		r.Ran, r.Recorded = time.UnixMicro(ran).UTC(), time.UnixMicro(recorded).UTC()
		results = append(results, r)
	}
	return results, rows.Err()
}
