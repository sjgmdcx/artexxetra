package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
)

// RunSummary describes one imported ARTEX run. Its text comes from ARTEX, so it is untrusted.
type RunSummary struct {
	ID       int64      `json:"id"`
	Task     string     `json:"task"`
	Name     string     `json:"name"`
	Status   string     `json:"status"`
	Started  time.Time  `json:"started"`
	Finished *time.Time `json:"finished,omitempty"`
	Imported time.Time  `json:"imported"`
	Actions  int        `json:"actions"`
	Requests int        `json:"requests"`
	Findings int        `json:"findings"`
	Warnings []string   `json:"warnings"`
}

// SaveRun stores a run. Importing the same task again replaces it, matched by
// its start too, because a reinstalled ARTEX counts its tasks from 1 again.
func (s *Store) SaveRun(ctx context.Context, run *artex.Run) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM runs WHERE source = ? AND task = ? AND started = ?", run.Source, run.TaskID, run.Started.UnixMicro()); err != nil {
			return err
		}
		warnings, err := json.Marshal(append([]string{}, run.Warnings...))
		if err != nil {
			return err
		}
		added, err := tx.ExecContext(ctx, "INSERT INTO runs (source, task, name, status, started, finished, warnings, imported) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
			run.Source, run.TaskID, run.Name, run.Status, run.Started.UnixMicro(), micros(run.Finished), string(warnings), time.Now().UnixMicro())
		if err != nil {
			return err
		}
		id, err := added.LastInsertId()
		if err != nil {
			return err
		}
		insert := func(query string, rows int, row func(int) []any) error {
			stmt, err := tx.PrepareContext(ctx, query)
			if err != nil {
				return err
			}
			defer stmt.Close()
			for i := range rows {
				if _, err := stmt.ExecContext(ctx, append([]any{id}, row(i)...)...); err != nil {
					return err
				}
			}
			return nil
		}
		if err := insert("INSERT INTO run_actions (run, seq, intent, worker, tool, summary, started, finished, failed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", len(run.Actions), func(i int) []any {
			a := run.Actions[i]
			return []any{a.Seq, a.Intent, a.Worker, a.Tool, a.Summary, a.Started.UnixMicro(), micros(a.Finished), a.Failed}
		}); err != nil {
			return err
		}
		if err := insert("INSERT INTO run_requests (run, id, time, method, host, path, query, status, bytes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", len(run.Requests), func(i int) []any {
			r := run.Requests[i]
			return []any{r.ID, r.Time.UnixMicro(), r.Method, r.Host, r.Path, r.Query, r.Status, r.Bytes}
		}); err != nil {
			return err
		}
		return insert("INSERT INTO run_findings (run, id, class, name, severity, status, summary, time) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", len(run.Findings), func(i int) []any {
			f := run.Findings[i]
			return []any{f.ID, f.Class, f.Name, f.Severity, f.Status, f.Summary, micros(f.Time)}
		})
	})
}

// Runs returns every imported run, latest first.
func (s *Store) Runs(ctx context.Context) ([]RunSummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, task, name, status, started, finished, imported, warnings,
		(SELECT count(*) FROM run_actions WHERE run = runs.id),
		(SELECT count(*) FROM run_requests WHERE run = runs.id),
		(SELECT count(*) FROM run_findings WHERE run = runs.id)
		FROM runs ORDER BY started DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	runs := []RunSummary{}
	for rows.Next() {
		var r RunSummary
		var started, imported int64
		var finished sql.NullInt64
		var warnings []byte
		if err := rows.Scan(&r.ID, &r.Task, &r.Name, &r.Status, &started, &finished, &imported, &warnings, &r.Actions, &r.Requests, &r.Findings); err != nil {
			return nil, err
		}
		r.Started, r.Imported = time.UnixMicro(started).UTC(), time.UnixMicro(imported).UTC()
		if finished.Valid {
			t := time.UnixMicro(finished.Int64).UTC()
			r.Finished = &t
		}
		if err := json.Unmarshal(warnings, &r.Warnings); err != nil {
			return nil, err
		}
		runs = append(runs, r)
	}
	return runs, rows.Err()
}

// micros returns t for storing, or nil when it is not known.
func micros(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UnixMicro()
}
