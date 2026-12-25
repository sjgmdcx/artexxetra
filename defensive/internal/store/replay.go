package store

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
)

// RunSteps returns the tool use and requests of one imported run, oldest first.
// It returns sql.ErrNoRows when there is no such run.
func (s *Store) RunSteps(ctx context.Context, id int64) (*artex.Run, error) {
	run := &artex.Run{}
	var started int64
	var finished sql.NullInt64
	err := s.db.QueryRowContext(ctx, "SELECT task, name, started, finished FROM runs WHERE id = ?", id).
		Scan(&run.TaskID, &run.Name, &started, &finished)
	if err != nil {
		return nil, err
	}
	run.Started = time.UnixMicro(started).UTC()
	if finished.Valid {
		run.Finished = time.UnixMicro(finished.Int64).UTC()
	}

	rows, err := s.db.QueryContext(ctx, "SELECT seq, intent, worker, tool, summary, started, finished, failed FROM run_actions WHERE run = ? ORDER BY started, seq", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a artex.Action
		var at int64
		var end sql.NullInt64
		if err := rows.Scan(&a.Seq, &a.Intent, &a.Worker, &a.Tool, &a.Summary, &at, &end, &a.Failed); err != nil {
			return nil, err
		}
		a.Started = time.UnixMicro(at).UTC()
		if end.Valid {
			a.Finished = time.UnixMicro(end.Int64).UTC()
		}
		run.Actions = append(run.Actions, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	requests, err := s.db.QueryContext(ctx, "SELECT id, time, method, host, path, query, status, bytes FROM run_requests WHERE run = ? ORDER BY time, rowid", id)
	if err != nil {
		return nil, err
	}
	defer requests.Close()
	for requests.Next() {
		var r artex.Request
		var at int64
		if err := requests.Scan(&r.ID, &at, &r.Method, &r.Host, &r.Path, &r.Query, &r.Status, &r.Bytes); err != nil {
			return nil, err
		}
		r.Time = time.UnixMicro(at).UTC()
		run.Requests = append(run.Requests, r)
	}
	return run, requests.Err()
}

// Logged is one request from our web logs, without the parts a replay does not need.
type Logged struct {
	ID     int64
	Time   time.Time
	Source netip.Addr
	Host   string
	Method string
	Path   string
	Status int
}

// WebRequests calls each for every logged web request from first to last, oldest first.
func (s *Store) WebRequests(ctx context.Context, first, last time.Time, each func(Logged)) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id, time, source, host, coalesce(details ->> 'method', ''), path, status
		FROM events WHERE time BETWEEN ? AND ? AND kind = 'web' ORDER BY time, id`, first.UnixMicro(), last.UnixMicro())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var l Logged
		var at int64
		var source []byte
		if err := rows.Scan(&l.ID, &at, &source, &l.Host, &l.Method, &l.Path, &l.Status); err != nil {
			return err
		}
		l.Time, l.Source = time.UnixMicro(at).UTC(), address(source)
		each(l)
	}
	return rows.Err()
}

// Earliest returns the time of the oldest event still kept, or zero when there are none.
func (s *Store) Earliest(ctx context.Context) (time.Time, error) {
	var at int64
	err := s.db.QueryRowContext(ctx, "SELECT time FROM events ORDER BY time LIMIT 1").Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.UnixMicro(at).UTC(), nil
}

// DetectionsBetween returns the detections that share some time with first to last.
func (s *Store) DetectionsBetween(ctx context.Context, first, last time.Time) ([]Detection, error) {
	return s.detections(ctx, selectDetections+"WHERE last >= ? AND first <= ? ORDER BY first, id", first.UnixMicro(), last.UnixMicro())
}
