package store

import (
	"context"
	"database/sql"
	"slices"
	"time"
)

// Arrived records that lines came in from a log: how many, how many could not be
// read, and the time of the newest event among them, or zero when there is none.
func (s *Store) Arrived(ctx context.Context, file string, lines, unreadable int, newest time.Time) error {
	now := time.Now()
	lag := int64(-1) // unknown
	if !newest.IsZero() {
		lag = max(now.Sub(newest).Microseconds(), 0)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO arrivals (file, hour, lines, unreadable, last, lag) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
		ON CONFLICT (file, hour) DO UPDATE SET lines = lines + ?3, unreadable = unreadable + ?4, last = ?5,
			lag = iif(?6 < 0, lag, ?6)`,
		file, now.Truncate(time.Hour).UnixMicro(), lines, unreadable, now.UnixMicro(), lag)
	return err
}

// Arrival is how one log has been arriving.
type Arrival struct {
	File string
	Host string
	Last time.Time // when lines last came in
	// Lag is how old the newest event was when it came in. Nil when not known.
	Lag *time.Duration
	// Lines and Unreadable count those of this hour and the one before.
	Lines, Unreadable int
}

// Arrivals returns every log that has arrived, by name.
func (s *Store) Arrivals(ctx context.Context) ([]Arrival, error) {
	// SQLite takes lag from the row that has the latest last.
	rows, err := s.db.QueryContext(ctx, `SELECT a.file, coalesce(l.host, ''), a.last, a.lag, a.lines, a.unreadable FROM (
			SELECT file, max(last) AS last, lag, sum(iif(hour >= ?1, lines, 0)) AS lines, sum(iif(hour >= ?1, unreadable, 0)) AS unreadable
			FROM arrivals GROUP BY file) a
		LEFT JOIN logs l ON l.file = a.file ORDER BY a.file`, time.Now().Truncate(time.Hour).Add(-time.Hour).UnixMicro())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	all := []Arrival{}
	for rows.Next() {
		var a Arrival
		var last, lag int64
		if err := rows.Scan(&a.File, &a.Host, &last, &lag, &a.Lines, &a.Unreadable); err != nil {
			return nil, err
		}
		a.Last = time.UnixMicro(last).UTC()
		if lag >= 0 {
			d := time.Duration(lag) * time.Microsecond
			a.Lag = &d
		}
		all = append(all, a)
	}
	return all, rows.Err()
}

// RuleFailure is a rule that did not run to the end the last time it was tried.
type RuleFailure struct {
	Rule  string    `json:"rule"`
	Since time.Time `json:"since"`
	Error string    `json:"error"`
}

// SetRuleFailure records that a rule failed, or with "" that it ran.
func (s *Store) SetRuleFailure(ctx context.Context, rule, why string) error {
	if why == "" {
		_, err := s.db.ExecContext(ctx, "DELETE FROM rule_failures WHERE rule = ?", rule)
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO rule_failures (rule, since, error) VALUES (?1, ?2, ?3)
		ON CONFLICT (rule) DO UPDATE SET error = ?3`, rule, time.Now().UnixMicro(), why)
	return err
}

// RuleFailures returns the rules that are failing.
func (s *Store) RuleFailures(ctx context.Context) ([]RuleFailure, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT rule, since, error FROM rule_failures ORDER BY rule")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	all := []RuleFailure{}
	for rows.Next() {
		var f RuleFailure
		var since int64
		if err := rows.Scan(&f.Rule, &since, &f.Error); err != nil {
			return nil, err
		}
		f.Since = time.UnixMicro(since).UTC()
		all = append(all, f)
	}
	return all, rows.Err()
}

// Spread is how long something took, over several times it happened.
type Spread struct {
	Count            int
	Typical, Longest time.Duration // the middle one, and the worst
}

func (s *Store) spread(ctx context.Context, query string, args ...any) (Spread, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return Spread{}, err
	}
	defer rows.Close()
	var all []time.Duration
	for rows.Next() {
		var micros sql.NullInt64
		if err := rows.Scan(&micros); err != nil {
			return Spread{}, err
		}
		if micros.Valid {
			all = append(all, max(time.Duration(micros.Int64)*time.Microsecond, 0))
		}
	}
	if err := rows.Err(); err != nil || len(all) == 0 {
		return Spread{}, err
	}
	slices.Sort(all)
	return Spread{len(all), all[len(all)/2], all[len(all)-1]}, nil
}

// Delays are how long alerts took to be raised after the event that set them
// off, and blocks to be applied after they were made, for those since a time.
// Alerts about our own logs and rules are left out: nothing set them off.
func (s *Store) Delays(ctx context.Context, since time.Time) (detect, enforce Spread, err error) {
	detect, err = s.spread(ctx, `SELECT a.raised - (SELECT min(triggered) FROM detections
			WHERE id IN (SELECT detection FROM alert_detections WHERE alert = a.id))
		FROM alerts a WHERE a.raised >= ? AND source NOT LIKE 'log %' AND source NOT LIKE 'rule %' LIMIT 1000`, since.UnixMicro())
	if err == nil {
		enforce, err = s.spread(ctx, `SELECT r.applied - b.created FROM block_reports r JOIN blocks b ON b.id = r.block
			WHERE r.applied >= ? LIMIT 1000`, since.UnixMicro())
	}
	return detect, enforce, err
}
