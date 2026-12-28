package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/intel"
)

// Indicators a person took from a report are kept under a feed of their own, so
// that they can be told apart and removed together.
const reportFeed = "report: "

// Report is the indicators kept from one report.
type Report struct {
	Name       string    `json:"name"`
	Indicators int       `json:"indicators"`
	Until      time.Time `json:"until"`
}

// KeepReport adds indicators taken from a report to the threat intelligence.
func (s *Store) KeepReport(ctx context.Context, name string, indicators []intel.Indicator, stale time.Time) error {
	if err := s.SaveIndicators(ctx, reportFeed+name, intel.Feed{Indicators: indicators}, stale); err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		return s.record(ctx, tx, "added indicators from a report", name, fmt.Sprintf("%d indicators", len(indicators)))
	})
}

// Reports lists the reports whose indicators are kept.
func (s *Store) Reports(ctx context.Context) ([]Report, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT substr(feed, ?), count(*), max(ends) FROM indicators
		WHERE substr(feed, 1, ?) = ? GROUP BY feed ORDER BY feed`, len(reportFeed)+1, len(reportFeed), reportFeed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Report{}
	for rows.Next() {
		var r Report
		var until int64
		if err := rows.Scan(&r.Name, &r.Indicators, &until); err != nil {
			return nil, err
		}
		r.Until = time.UnixMicro(until).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// RemoveReport takes a report's indicators out again. It reports whether there
// were any.
func (s *Store) RemoveReport(ctx context.Context, name string) (found bool, err error) {
	err = s.write(ctx, func(tx *sql.Tx) error {
		done, err := tx.ExecContext(ctx, "DELETE FROM indicators WHERE feed = ?", reportFeed+name)
		if err != nil {
			return err
		}
		n, err := done.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		found = true
		// What is no longer listed by anyone is searched for afresh if it comes back.
		if _, err := tx.ExecContext(ctx, "DELETE FROM hunted WHERE (kind, value) NOT IN (SELECT kind, value FROM indicators)"); err != nil {
			return err
		}
		return s.record(ctx, tx, "removed a report's indicators", name, fmt.Sprintf("%d indicators", n))
	})
	return found, err
}
