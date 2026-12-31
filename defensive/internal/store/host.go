package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// HostEvent is one host event as the rules see it.
type HostEvent struct {
	ID      int64
	Time    time.Time
	Machine string
	User    string
	event.Activity
}

// HostEvents returns the host events stored after the given id, in the order
// they were stored.
func (s *Store) HostEvents(ctx context.Context, after int64, limit int) ([]HostEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, time, host, user, details FROM events WHERE id > ? AND kind = 'host' ORDER BY id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []HostEvent
	for rows.Next() {
		var e HostEvent
		var at int64
		var details []byte
		if err := rows.Scan(&e.ID, &at, &e.Machine, &e.User, &details); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(details, &e.Activity); err != nil {
			return nil, err
		}
		e.Time = time.UnixMicro(at).UTC()
		events = append(events, e)
	}
	return events, rows.Err()
}

// NearRequest is a web request made around a host event.
type NearRequest struct {
	Time         time.Time
	Source       netip.Addr
	Host         string
	Method, Path string
	Status       int
}

// RequestNear returns the web request to one of these sites closest in time to
// at, within the window on either side, or nil. Both sides count because some
// servers log when a request starts and others when it ends.
func (s *Store) RequestNear(ctx context.Context, sites []string, at time.Time, window time.Duration) (*NearRequest, error) {
	if len(sites) == 0 {
		return nil, nil
	}
	args := []any{at.Add(-window).UnixMicro(), at.Add(window).UnixMicro()}
	for _, site := range sites {
		args = append(args, site)
	}
	var r NearRequest
	var t int64
	var source []byte
	err := s.db.QueryRowContext(ctx, `SELECT time, source, host, coalesce(details ->> 'method', ''), coalesce(path, ''), coalesce(status, 0)
		FROM events INDEXED BY events_time WHERE time BETWEEN ? AND ? AND kind = 'web' AND host IN (?`+strings.Repeat(", ?", len(sites)-1)+`)
		ORDER BY abs(time - ?), id LIMIT 1`, append(args, at.UnixMicro())...).
		Scan(&t, &source, &r.Host, &r.Method, &r.Path, &r.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Time, r.Source = time.UnixMicro(t).UTC(), address(source)
	return &r, nil
}

// RequestNaming returns the web request to one of these sites closest in time to
// at, within the window on either side, whose path or query names name, or nil.
// The name is lower case. It must be a whole name in the text, so a longer name
// that ends in it does not count. Only the address and query are read, not the
// referer, because a browser sends its own page there. Text is matched as it
// was sent, so an encoded name is missed.
func (s *Store) RequestNaming(ctx context.Context, sites []string, name string, at time.Time, window time.Duration) (*NearRequest, error) {
	if len(sites) == 0 || name == "" {
		return nil, nil
	}
	args := []any{at.Add(-window).UnixMicro(), at.Add(window).UnixMicro()}
	for _, site := range sites {
		args = append(args, site)
	}
	args = append(args, name, name, at.UnixMicro())
	rows, err := s.db.QueryContext(ctx, `SELECT time, source, host, coalesce(details ->> 'method', ''), path, coalesce(details ->> 'query', ''), coalesce(status, 0)
		FROM events INDEXED BY events_time WHERE time BETWEEN ? AND ? AND kind = 'web' AND host IN (?`+strings.Repeat(", ?", len(sites)-1)+`)
		AND (instr(lower(path), ?) > 0 OR instr(lower(coalesce(details ->> 'query', '')), ?) > 0)
		ORDER BY abs(time - ?), id LIMIT 200`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r NearRequest
		var t int64
		var source []byte
		var query string
		if err := rows.Scan(&t, &source, &r.Host, &r.Method, &r.Path, &query, &r.Status); err != nil {
			return nil, err
		}
		if !namedIn(r.Path+"?"+query, name) {
			continue
		}
		if query != "" {
			r.Path += "?" + query
		}
		r.Time, r.Source = time.UnixMicro(t).UTC(), address(source)
		return &r, rows.Err()
	}
	return nil, rows.Err()
}

// namedIn reports whether name appears in text as a whole name. A letter, digit,
// dot or hyphen on either side means it is part of a longer name.
func namedIn(text, name string) bool {
	text = strings.ToLower(text)
	for from := 0; ; {
		j := strings.Index(text[from:], name)
		if j < 0 {
			return false
		}
		start, end := from+j, from+j+len(name)
		if (start == 0 || !nameByte(text[start-1])) && (end == len(text) || !nameByte(text[end])) {
			return true
		}
		from = start + 1
	}
}

func nameByte(c byte) bool {
	return c == '.' || c == '-' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

// Remember notes that a rule saw key on a machine at a time. It returns when it
// first did, and whether it has flagged it.
func (s *Store) Remember(ctx context.Context, rule, machine, key string, at time.Time) (first time.Time, flagged bool, err error) {
	if _, err = s.db.ExecContext(ctx, "INSERT OR IGNORE INTO usual (rule, machine, key, first) VALUES (?, ?, ?, ?)", rule, machine, key, at.UnixMicro()); err != nil {
		return first, false, err
	}
	var t int64
	err = s.db.QueryRowContext(ctx, "SELECT first, flagged FROM usual WHERE rule = ? AND machine = ? AND key = ?", rule, machine, key).Scan(&t, &flagged)
	return time.UnixMicro(t).UTC(), flagged, err
}

// Flag keeps a remembered key from counting as usual.
func (s *Store) Flag(ctx context.Context, rule, machine, key string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE usual SET flagged = 1 WHERE rule = ? AND machine = ? AND key = ?", rule, machine, key)
	return err
}

// Seen is something a rule has remembered.
type Seen struct {
	Machine, Key string
	First        time.Time
}

// Remembered returns what a rule first saw between two times.
func (s *Store) Remembered(ctx context.Context, rule string, from, to time.Time) ([]Seen, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT machine, key, first FROM usual WHERE rule = ? AND first BETWEEN ? AND ? ORDER BY first, machine, key",
		rule, from.UnixMicro(), to.UnixMicro())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var seen []Seen
	for rows.Next() {
		var r Seen
		var first int64
		if err := rows.Scan(&r.Machine, &r.Key, &first); err != nil {
			return nil, err
		}
		r.First = time.UnixMicro(first).UTC()
		seen = append(seen, r)
	}
	return seen, rows.Err()
}
