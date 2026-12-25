package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"time"
)

// Detection is one stretch of suspicious activity that a rule noticed.
type Detection struct {
	ID        int64     `json:"id"`
	Rule      string    `json:"rule"`
	Source    string    `json:"source"` // an address, an IPv6 /64 network, or "account NAME"
	Host      string    `json:"host"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	Triggered time.Time `json:"triggered"` // when the rule had seen enough
	DetectionDetails
}

// DetectionDetails explain a detection. Paths were chosen by the client, so treat them as hostile.
type DetectionDetails struct {
	Technique string   `json:"technique"` // MITRE ATT&CK
	Slow      bool     `json:"slow"`      // only the long time window noticed it
	Requests  int      `json:"requests"`
	Guesses   int      `json:"guesses"`  // different paths that don't exist
	Examples  []string `json:"examples"` // some of those paths
	Found     []string `json:"found"`    // some of the paths that did exist
	// Count and Counted say what reached the rule's limit.
	Count   int    `json:"count"`
	Counted string `json:"counted"`
	FoundAs string `json:"foundAs,omitempty"` // the heading for Found, when it is not paths that exist
	// Addresses are those behind a detection whose Source is not an address.
	Addresses []string `json:"addresses,omitempty"`
	// Machine is where a program did what was noticed.
	Machine string `json:"machine,omitempty"`
}

// Actor is one source acting on one host.
type Actor struct {
	Source netip.Prefix
	Host   string
}

// Missing lists who asked for paths that don't exist, and between which times.
type Missing map[Actor]struct{ First, Last time.Time }

// ActorPrefix treats an IPv6 /64 network as one source, because one machine can
// use every address in it.
func ActorPrefix(a netip.Addr) netip.Prefix {
	bits := a.BitLen()
	if a.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(a, bits).Masked()
}

// Missing returns the not-found answers among the next events after the given
// id, and the id of the last event it looked at.
func (s *Store) Missing(ctx context.Context, after int64, limit int) (Missing, int64, error) {
	last := after
	err := s.db.QueryRowContext(ctx, "SELECT coalesce(max(id), ?) FROM (SELECT id FROM events WHERE id > ? ORDER BY id LIMIT ?)", after, after, limit).Scan(&last)
	if err != nil {
		return nil, after, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT source, host, min(time), max(time) FROM events
		WHERE id > ? AND id <= ? AND status IN (404, 410) GROUP BY source, host`, after, last)
	if err != nil {
		return nil, after, err
	}
	defer rows.Close()
	missing := Missing{}
	for rows.Next() {
		var source []byte
		var host string
		var first, end int64
		if err := rows.Scan(&source, &host, &first, &end); err != nil {
			return nil, after, err
		}
		actor := Actor{ActorPrefix(address(source)), host}
		span, seen := missing[actor]
		if t := time.UnixMicro(first).UTC(); !seen || t.Before(span.First) {
			span.First = t
		}
		if t := time.UnixMicro(end).UTC(); t.After(span.Last) {
			span.Last = t
		}
		missing[actor] = span
	}
	return missing, last, rows.Err()
}

// Request is what the rules need to know about one web request.
type Request struct {
	Time    time.Time
	Path    string
	Referer string
	Status  int
	Exists  bool // the host has answered this path successfully, to anyone
}

// Requests returns what one actor asked for from first to last, both included, oldest first.
func (s *Store) Requests(ctx context.Context, a Actor, first, last time.Time) ([]Request, error) {
	low, high := sourceRange(a.Source)
	rows, err := s.db.QueryContext(ctx, `SELECT time, path, coalesce(details ->> 'referer', ''), status,
		status BETWEEN 200 AND 299 OR status = 304 OR (status IN (404, 410) AND EXISTS (
			SELECT 1 FROM events other WHERE other.host = events.host AND other.path = events.path AND other.status BETWEEN 200 AND 299))
		FROM events INDEXED BY events_source WHERE source BETWEEN ? AND ? AND host = ? AND time BETWEEN ? AND ? AND kind = 'web' AND path <> '' ORDER BY time, id`,
		low, high, a.Host, first.UnixMicro(), last.UnixMicro())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var requests []Request
	for rows.Next() {
		var r Request
		var at int64
		if err := rows.Scan(&at, &r.Path, &r.Referer, &r.Status, &r.Exists); err != nil {
			return nil, err
		}
		r.Time = time.UnixMicro(at).UTC()
		requests = append(requests, r)
	}
	return requests, rows.Err()
}

// RuleProgress returns the last event that a rule has looked at.
func (s *Store) RuleProgress(ctx context.Context, rule string) (id int64, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT event FROM rules WHERE rule = ?", rule).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return id, err
}

// SetRuleProgress saves the last event that a rule has looked at.
func (s *Store) SetRuleProgress(ctx context.Context, rule string, id int64) error {
	_, err := s.db.ExecContext(ctx, "INSERT OR REPLACE INTO rules (rule, event) VALUES (?, ?)", rule, id)
	return err
}

const selectDetections = "SELECT id, rule, source, host, first, last, triggered, details FROM detections "

// Overlapping returns the detections by the same rule, of the same source and
// host, that share some time with d.
func (s *Store) Overlapping(ctx context.Context, d Detection) ([]Detection, error) {
	return s.detections(ctx, selectDetections+"WHERE rule = ? AND source = ? AND host = ? AND last >= ? AND first <= ?",
		d.Rule, d.Source, d.Host, d.First.UnixMicro(), d.Last.UnixMicro())
}

// Detections returns the latest detections first.
func (s *Store) Detections(ctx context.Context, limit int) ([]Detection, error) {
	return s.detections(ctx, selectDetections+"ORDER BY last DESC, id DESC LIMIT ?", limit)
}

func (s *Store) detections(ctx context.Context, query string, args ...any) ([]Detection, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	found := []Detection{}
	for rows.Next() {
		var d Detection
		var first, last, triggered int64
		var details []byte
		if err := rows.Scan(&d.ID, &d.Rule, &d.Source, &d.Host, &first, &last, &triggered, &details); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(details, &d.DetectionDetails); err != nil {
			return nil, err
		}
		d.First, d.Last, d.Triggered = time.UnixMicro(first).UTC(), time.UnixMicro(last).UTC(), time.UnixMicro(triggered).UTC()
		found = append(found, d)
	}
	return found, rows.Err()
}

// SaveDetection stores d in place of the detections it replaces. It keeps the
// oldest of their ids, or gets a new one.
func (s *Store) SaveDetection(ctx context.Context, d Detection, replaces []Detection) error {
	details, err := json.Marshal(d.DetectionDetails)
	if err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		var id any
		for _, old := range replaces {
			if _, err := tx.ExecContext(ctx, "DELETE FROM detections WHERE id = ?", old.ID); err != nil {
				return err
			}
			if oldest, ok := id.(int64); !ok || old.ID < oldest {
				id = old.ID
			}
		}
		// Alerts follow the id that is kept. The others may be used again.
		for _, old := range replaces {
			if kept, _ := id.(int64); old.ID != kept {
				if _, err := tx.ExecContext(ctx, "UPDATE OR IGNORE alert_detections SET detection = ? WHERE detection = ?", kept, old.ID); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, "DELETE FROM alert_detections WHERE detection = ?", old.ID); err != nil {
					return err
				}
			}
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO detections (id, rule, source, host, first, last, triggered, details) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
			id, d.Rule, d.Source, d.Host, d.First.UnixMicro(), d.Last.UnixMicro(), d.Triggered.UnixMicro(), string(details))
		return err
	})
}
