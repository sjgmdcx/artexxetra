package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// Record is one event as the rules see it.
type Record struct {
	ID      int64      `json:"-"`
	Time    time.Time  `json:"time"`
	Kind    string     `json:"kind"`
	Source  netip.Addr `json:"source"`
	Host    string     `json:"host"`
	User    string     `json:"user,omitempty"`
	Method  string     `json:"method,omitempty"`
	Path    string     `json:"path,omitempty"`
	Status  int        `json:"status,omitempty"`
	Query   string     `json:"query,omitempty"`
	Referer string     `json:"referer,omitempty"`
	Action  string     `json:"action,omitempty"`
	Object  string     `json:"object,omitempty"`
	Result  string     `json:"result,omitempty"`
	// UserAgent is what a web client called itself. Anyone can set it.
	UserAgent string `json:"userAgent,omitempty"`
	// Rows and Note are of a database statement.
	Rows int64  `json:"rows,omitempty"`
	Note string `json:"note,omitempty"`
	// Length headers of a web request.
	ContentLength    string `json:"contentLength,omitempty"`
	TransferEncoding string `json:"transferEncoding,omitempty"`
	// ContentType is what a web client said its body was.
	ContentType string `json:"contentType,omitempty"`
	BodyShape   string `json:"bodyShape,omitempty"`
	// Of a checked token.
	Reason    string `json:"reason,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
	KeyID     string `json:"keyId,omitempty"`
	// Firewall is what our web firewall did with a request, and FirewallRules
	// the rules that matched.
	Firewall      string `json:"firewall,omitempty"`
	FirewallRules string `json:"firewallRules,omitempty"`
	// Trap is which decoy of our web firewall the request used.
	Trap string `json:"trap,omitempty"`
	// Elapsed is how long the server took to answer a web request, in milliseconds.
	Elapsed int64 `json:"elapsedMs,omitempty"`
	// Flag is of a text an AI application recorded.
	Flag string `json:"flag,omitempty"`
	// Destination and Port are of a connection.
	Destination string `json:"destination,omitempty"`
	Port        int    `json:"port,omitempty"`
	// Exists says the host has answered this path successfully, to anyone. It is
	// only filled in when asked for.
	Exists bool `json:"exists,omitempty"`
}

// Records selects events for the rules. Zero fields match everything.
type Records struct {
	After, UpTo int64 // ids: after is left out, up to is included
	From, To    time.Time
	Kind        string
	Source      netip.Prefix
	User, Host  string
	Limit       int // keeps the newest
	Exists      bool
	// MissingOnly keeps the addresses that asked the host for something missing in this time.
	MissingOnly bool
}

// Records returns matching events, oldest first.
func (s *Store) Records(ctx context.Context, q Records) ([]Record, error) {
	query := `SELECT id, time, kind, source, host, user, coalesce(details ->> 'method', ''), coalesce(path, ''), coalesce(status, 0),
		coalesce(details ->> 'referer', ''), coalesce(details ->> 'action', ''), coalesce(details ->> 'object', ''), coalesce(details ->> 'result', ''),
		coalesce(details ->> 'query', ''), coalesce(details ->> 'destination', ''), coalesce(details ->> 'port', 0),
		coalesce(details ->> 'reason', ''), coalesce(details ->> 'algorithm', ''), coalesce(details ->> 'keyId', ''),
		coalesce(details ->> 'contentLength', ''), coalesce(details ->> 'transferEncoding', ''), coalesce(details ->> 'contentType', ''), coalesce(details ->> 'bodyShape', ''), coalesce(details ->> 'userAgent', ''), coalesce(details ->> 'rows', 0), coalesce(details ->> 'note', ''), coalesce(details ->> 'flag', ''),
		coalesce(details ->> 'firewall', ''), coalesce(details ->> 'firewallRules', ''),
		coalesce(details ->> 'trap', ''), coalesce(details ->> 'elapsedMs', 0), `
	if q.Exists {
		query += `EXISTS (SELECT 1 FROM events other WHERE other.host = events.host AND other.path = events.path AND other.status BETWEEN 200 AND 299)`
	} else {
		query += "0"
	}
	query += " AS found FROM events"
	// An audit log's account has its own index.
	account := (q.Kind == string(event.KindCloud) || q.Kind == string(event.KindDB)) && q.Host != "" && q.User != ""
	if account {
		query += " INDEXED BY events_account"
	} else if q.Source.IsValid() {
		// Otherwise SQLite may read everything in the time range to find one address.
		query += " INDEXED BY events_source"
	}
	query += " WHERE 1"
	var args []any
	add := func(condition string, values ...any) {
		query += " AND " + condition
		args = append(args, values...)
	}
	if q.After > 0 {
		add("id > ?", q.After)
	}
	if q.UpTo > 0 {
		add("id <= ?", q.UpTo)
	}
	if !q.From.IsZero() {
		add("time >= ?", q.From.UnixMicro())
	}
	if !q.To.IsZero() {
		add("time <= ?", q.To.UnixMicro())
	}
	if q.Kind != "" {
		add("+kind = ?", q.Kind)
	}
	if q.Source.IsValid() {
		first, last := sourceRange(q.Source)
		add("source BETWEEN ? AND ?", first, last)
	}
	if account {
		add("kind IN ('cloud', 'db')") // as the index says
		add("host = ?", q.Host)
		add("user = ?", q.User)
	} else {
		if q.User != "" {
			add("+user = ?", q.User)
		}
		if q.Host != "" {
			add("+host = ?", q.Host)
		}
	}
	if q.MissingOnly {
		add(`source IN (SELECT source FROM events WHERE host = ? AND time BETWEEN ? AND ? AND status IN (404, 410))`,
			q.Host, q.From.UnixMicro(), q.To.UnixMicro())
	}
	if q.Limit <= 0 {
		q.Limit = 1_000_000
	}
	rows, err := s.db.QueryContext(ctx, "SELECT * FROM ("+query+" ORDER BY time DESC, id DESC LIMIT ?) ORDER BY time, id", append(args, q.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []Record
	for rows.Next() {
		var r Record
		var at int64
		var source []byte
		if err := rows.Scan(&r.ID, &at, &r.Kind, &source, &r.Host, &r.User, &r.Method, &r.Path, &r.Status, &r.Referer, &r.Action, &r.Object, &r.Result, &r.Query, &r.Destination, &r.Port, &r.Reason, &r.Algorithm, &r.KeyID, &r.ContentLength, &r.TransferEncoding, &r.ContentType, &r.BodyShape, &r.UserAgent, &r.Rows, &r.Note, &r.Flag, &r.Firewall, &r.FirewallRules, &r.Trap, &r.Elapsed, &r.Exists); err != nil {
			return nil, err
		}
		r.Time, r.Source = time.UnixMicro(at).UTC(), address(source)
		records = append(records, r)
	}
	return records, rows.Err()
}

// LastEvent returns the id of the newest stored event.
func (s *Store) LastEvent(ctx context.Context) (id int64, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT coalesce(max(id), 0) FROM events").Scan(&id)
	return id, err
}

// RuleVersion is one saved version of a rule. The definition and tests belong to the detect package.
type RuleVersion struct {
	Rule       string          `json:"-"`
	Version    int             `json:"version"`
	Definition json.RawMessage `json:"-"`
	Tests      json.RawMessage `json:"-"`
	Note       string          `json:"note"`
	Saved      time.Time       `json:"saved"`
}

// RuleVersions returns every saved version of every rule, by rule and then oldest first.
func (s *Store) RuleVersions(ctx context.Context) ([]RuleVersion, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT rule, version, definition, tests, note, saved FROM rule_versions ORDER BY rule, version")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var versions []RuleVersion
	for rows.Next() {
		var v RuleVersion
		var definition, tests []byte
		var saved int64
		if err := rows.Scan(&v.Rule, &v.Version, &definition, &tests, &v.Note, &saved); err != nil {
			return nil, err
		}
		v.Definition, v.Tests, v.Saved = definition, tests, time.UnixMicro(saved).UTC()
		versions = append(versions, v)
	}
	return versions, rows.Err()
}

// AddRuleVersion saves v as the rule's next version. A rule saved for the first
// time starts at the newest event, so old events do not raise alerts.
func (s *Store) AddRuleVersion(ctx context.Context, v RuleVersion) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO rule_versions (rule, version, definition, tests, note, saved)
			VALUES (?1, (SELECT coalesce(max(version), 0) + 1 FROM rule_versions WHERE rule = ?1), ?2, ?3, ?4, ?5)`,
			v.Rule, string(v.Definition), string(v.Tests), v.Note, time.Now().UnixMicro())
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO rules (rule, event) VALUES (?, (SELECT coalesce(max(id), 0) FROM events))", v.Rule)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(v.Definition)
		return s.record(ctx, tx, "saved rule", v.Rule, fmt.Sprintf("definition %x: %s", sum[:8], v.Note))
	})
}
