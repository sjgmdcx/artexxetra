// Package store keeps everything the defensive side collects in one SQLite database.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // the database driver

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// migrations build the database, one step per version. Only ever add to the end.
var migrations = []string{
	// Times are microseconds since 1970. Sources are 16 bytes, so that a network is one range.
	// AUTOINCREMENT keeps deleted ids from being used again.
	`CREATE TABLE events (
		id      INTEGER PRIMARY KEY AUTOINCREMENT,
		time    INTEGER NOT NULL,
		kind    TEXT NOT NULL,
		source  BLOB NOT NULL,
		host    TEXT NOT NULL,
		user    TEXT NOT NULL,
		path    TEXT,
		status  INTEGER,
		details TEXT NOT NULL
	);
	CREATE INDEX events_time ON events (time);
	CREATE INDEX events_source ON events (source, host, time);
	CREATE INDEX events_path ON events (host, path, status);
	CREATE TABLE logs (
		file    TEXT PRIMARY KEY,
		host    TEXT NOT NULL,
		offset  INTEGER NOT NULL,
		head    BLOB,
		stored  INTEGER NOT NULL,
		skipped INTEGER NOT NULL
	) WITHOUT ROWID;`,

	`CREATE TABLE runs (
		id       INTEGER PRIMARY KEY,
		source   TEXT NOT NULL,
		task     TEXT NOT NULL,
		name     TEXT NOT NULL,
		status   TEXT NOT NULL,
		started  INTEGER NOT NULL,
		finished INTEGER,
		warnings TEXT NOT NULL,
		imported INTEGER NOT NULL
	);
	CREATE TABLE run_actions (
		run      INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
		seq      INTEGER NOT NULL,
		intent   TEXT NOT NULL,
		worker   TEXT NOT NULL,
		tool     TEXT NOT NULL,
		summary  TEXT NOT NULL,
		started  INTEGER NOT NULL,
		finished INTEGER,
		failed   INTEGER NOT NULL
	);
	CREATE INDEX run_actions_run ON run_actions (run, seq);
	CREATE TABLE run_requests (
		run    INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
		id     TEXT NOT NULL,
		time   INTEGER NOT NULL,
		method TEXT NOT NULL,
		host   TEXT NOT NULL,
		path   TEXT NOT NULL,
		query  TEXT NOT NULL,
		status INTEGER NOT NULL,
		bytes  INTEGER NOT NULL
	);
	CREATE INDEX run_requests_run ON run_requests (run, time);
	CREATE TABLE run_findings (
		run      INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
		id       TEXT NOT NULL,
		class    TEXT NOT NULL,
		name     TEXT NOT NULL,
		severity TEXT NOT NULL,
		status   TEXT NOT NULL,
		summary  TEXT NOT NULL,
		time     INTEGER
	);
	CREATE INDEX run_findings_run ON run_findings (run, time);`,

	`CREATE TABLE detections (
		id        INTEGER PRIMARY KEY,
		rule      TEXT NOT NULL,
		source    TEXT NOT NULL,
		host      TEXT NOT NULL,
		first     INTEGER NOT NULL,
		last      INTEGER NOT NULL,
		triggered INTEGER NOT NULL,
		details   TEXT NOT NULL
	);
	CREATE INDEX detections_source ON detections (rule, source, host, last);
	CREATE TABLE rules (
		rule  TEXT PRIMARY KEY,
		event INTEGER NOT NULL
	) WITHOUT ROWID;`,

	`CREATE TABLE rule_versions (
		rule       TEXT NOT NULL,
		version    INTEGER NOT NULL,
		definition TEXT NOT NULL,
		tests      TEXT NOT NULL,
		note       TEXT NOT NULL,
		saved      INTEGER NOT NULL,
		PRIMARY KEY (rule, version)
	) WITHOUT ROWID;`,

	// through is the latest activity an alert held when it was closed.
	`CREATE TABLE alerts (
		id       INTEGER PRIMARY KEY AUTOINCREMENT,
		source   TEXT NOT NULL,
		severity INTEGER NOT NULL,
		first    INTEGER NOT NULL,
		last     INTEGER NOT NULL,
		closed   INTEGER,
		through  INTEGER,
		reason   TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX alerts_source ON alerts (source, last);
	CREATE TABLE alert_detections (
		alert     INTEGER NOT NULL REFERENCES alerts ON DELETE CASCADE,
		detection INTEGER NOT NULL,
		PRIMARY KEY (detection, alert)
	) WITHOUT ROWID;
	CREATE INDEX alert_detections_alert ON alert_detections (alert);`,

	// A result is what a person saw when a technique was tried in a lab run. The
	// run is kept by name, so that a result outlives the imported copy.
	`CREATE TABLE lab_results (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		technique TEXT NOT NULL,
		outcome   TEXT NOT NULL,
		task      TEXT NOT NULL,
		name      TEXT NOT NULL,
		ran       INTEGER NOT NULL,
		note      TEXT NOT NULL,
		recorded  INTEGER NOT NULL
	);`,

	// Senders are the machines that may send us their logs. Only a hash of each
	// token is kept.
	`CREATE TABLE senders (
		name    TEXT PRIMARY KEY,
		token   BLOB NOT NULL UNIQUE,
		created INTEGER NOT NULL
	) WITHOUT ROWID;`,

	// What each host rule has seen on each machine. The row with an empty key
	// says when the rule first saw the machine.
	`CREATE TABLE usual (
		rule    TEXT NOT NULL,
		machine TEXT NOT NULL,
		key     TEXT NOT NULL,
		first   INTEGER NOT NULL,
		flagged INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (rule, machine, key)
	) WITHOUT ROWID;`,

	// Blocks are never deleted: they are the record of what was blocked. lifted
	// is when a person undid one before it ended.
	`CREATE TABLE blocks (
		id      INTEGER PRIMARY KEY AUTOINCREMENT,
		source  TEXT NOT NULL,
		reason  TEXT NOT NULL,
		created INTEGER NOT NULL,
		until   INTEGER NOT NULL,
		lifted  INTEGER
	);`,

	// Alerts a person has said are not part of a linked attack.
	`CREATE TABLE apart (
		alert INTEGER PRIMARY KEY REFERENCES alerts ON DELETE CASCADE,
		at    INTEGER NOT NULL
	);`,

	// Containments are the record of what was cut off, so they are never deleted.
	`CREATE TABLE containments (
		id      INTEGER PRIMARY KEY AUTOINCREMENT,
		kind    TEXT NOT NULL,
		machine TEXT NOT NULL,
		account TEXT NOT NULL,
		reason  TEXT NOT NULL,
		created INTEGER NOT NULL,
		until   INTEGER NOT NULL,
		lifted  INTEGER
	);`,

	// The latest retest of each finding of an imported run.
	`CREATE TABLE retests (
		run      INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
		finding  TEXT NOT NULL,
		retest   INTEGER NOT NULL,
		status   TEXT NOT NULL,
		verdict  TEXT NOT NULL,
		started  INTEGER,
		finished INTEGER,
		PRIMARY KEY (run, finding)
	) WITHOUT ROWID;`,

	// Rules on audit logs read one account's history at a time.
	`CREATE INDEX events_account ON events (host, user, time) WHERE kind IN ('cloud', 'db');`,

	// Programs that may read the blocks, to enforce them.
	`CREATE TABLE blockers (
		name  TEXT PRIMARY KEY,
		key   BLOB NOT NULL UNIQUE,
		asked INTEGER NOT NULL
	) WITHOUT ROWID;`,

	// A challenge asks a source to prove it is a person, in place of refusing it.
	`ALTER TABLE blocks ADD COLUMN challenge INTEGER NOT NULL DEFAULT 0;`,
	`CREATE TABLE indicators (
		id       TEXT NOT NULL,
		kind     TEXT NOT NULL,
		value    TEXT NOT NULL,
		port     INTEGER NOT NULL,
		name     TEXT NOT NULL,
		feed     TEXT NOT NULL,
		modified INTEGER NOT NULL,
		starts   INTEGER NOT NULL,
		ends     INTEGER NOT NULL,
		PRIMARY KEY (id, kind, value, port)
	);`,
	`CREATE TABLE evidence (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		alert     INTEGER NOT NULL,
		machine   TEXT NOT NULL,
		asked     INTEGER NOT NULL,
		collected INTEGER NOT NULL DEFAULT 0,
		paths     TEXT NOT NULL,
		found     TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX evidence_alert ON evidence (alert, machine);`,
	`CREATE TABLE mcp_servers (server TEXT PRIMARY KEY, first INTEGER NOT NULL);
	CREATE TABLE mcp_tools (server TEXT NOT NULL, name TEXT NOT NULL, hash TEXT NOT NULL, PRIMARY KEY (server, name));
	CREATE TABLE mcp_findings (
		id     INTEGER PRIMARY KEY AUTOINCREMENT,
		rule   TEXT NOT NULL,
		server TEXT NOT NULL,
		key    TEXT NOT NULL,
		detail TEXT NOT NULL,
		at     INTEGER NOT NULL,
		UNIQUE (rule, server, key)
	);`,
	`CREATE TABLE held_calls (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		hash      TEXT NOT NULL,
		agent     TEXT NOT NULL,
		tool      TEXT NOT NULL,
		arguments TEXT NOT NULL,
		asked     INTEGER NOT NULL,
		state     TEXT NOT NULL,
		decided   INTEGER
	);
	CREATE INDEX held_calls_hash ON held_calls (hash);`,

	// What each machine says it did about a block.
	`CREATE TABLE block_reports (
		block   INTEGER NOT NULL REFERENCES blocks ON DELETE CASCADE,
		machine TEXT NOT NULL,
		state   TEXT NOT NULL,
		detail  TEXT NOT NULL,
		ended   INTEGER NOT NULL,
		at      INTEGER NOT NULL,
		PRIMARY KEY (block, machine)
	) WITHOUT ROWID;`,

	// Where alerts are sent, and those still waiting to be.
	`CREATE TABLE channels (
		name TEXT PRIMARY KEY,
		seen INTEGER NOT NULL,
		sent INTEGER NOT NULL DEFAULT 0,
		error TEXT NOT NULL DEFAULT ''
	) WITHOUT ROWID;
	CREATE TABLE deliveries (
		channel  TEXT NOT NULL REFERENCES channels ON DELETE CASCADE,
		alert    INTEGER NOT NULL REFERENCES alerts ON DELETE CASCADE,
		attempts INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (channel, alert)
	) WITHOUT ROWID;`,

	// Whether each log still arrives and can be read, which rules are failing,
	// and when alerts were raised and blocks first applied.
	`CREATE TABLE arrivals (
		file       TEXT NOT NULL,
		hour       INTEGER NOT NULL,
		lines      INTEGER NOT NULL,
		unreadable INTEGER NOT NULL,
		last       INTEGER NOT NULL,
		lag        INTEGER NOT NULL,
		PRIMARY KEY (file, hour)
	) WITHOUT ROWID;
	CREATE TABLE rule_failures (
		rule  TEXT PRIMARY KEY,
		since INTEGER NOT NULL,
		error TEXT NOT NULL
	) WITHOUT ROWID;
	ALTER TABLE alerts ADD COLUMN raised INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE block_reports ADD COLUMN applied INTEGER NOT NULL DEFAULT 0;`,

	// Who or what did each thing. Nothing here is ever changed or pruned.
	`CREATE TABLE actions (
		id      INTEGER PRIMARY KEY AUTOINCREMENT,
		at      INTEGER NOT NULL,
		actor   TEXT NOT NULL,
		action  TEXT NOT NULL,
		subject TEXT NOT NULL,
		detail  TEXT NOT NULL,
		hash    BLOB NOT NULL
	);`,

	// What must not be blocked: our own ranges, shared services and the
	// addresses of authorised tests. Removed entries are kept, as the record of
	// what was protected and when. Shared service lists are the exception: they
	// are large and replaced whole, so only the record of actions remembers them.
	// low is the first address, as 16 bytes. until is 0 for no end.
	`CREATE TABLE known_good (
		id      INTEGER PRIMARY KEY AUTOINCREMENT,
		kind    TEXT NOT NULL,
		prefix  TEXT NOT NULL,
		low     BLOB NOT NULL,
		name    TEXT NOT NULL,
		starts  INTEGER NOT NULL,
		until   INTEGER NOT NULL,
		removed INTEGER
	);
	CREATE INDEX known_good_prefix ON known_good (prefix);
	CREATE INDEX known_good_low ON known_good (low);
	CREATE INDEX known_good_kind ON known_good (kind, name);`,

	// The emergency stop is on while a row has no end. A proposal is one exact
	// response that waits for a person, and is never changed once made: only its
	// state is.
	`CREATE TABLE stops (
		id     INTEGER PRIMARY KEY AUTOINCREMENT,
		since  INTEGER NOT NULL,
		ended  INTEGER,
		reason TEXT NOT NULL
	);
	CREATE TABLE proposals (
		id       INTEGER PRIMARY KEY AUTOINCREMENT,
		kind     TEXT NOT NULL,
		source   TEXT NOT NULL,
		machine  TEXT NOT NULL,
		account  TEXT NOT NULL,
		seconds  INTEGER NOT NULL,
		reason   TEXT NOT NULL,
		proposer TEXT NOT NULL,
		asked    INTEGER NOT NULL,
		expires  INTEGER NOT NULL,
		state    TEXT NOT NULL,
		decided  INTEGER
	);`,

	// What may answer a rule without a person, and what was decided. since is
	// when the mode was last set. A decision is never changed.
	`CREATE TABLE policies (
		rule    TEXT PRIMARY KEY,
		mode    TEXT NOT NULL,
		minutes INTEGER NOT NULL,
		since   INTEGER NOT NULL
	) WITHOUT ROWID;
	CREATE TABLE decisions (
		id      INTEGER PRIMARY KEY AUTOINCREMENT,
		at      INTEGER NOT NULL,
		rule    TEXT NOT NULL,
		source  TEXT NOT NULL,
		outcome TEXT NOT NULL,
		detail  TEXT NOT NULL
	);
	CREATE INDEX decisions_rule ON decisions (rule, source, at);
	CREATE INDEX decisions_outcome ON decisions (outcome, at);`,

	// What each connector says it did about a contained identity.
	`CREATE TABLE containment_reports (
		containment INTEGER NOT NULL REFERENCES containments ON DELETE CASCADE,
		machine     TEXT NOT NULL,
		state       TEXT NOT NULL,
		detail      TEXT NOT NULL,
		at          INTEGER NOT NULL,
		PRIMARY KEY (containment, machine)
	) WITHOUT ROWID;`,

	// What a rule with a long window has counted so far.
	`CREATE TABLE tally (
		rule   TEXT NOT NULL,
		grp    TEXT NOT NULL,
		key    TEXT NOT NULL,
		time   INTEGER NOT NULL,
		source TEXT NOT NULL,
		path   TEXT NOT NULL,
		PRIMARY KEY (rule, grp, key)
	) WITHOUT ROWID;
	CREATE INDEX tally_time ON tally (rule, time);`,

	// An alert worked as a case: where it has got to, who has it, and what
	// people did and noted.
	`ALTER TABLE alerts ADD COLUMN status TEXT NOT NULL DEFAULT '';
	ALTER TABLE alerts ADD COLUMN owner TEXT NOT NULL DEFAULT '';
	CREATE TABLE case_log (
		id     INTEGER PRIMARY KEY AUTOINCREMENT,
		alert  INTEGER NOT NULL REFERENCES alerts ON DELETE CASCADE,
		at     INTEGER NOT NULL,
		actor  TEXT NOT NULL,
		kind   TEXT NOT NULL,
		detail TEXT NOT NULL
	);
	CREATE INDEX case_log_alert ON case_log (alert, id);`,

	// Indicators that past events have been searched for.
	`CREATE TABLE hunted (
		kind  TEXT NOT NULL,
		value TEXT NOT NULL,
		PRIMARY KEY (kind, value)
	) WITHOUT ROWID;`,

	// Who may sign in is kept here, never a password. Each identity is its
	// issuer and subject from the provider's token. Deleting a role or group
	// removes what was given through it.
	`CREATE TABLE identities (
		id       INTEGER PRIMARY KEY AUTOINCREMENT,
		issuer   TEXT NOT NULL,
		subject  TEXT NOT NULL,
		name     TEXT NOT NULL,
		email    TEXT NOT NULL,
		first    INTEGER NOT NULL,
		last     INTEGER NOT NULL,
		disabled INTEGER NOT NULL DEFAULT 0,
		UNIQUE (issuer, subject)
	);
	CREATE TABLE roles (
		name    TEXT PRIMARY KEY,
		created INTEGER NOT NULL
	) WITHOUT ROWID;
	CREATE TABLE role_policies (
		role   TEXT NOT NULL REFERENCES roles ON DELETE CASCADE,
		policy TEXT NOT NULL,
		PRIMARY KEY (role, policy)
	) WITHOUT ROWID;
	CREATE TABLE groups (
		name    TEXT PRIMARY KEY,
		created INTEGER NOT NULL
	) WITHOUT ROWID;
	CREATE TABLE group_roles (
		group_name TEXT NOT NULL REFERENCES groups ON DELETE CASCADE,
		role       TEXT NOT NULL REFERENCES roles ON DELETE CASCADE,
		PRIMARY KEY (group_name, role)
	) WITHOUT ROWID;
	CREATE TABLE identity_roles (
		identity INTEGER NOT NULL REFERENCES identities ON DELETE CASCADE,
		role     TEXT NOT NULL REFERENCES roles ON DELETE CASCADE,
		PRIMARY KEY (identity, role)
	) WITHOUT ROWID;
	CREATE TABLE identity_groups (
		identity   INTEGER NOT NULL REFERENCES identities ON DELETE CASCADE,
		group_name TEXT NOT NULL REFERENCES groups ON DELETE CASCADE,
		PRIMARY KEY (identity, group_name)
	) WITHOUT ROWID;
	CREATE TABLE machine_tokens (
		name    TEXT PRIMARY KEY,
		hash    BLOB NOT NULL,
		created INTEGER NOT NULL
	) WITHOUT ROWID;`,
	// Second factors: passkeys (data is the credential as JSON) and one authenticator
	// app per person (data is the secret, sealed with the trail key). used is the
	// last time step an app code was accepted, so a code works once.
	`CREATE TABLE factors (
		id       INTEGER PRIMARY KEY AUTOINCREMENT,
		identity INTEGER NOT NULL REFERENCES identities ON DELETE CASCADE,
		kind     TEXT NOT NULL CHECK (kind IN ('passkey', 'totp')),
		label    TEXT NOT NULL,
		data     BLOB NOT NULL,
		used     INTEGER NOT NULL DEFAULT 0,
		created  INTEGER NOT NULL,
		last     INTEGER NOT NULL DEFAULT 0,
		UNIQUE (identity, kind, label)
	);`,
}

// Store is safe for use by several goroutines, and by several processes.
type Store struct {
	db  *sql.DB
	key []byte // signs the action trail
	// Each holds at most one note that something is waiting.
	arrived, grown chan struct{}
}

// Open opens the database in dir, and creates both when they are missing.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	file := filepath.Join(dir, "artexxetra.db")
	// Logs hold personal data and sometimes secrets, so only this user may read them.
	f, err := os.OpenFile(file, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()

	pragmas := url.Values{"_pragma": {"busy_timeout(10000)", "journal_mode(WAL)", "synchronous(NORMAL)", "foreign_keys(1)"}, "_txlock": {"immediate"}}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Opaque: (&url.URL{Path: file}).EscapedPath(), RawQuery: pragmas.Encode()}).String())
	if err != nil {
		return nil, err
	}
	key, err := trailKey(dir)
	if err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{db: db, key: key, arrived: make(chan struct{}, 1), grown: make(chan struct{}, 1)}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open %s: %w", file, err)
	}
	if err := s.seed(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open %s: %w", file, err)
	}
	return s, nil
}

func (s *Store) migrate() error {
	return s.write(context.Background(), func(tx *sql.Tx) error {
		var version int
		if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
			return err
		}
		if version > len(migrations) {
			return errors.New("the database was made by a newer version of ARTEXXETRA")
		}
		for _, step := range migrations[version:] {
			if _, err := tx.Exec(step); err != nil {
				return err
			}
		}
		_, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", len(migrations)))
		return err
	})
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) write(ctx context.Context, do func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := do(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Log is how far one log file has been read.
type Log struct {
	File    string `json:"file"`
	Host    string `json:"host"`
	Offset  int64  `json:"-"`
	Head    []byte `json:"-"` // the first bytes of the file, to notice when it is replaced
	Stored  int64  `json:"stored"`
	Skipped int64  `json:"skipped"` // lines that could not be read
}

// Log returns the progress saved for file, or a new Log when there is none.
func (s *Store) Log(ctx context.Context, file string) (Log, error) {
	l := Log{File: file}
	err := s.db.QueryRowContext(ctx, "SELECT host, offset, head, stored, skipped FROM logs WHERE file = ?", file).
		Scan(&l.Host, &l.Offset, &l.Head, &l.Stored, &l.Skipped)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return l, err
}

// Logs returns the progress of every log file.
func (s *Store) Logs(ctx context.Context) ([]Log, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT file, host, stored, skipped FROM logs ORDER BY file")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	logs := []Log{}
	for rows.Next() {
		var l Log
		if err := rows.Scan(&l.File, &l.Host, &l.Stored, &l.Skipped); err != nil {
			return nil, err
		}
		logs = append(logs, l)
	}
	return logs, rows.Err()
}

// Add saves events together with the progress of the log they came from, so a
// restart neither loses nor repeats a line.
func (s *Store) Add(ctx context.Context, events []event.Event, l Log) error {
	err := s.write(ctx, func(tx *sql.Tx) error {
		if err := insert(ctx, tx, events); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO logs (file, host, offset, head, stored, skipped) VALUES (?, ?, ?, ?, ?, ?)",
			l.File, l.Host, l.Offset, l.Head, l.Stored, l.Skipped)
		return err
	})
	if err == nil && len(events) > 0 {
		signal(s.arrived)
	}
	return err
}

// Receive saves events that were sent to us, and counts them against the name
// they were sent under.
func (s *Store) Receive(ctx context.Context, events []event.Event, from, host string, skipped int) error {
	err := s.write(ctx, func(tx *sql.Tx) error {
		if err := insert(ctx, tx, events); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO logs (file, host, offset, head, stored, skipped) VALUES (?, ?, 0, NULL, ?, ?)
			ON CONFLICT (file) DO UPDATE SET stored = stored + excluded.stored, skipped = skipped + excluded.skipped`,
			from, host, len(events), skipped)
		return err
	})
	if err == nil && len(events) > 0 {
		signal(s.arrived)
	}
	return err
}

func insert(ctx context.Context, tx *sql.Tx, events []event.Event) error {
	statement, err := tx.PrepareContext(ctx, "INSERT INTO events (time, kind, source, host, user, path, status, details) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
	if err != nil {
		return err
	}
	defer statement.Close()
	for _, e := range events {
		var path, status any
		var details any = struct{}{}
		if e.Web != nil {
			path, status, details = e.Web.Path, e.Web.Status, e.Web
		}
		if e.App != nil {
			path, details = e.App.Path, e.App
		}
		if e.Activity != nil {
			details = e.Activity
			if e.Activity.Path != "" {
				path = e.Activity.Path
			}
		}
		if e.Flow != nil {
			details = e.Flow
		}
		if e.Cloud != nil {
			details = e.Cloud
		}
		if e.DB != nil {
			details = e.DB
		}
		if e.Device != nil {
			details = e.Device
		}
		raw, err := json.Marshal(details)
		if err != nil {
			return err
		}
		source := e.Source.As16()
		if _, err := statement.ExecContext(ctx, e.Time.UnixMicro(), e.Kind, source[:], e.Host, e.User, path, status, string(raw)); err != nil {
			return err
		}
	}
	return nil
}

// Prune deletes events from before t.
func (s *Store) Prune(ctx context.Context, t time.Time) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM events WHERE time < ?", t.UnixMicro()); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM evidence WHERE asked < ?", t.UnixMicro()); err != nil {
		return err
	}
	// The latest hour of each log stays, so that one long silent is still known.
	_, err := s.db.ExecContext(ctx, `DELETE FROM arrivals WHERE hour < ?
		AND hour < (SELECT max(hour) FROM arrivals AS a WHERE a.file = arrivals.file)`, t.UnixMicro())
	return err
}

// MaxResults is the most events one search returns.
const MaxResults = 500

// Query selects events. Empty fields match everything.
type Query struct {
	From, To time.Time    // From is included, To is not
	Source   netip.Prefix // one address or a network
	Host     string
	Path     string // any part of the path
	Kind     event.Kind
	User     string
	Limit    int
	// BeforeTime and BeforeID continue a search after the last event of the previous page.
	BeforeTime time.Time
	BeforeID   int64
}

// Search returns matching events, newest first.
func (s *Store) Search(ctx context.Context, q Query) ([]event.Event, error) {
	var where []string
	var args []any
	add := func(condition string, values ...any) {
		where = append(where, condition)
		args = append(args, values...)
	}
	if !q.From.IsZero() {
		add("time >= ?", q.From.UnixMicro())
	}
	if !q.To.IsZero() {
		add("time < ?", q.To.UnixMicro())
	}
	if q.Source.IsValid() {
		first, last := sourceRange(q.Source)
		add("source BETWEEN ? AND ?", first, last)
	}
	if q.Host != "" {
		// The plus keeps SQLite from reading everything about the host to sort it.
		add("+host = ?", q.Host)
	}
	if q.Path != "" {
		add("instr(path, ?) > 0", q.Path)
	}
	if q.Kind != "" {
		add("+kind = ?", q.Kind)
	}
	if q.User != "" {
		add("+user = ?", q.User)
	}
	if !q.BeforeTime.IsZero() {
		add("(time, id) < (?, ?)", q.BeforeTime.UnixMicro(), q.BeforeID)
	}
	query := "SELECT id, time, kind, source, host, user, details FROM events"
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	if q.Limit <= 0 || q.Limit > MaxResults {
		q.Limit = MaxResults
	}
	rows, err := s.db.QueryContext(ctx, query+" ORDER BY time DESC, id DESC LIMIT ?", append(args, q.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events, err := scanEvents(rows)
	if err != nil {
		return nil, err
	}
	for i := range events {
		if err := s.link(ctx, &events[i]); err != nil {
			return nil, err
		}
	}
	return events, nil
}

// scanEvents reads rows of id, time, kind, source, host, user and details.
func scanEvents(rows *sql.Rows) ([]event.Event, error) {
	events := []event.Event{}
	for rows.Next() {
		var e event.Event
		var at int64
		var source, details []byte
		if err := rows.Scan(&e.ID, &at, &e.Kind, &source, &e.Host, &e.User, &details); err != nil {
			return nil, err
		}
		e.Time = time.UnixMicro(at).UTC()
		e.Source = address(source)
		var err error
		switch e.Kind {
		case event.KindWeb:
			err = json.Unmarshal(details, &e.Web)
		case event.KindApp:
			err = json.Unmarshal(details, &e.App)
		case event.KindHost:
			err = json.Unmarshal(details, &e.Activity)
		case event.KindNet, event.KindSensor:
			err = json.Unmarshal(details, &e.Flow)
		case event.KindCloud:
			err = json.Unmarshal(details, &e.Cloud)
		case event.KindDB:
			err = json.Unmarshal(details, &e.DB)
		case event.KindDevice:
			err = json.Unmarshal(details, &e.Device)
		}
		if err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, rows.Err()
}

// An application writes its line around when the web server writes its own,
// which is when the request ends.
const linkWithin = 5 * time.Second

// link finds the web request behind an application event: the closest in time
// with the same source, host, method and path.
func (s *Store) link(ctx context.Context, e *event.Event) error {
	if e.App == nil || e.App.Path == "" {
		return nil
	}
	source := e.Source.As16()
	at := e.Time.UnixMicro()
	var r event.Request
	err := s.db.QueryRowContext(ctx, `SELECT id, coalesce(details ->> 'method', ''), path, status FROM events INDEXED BY events_source
		WHERE source = ? AND host = ? AND time BETWEEN ? AND ? AND kind = 'web' AND path = ? AND (? = '' OR details ->> 'method' = ?)
		ORDER BY abs(time - ?), id LIMIT 1`,
		source[:], e.Host, at-linkWithin.Microseconds(), at+linkWithin.Microseconds(), e.App.Path, e.App.Method, e.App.Method, at).
		Scan(&r.ID, &r.Method, &r.Path, &r.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	e.Request = &r
	return nil
}

// address reads a stored source. An event with no source is stored as all zeros.
func address(raw []byte) netip.Addr {
	a, _ := netip.AddrFromSlice(raw)
	if a == netip.IPv6Unspecified() {
		return netip.Addr{}
	}
	return a.Unmap()
}

// sourceRange returns the first and last stored address in p.
func sourceRange(p netip.Prefix) (first, last []byte) {
	low := p.Masked().Addr().As16()
	high := low
	bits := p.Bits()
	if p.Addr().Is4() {
		bits += 96
	}
	for i := bits; i < 128; i++ {
		high[i/8] |= 1 << (7 - i%8)
	}
	return low[:], high[:]
}
