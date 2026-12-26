package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"time"
)

// Evidence is what one machine was asked to report for an alert, and what it
// sent back.
type Evidence struct {
	ID        int64      `json:"id"`
	Alert     int64      `json:"alert"`
	Machine   string     `json:"machine"`
	Asked     time.Time  `json:"asked"`
	Collected *time.Time `json:"collected,omitempty"`
	Paths     []string   `json:"paths"` // the files asked about
	Found     *Collected `json:"found,omitempty"`
}

// Collected is a picture of a machine. Every text field can hold text an
// attacker chose.
type Collected struct {
	Processes []Process `json:"processes"`
	Sockets   []Socket  `json:"sockets"`
	Files     []File    `json:"files"`
}

// Process is a program that was running.
type Process struct {
	PID     string `json:"pid"`
	Parent  string `json:"parent"`
	Name    string `json:"name"`
	Path    string `json:"path"`
	Command string `json:"cmdline"`
	User    string `json:"uid"`
	Started string `json:"start_time"`
	OnDisk  string `json:"on_disk"` // 0 when the program's file has been deleted
}

// Socket is a connection, or a port being listened on.
type Socket struct {
	PID        string `json:"pid"`
	Protocol   string `json:"protocol"`
	Local      string `json:"local_address"`
	LocalPort  string `json:"local_port"`
	Remote     string `json:"remote_address"`
	RemotePort string `json:"remote_port"`
	State      string `json:"state"`
}

// File is one of the files asked about, as it was found.
type File struct {
	Path     string `json:"path"`
	Size     string `json:"size"`
	User     string `json:"uid"`
	Mode     string `json:"mode"`
	Modified string `json:"mtime"`
	SHA256   string `json:"sha256"`
}

const (
	maxPaths   = 50
	wantWithin = 24 * time.Hour // alerts older than this are not collected for unasked
	nearAlert  = 10 * time.Minute
)

// plainPath is a path that can be given to another program without being read
// as anything else. Others are left out.
var plainPath = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]{0,250}[A-Za-z0-9._@+-]$`)

// WantEvidence asks for evidence for every open, recent alert about this machine
// that has not been asked for yet.
func (s *Store) WantEvidence(ctx context.Context, machine string) error {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT a.id FROM alerts a
		JOIN alert_detections l ON l.alert = a.id JOIN detections d ON d.id = l.detection
		WHERE a.closed IS NULL AND a.last > ? AND d.details ->> 'machine' = ?
		AND NOT EXISTS (SELECT 1 FROM evidence e WHERE e.alert = a.id AND e.machine = ?)`,
		time.Now().Add(-wantWithin).UnixMicro(), machine, machine)
	if err != nil {
		return err
	}
	var alerts []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		alerts = append(alerts, id)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, alert := range alerts {
		if _, err := s.AskEvidence(ctx, alert, machine); err != nil {
			return err
		}
	}
	return nil
}

// AskEvidence asks a machine about an alert, naming the programs that ran and
// files written there around that time. It reports whether the alert is about
// that machine. A request not yet answered is not repeated.
func (s *Store) AskEvidence(ctx context.Context, alert int64, machine string) (bool, error) {
	var first, last int64
	err := s.db.QueryRowContext(ctx, `SELECT a.first, a.last FROM alerts a
		JOIN alert_detections l ON l.alert = a.id JOIN detections d ON d.id = l.detection
		WHERE a.id = ? AND d.details ->> 'machine' = ? LIMIT 1`, alert, machine).Scan(&first, &last)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT coalesce(details ->> 'program', ''), coalesce(details ->> 'file', '') FROM events
		WHERE kind = 'host' AND host = ? AND time BETWEEN ? AND ? ORDER BY time DESC LIMIT 2000`,
		machine, first-nearAlert.Microseconds(), last+nearAlert.Microseconds())
	if err != nil {
		return false, err
	}
	defer rows.Close()
	paths, seen := []string{}, map[string]bool{}
	for rows.Next() {
		var program, file string
		if err := rows.Scan(&program, &file); err != nil {
			return false, err
		}
		// Files written matter more than the programs, so they go first.
		for _, path := range []string{file, program} {
			if len(paths) < maxPaths && !seen[path] && plainPath.MatchString(path) {
				paths, seen[path] = append(paths, path), true
			}
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	text, err := json.Marshal(paths)
	if err != nil {
		return false, err
	}
	_, err = s.acted(ctx, "asked for evidence", fmt.Sprintf("about alert %d", alert), `INSERT INTO evidence (alert, machine, asked, paths) SELECT ?, ?, ?, ?
		WHERE NOT EXISTS (SELECT 1 FROM evidence WHERE alert = ? AND machine = ? AND collected = 0)
		RETURNING machine`,
		alert, machine, time.Now().UnixMicro(), string(text), alert, machine)
	return true, err
}

// Unanswered returns what a machine has been asked and not yet sent.
func (s *Store) Unanswered(ctx context.Context, machine string) ([]Evidence, error) {
	return s.evidence(ctx, "WHERE machine = ? AND collected = 0 ORDER BY id LIMIT 5", machine)
}

// EvidenceFor returns the evidence of one alert, the newest first.
func (s *Store) EvidenceFor(ctx context.Context, alert int64) ([]Evidence, error) {
	return s.evidence(ctx, "WHERE alert = ? ORDER BY id DESC LIMIT 20", alert)
}

func (s *Store) evidence(ctx context.Context, where string, arg any) ([]Evidence, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, alert, machine, asked, collected, paths, found FROM evidence "+where, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Evidence{}
	for rows.Next() {
		var e Evidence
		var asked, collected int64
		var paths, found string
		if err := rows.Scan(&e.ID, &e.Alert, &e.Machine, &asked, &collected, &paths, &found); err != nil {
			return nil, err
		}
		e.Asked = time.UnixMicro(asked).UTC()
		if err := json.Unmarshal([]byte(paths), &e.Paths); err != nil {
			return nil, err
		}
		if collected > 0 {
			t := time.UnixMicro(collected).UTC()
			e.Collected, e.Found = &t, &Collected{}
			if err := json.Unmarshal([]byte(found), e.Found); err != nil {
				return nil, err
			}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SaveEvidence stores what a machine sent. It reports whether that machine had
// been asked and had not answered, so that an answer can't be changed later.
func (s *Store) SaveEvidence(ctx context.Context, id int64, machine string, c Collected) (bool, error) {
	text, err := json.Marshal(c)
	if err != nil {
		return false, err
	}
	return s.changed(ctx, "UPDATE evidence SET collected = ?, found = ? WHERE id = ? AND machine = ? AND collected = 0",
		time.Now().UnixMicro(), string(text), id, machine)
}
