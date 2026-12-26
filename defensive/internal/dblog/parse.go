// Package dblog reads a database's audit log. It reads PostgreSQL's JSON log
// with pgAudit entries.
package dblog

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/mask"
)

const (
	maxName = 200
	maxNote = 200
)

type line struct {
	Time     string `json:"timestamp"`
	User     string `json:"user"`
	Database string `json:"dbname"`
	Remote   string `json:"remote_host"`
	Message  string `json:"message"`
}

var (
	errOther = event.LeftOut("not a pgAudit entry")
	// A ransom note says what was done to the data and how to pay or make
	// contact, or plainly asks for coins. Either half alone is ordinary text.
	lost   = regexp.MustCompile(`(?is)(your\s+(data(base)?s?|files|tables)\b.{0,80}?\b(encrypted|deleted|dropped|downloaded|dumped|stolen|leaked|backed[\s-]?up|copied)|(recover|restore|get\s+back)\s+your\s+(lost\s+)?(data|database|files))`)
	reach  = regexp.MustCompile(`(?i)\b(btc|bitcoin|monero|xmr|ransom|tox\s?id|e-?mail\s+us|contact\s+us)\b|\.onion\b`)
	demand = regexp.MustCompile(`(?is)\b(pay|send|transfer)\b.{0,40}?\b[0-9]*\.?[0-9]+\s*(btc|bitcoin|xmr|monero)\b`)
	named  = regexp.MustCompile(`(?i)(readme_?to_?recover|read_me_to_recover|how_?to_?recover|recover_your_(data|database|files)|ransom_?note|warning_read_?me)`)
)

// Parse reads one line of PostgreSQL's jsonlog. Lines that pgAudit did not write
// are refused. The caller sets the event's Host to the name of the server.
//
// A statement can hold personal data, so it is not kept unless it reads like a
// ransom demand. Errors never quote the line.
func Parse(text string) (event.Event, error) {
	var l line
	if err := json.Unmarshal([]byte(text), &l); err != nil {
		return event.Event{}, errors.New("not a JSON object. Set log_destination to jsonlog")
	}
	entry, ok := strings.CutPrefix(l.Message, "AUDIT: ")
	if !ok {
		return event.Event{}, errOther
	}
	at, err := time.Parse("2006-01-02 15:04:05.999 MST", l.Time)
	if zone, _ := at.Zone(); err != nil || zone != "UTC" && zone != "GMT" {
		return event.Event{}, errors.New("timestamp must be in UTC. Set log_timezone to UTC")
	}
	// type, statement, substatement, class, command, object type, object name,
	// statement, parameters and, with pgaudit.log_rows, rows.
	f, err := csv.NewReader(strings.NewReader(entry)).Read()
	if err != nil || len(f) < 9 {
		return event.Event{}, errOther
	}
	class := strings.ToLower(f[3])
	if class != "read" && class != "write" && class != "ddl" {
		return event.Event{}, errOther
	}
	d := &event.DB{Action: short(f[4], maxName), Class: class, Object: short(mask.Text(f[6]), maxName), Database: short(mask.Text(l.Database), maxName)}
	if len(f) > 9 {
		d.Rows, _ = strconv.ParseInt(f[9], 10, 64)
		d.Rows = max(d.Rows, 0)
	}
	if class != "read" {
		d.Note = note(d.Object, f[7]+" "+f[8])
	}
	e := event.Event{Time: at.UTC(), Kind: event.KindDB, User: short(mask.Text(l.User), maxName), DB: d}
	// A connection over a local socket has no address.
	if a, err := netip.ParseAddr(l.Remote); err == nil {
		e.Source = a.Unmap().WithZone("")
	}
	return e, nil
}

// note returns what reads like a ransom demand, or nothing.
func note(object, statement string) string {
	if named.MatchString(object) {
		return "object named " + object
	}
	at := demand.FindStringIndex(statement)
	if at == nil && reach.MatchString(statement) {
		at = lost.FindStringIndex(statement)
	}
	if at == nil {
		return ""
	}
	return short(mask.Text(strings.ToValidUTF8(statement[at[0]:], "")), maxNote)
}

func short(s string, most int) string {
	if len(s) <= most {
		return s
	}
	for !utf8.RuneStart(s[most]) {
		most--
	}
	return s[:most]
}
