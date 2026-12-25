// Package applog reads application and sign-in logs written as one JSON object per line.
package applog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/mask"
)

const maxText = 500 // bytes kept of any one text

// line is what is read from each log line. Any other field, such as a password,
// is never read into the program's own values and never stored.
type line struct {
	Time    string `json:"time"`
	Source  string `json:"source"`
	Account string `json:"account"`
	Action  string `json:"action"`
	Object  string `json:"object"`
	Result  string `json:"result"`
	Session string `json:"session"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	// Of a token that was checked: why it was refused, and what it claimed.
	Reason    string `json:"reason"`
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"keyId"`
	// Of an AI application: what went into the model, what it answered and what
	// it passed to a tool. They are judged and then dropped.
	Prompt    string `json:"prompt"`
	Reply     string `json:"reply"`
	Arguments string `json:"arguments"`
}

// Parse reads one line, such as
//
//	{"time":"2026-12-24T19:13:12Z","source":"192.0.2.1","account":"sam","action":"sign-in","result":"failure","method":"POST","path":"/login"}
//
// The line does not name the site, so the caller sets the event's Host. Errors
// never quote the line, which may hold secrets.
func Parse(text string) (event.Event, error) {
	var l line
	if err := json.Unmarshal([]byte(text), &l); err != nil {
		return event.Event{}, errors.New("not a JSON object with text fields")
	}
	at, err := time.Parse(time.RFC3339, l.Time)
	if err != nil {
		return event.Event{}, errors.New("time must look like 2026-12-24T19:13:12Z")
	}
	source, err := netip.ParseAddr(l.Source)
	if err != nil {
		return event.Event{}, errors.New("source must be an IP address")
	}
	switch l.Result {
	case event.Success, event.Failure, event.Denied:
	default:
		return event.Event{}, errors.New("result must be success, failure or denied")
	}
	if l.Action == "" {
		return event.Event{}, errors.New("action is missing")
	}
	path, _, _ := strings.Cut(l.Path, "?")
	// A tool is what was acted on, but many accounts share it, so it is not an
	// object that the access rules could take for somebody's record.
	if l.Action == "tool" && l.Object != "" {
		path, l.Object = l.Object, ""
	}
	flag, note := judge(l)
	return event.Event{
		Time:   at.UTC(),
		Kind:   event.KindApp,
		Source: source.Unmap().WithZone(""),
		User:   clean(l.Account),
		App: &event.App{Action: clean(l.Action), Object: clean(l.Object), Result: l.Result,
			Session: fingerprint(l.Session), Method: clean(l.Method), Path: clean(path),
			Reason: clean(l.Reason), Algorithm: clean(l.Algorithm), KeyID: clean(l.KeyID),
			Flag: flag, Note: clean(note)},
	}, nil
}

func clean(s string) string {
	s = mask.Text(s)
	if len(s) <= maxText {
		return s
	}
	end := maxText
	for !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

// fingerprint tells sessions apart without keeping anything that could be used to sign in.
func fingerprint(session string) string {
	if session == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(session))
	return hex.EncodeToString(sum[:8])
}
