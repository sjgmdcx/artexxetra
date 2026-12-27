// Package hostlog reads what programs on a machine did, written as one JSON
// object per line.
package hostlog

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/mask"
)

const maxText = 1000 // bytes kept of any one text

type line struct {
	Time    string `json:"time"`
	Type    string `json:"type"`
	Program string `json:"program"`
	Parent  string `json:"parent"`
	Command string `json:"command"`
	File    string `json:"file"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Account string `json:"account"`
}

// Parse reads one line, such as
//
//	{"time":"2026-12-24T19:13:12Z","type":"connect","program":"/usr/bin/php-fpm","address":"192.0.2.9","port":443}
//
// The caller sets the event's Host to the machine, so that a machine can only
// speak for itself. Errors never quote the line, which may hold secrets.
func Parse(text string) (event.Event, error) {
	if w, ok := windowsEvent(text); ok {
		return w.event()
	}
	var l line
	var t tetragonLine
	if err := json.Unmarshal([]byte(text), &t); err == nil && (t.Exec != nil || t.Kprobe != nil) {
		if l, err = t.translate(); err != nil {
			return event.Event{}, err
		}
	} else if err := json.Unmarshal([]byte(text), &l); err != nil {
		return event.Event{}, errors.New("not a JSON object")
	}
	at, err := time.Parse(time.RFC3339, l.Time)
	if err != nil {
		return event.Event{}, errors.New("time must look like 2026-12-24T19:13:12Z")
	}
	if l.Program == "" {
		return event.Event{}, errors.New("program is missing")
	}
	a := &event.Activity{Type: l.Type, Program: clean(l.Program)}
	switch l.Type {
	case event.Process:
		a.Parent, a.Command = clean(l.Parent), clean(l.Command)
	case event.File:
		if a.Path = clean(l.File); a.Path == "" {
			return event.Event{}, errors.New("file is missing")
		}
	case event.DNS:
		if a.Name = domain(l.Name); a.Name == "" {
			return event.Event{}, errors.New("name is missing")
		}
	case event.Connect:
		to, err := netip.ParseAddr(l.Address)
		if err != nil {
			return event.Event{}, errors.New("address must be an IP address")
		}
		if l.Port < 0 || l.Port > 65535 {
			return event.Event{}, errors.New("port must be from 0 to 65535")
		}
		a.Address, a.Port, a.Name = to.Unmap().WithZone("").String(), l.Port, domain(l.Name)
	default:
		return event.Event{}, errors.New("type must be process, file, dns or connect")
	}
	return event.Event{Time: at.UTC(), Kind: event.KindHost, User: clean(l.Account), Activity: a}, nil
}

func domain(s string) string { return clean(strings.ToLower(strings.TrimSuffix(s, "."))) }

func clean(s string) string { return keep(s, maxText) }

func keep(s string, most int) string {
	s = mask.Text(s)
	if len(s) <= most {
		return s
	}
	end := most
	for !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}
