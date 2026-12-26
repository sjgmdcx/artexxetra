// Package sshlog reads sign-ins from the SSH server's lines in the system log.
package sshlog

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/mask"
	"github.com/sjgmdcx/artexxetra/defensive/internal/syslogtime"
)

var (
	errOther = event.LeftOut("not a sign-in line from sshd")
	// The program tag comes after the machine's name and, on some systems, a
	// priority. Anything earlier in the line could be forged by another program.
	tag = regexp.MustCompile(`^\S+ (?:[a-z0-9]+\.[a-z]+ )?sshd(?:-session|-auth)?(?:\[[0-9]+\])?: (.*)$`)
)

// Parse reads one line, such as
//
//	Dec 24 19:13:12 web1 sshd[812]: Accepted publickey for deploy from 192.0.2.1 port 50000 ssh2
//
// The caller sets the event's Host to the machine. Other lines are refused.
func Parse(line string) (event.Event, error) {
	at, rest, ok := syslogtime.Cut(line, time.Now())
	if !ok {
		return event.Event{}, errors.New("does not start with a time")
	}
	m := tag.FindStringSubmatch(rest)
	if m == nil {
		return event.Event{}, errOther
	}
	outcome, message, _ := strings.Cut(m[1], " ")
	result := event.Success
	switch outcome {
	case "Accepted":
	case "Failed":
		result = event.Failure
	default:
		return event.Event{}, errOther
	}
	_, message, ok = strings.Cut(message, " for ")
	if !ok {
		return event.Event{}, errOther
	}
	// The user name is chosen by whoever connects and may hold "from", so the
	// address is taken from the end.
	i := strings.LastIndex(message, " from ")
	if i < 0 {
		return event.Event{}, errOther
	}
	user := strings.TrimPrefix(message[:i], "invalid user ")
	address, _, _ := strings.Cut(message[i+len(" from "):], " port ")
	source, err := netip.ParseAddr(address)
	if err != nil {
		return event.Event{}, errors.New("no address in the line")
	}
	user = mask.Text(user)
	if len(user) > 100 {
		user = strings.ToValidUTF8(user[:100], "")
	}
	return event.Event{Time: at, Kind: event.KindApp, Source: source.Unmap().WithZone(""), User: user,
		App: &event.App{Action: "sign-in", Result: result, Method: "ssh"}}, nil
}
