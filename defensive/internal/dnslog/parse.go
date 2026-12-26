// Package dnslog reads the names this machine looked up, from the query log of
// a dnsmasq resolver running on it.
package dnslog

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

// Program stands for whichever program asked, which the resolver does not know.
const Program = "resolver"

// A domain name is at most 253 characters.
const maxName = 253

var (
	// dnsmasq's own log file has no machine name, and the system log does.
	query = regexp.MustCompile(`^(?:[^\s:]+ (?:[a-z0-9]+\.[a-z]+ )?)?dnsmasq(?:\[[0-9]+\])?: (?:[0-9]+ \S+ )?query\[([A-Z0-9]+)\] (\S+) from (\S+)$`)

	errOther = event.LeftOut("not a lookup by this machine")
)

// Parse reads one line, such as
//
//	Dec 24 19:13:12 dnsmasq[812]: query[A] example.com from 127.0.0.1
//
// The caller sets the event's Host to the machine. Lookups that other machines
// made through this resolver are refused, as they are not this machine's doing,
// and so are lookups of addresses' names.
func Parse(line string) (event.Event, error) {
	at, rest, ok := syslogtime.Cut(line, time.Now())
	if !ok {
		return event.Event{}, errors.New("does not start with a time")
	}
	m := query.FindStringSubmatch(strings.TrimLeft(rest, " "))
	if m == nil || m[1] == "PTR" {
		return event.Event{}, errOther
	}
	from, err := netip.ParseAddr(m[3])
	if err != nil || !from.Unmap().IsLoopback() {
		return event.Event{}, errOther
	}
	name := mask.Text(strings.ToLower(strings.TrimSuffix(m[2], ".")))
	if name == "" || len(name) > maxName {
		return event.Event{}, errOther
	}
	return event.Event{Time: at, Kind: event.KindHost, Activity: &event.Activity{Type: event.DNS, Program: Program, Name: name}}, nil
}
