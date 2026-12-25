// Package syslogtime reads the time at the start of a system log line.
package syslogtime

import (
	"strings"
	"time"
)

// Cut reads the time a line begins with, in the RFC 3339 form or the older
// "Dec 24 19:13:12", and returns the rest. The older form names no year or time
// zone, so it is taken to be local time within the last year.
func Cut(line string, now time.Time) (at time.Time, rest string, ok bool) {
	first, rest, _ := strings.Cut(line, " ")
	if at, err := time.Parse(time.RFC3339, first); err == nil {
		return at.UTC(), rest, true
	}
	if len(line) < len(time.Stamp) {
		return at, "", false
	}
	at, err := time.ParseInLocation(time.Stamp, line[:len(time.Stamp)], now.Location())
	if err != nil {
		return at, "", false
	}
	at = at.AddDate(now.Year(), 0, 0)
	// A line from late December read in January belongs to last year.
	if at.After(now.Add(48 * time.Hour)) {
		at = at.AddDate(-1, 0, 0)
	}
	return at.UTC(), strings.TrimPrefix(line[len(time.Stamp):], " "), true
}
