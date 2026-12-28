package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/block"
	"github.com/sjgmdcx/artexxetra/defensive/internal/cases"
	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Fact is one thing the model is told, and may cite.
type Fact struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

const mostDetections = 20

// The model is told nothing that an attacker could have written. Everything in
// a fact is a number, a time, one of a fixed set of words, or a name written in
// this program. Paths, queries, account names, user agents, commands, host
// names and even addresses are left out or replaced by labels such as
// "source 1". Add nothing here that is copied from a log, a downloaded rule or
// a tool.

// labels replaces names with "kind 1", "kind 2" and so on.
type labels map[string]string

func (l labels) of(kind, name string) string {
	key := kind + "\x00" + name
	if found, ok := l[key]; ok {
		return found
	}
	n := 1
	for other := range l {
		if strings.HasPrefix(other, kind+"\x00") {
			n++
		}
	}
	l[key] = kind + " " + strconv.Itoa(n)
	return l[key]
}

func (l labels) source(source string) string {
	switch {
	case strings.HasPrefix(source, "account "):
		return l.of("account", source)
	case strings.HasPrefix(source, "machine "):
		return l.of("machine", strings.TrimPrefix(source, "machine "))
	}
	return l.of("source", source)
}

// ruleNames gives each rule that came with this program its own name. A rule a
// person made or imported is only called that, because an imported one was
// written by somebody else.
func ruleNames() map[string]string {
	names := map[string]string{}
	for _, r := range detect.Builtins() {
		names[r.ID] = "the built-in rule \"" + r.Name + "\""
	}
	return names
}

var severityWord = func(n int) string { return detect.Severities[min(max(n, 0), len(detect.Severities)-1)] }

// facts gathers what may be said about an alert.
func facts(ctx context.Context, s *store.Store, id int64, neverBlock []netip.Prefix) ([]Fact, store.Alert, bool, error) {
	c, ok, err := cases.Take(ctx, s, id)
	if err != nil || !ok {
		return nil, store.Alert{}, false, err
	}
	a := c.Alert
	out := []Fact{}
	say := func(format string, args ...any) {
		out = append(out, Fact{ID: "F" + strconv.Itoa(len(out)+1), Text: fmt.Sprintf(format, args...)})
	}
	at := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	l := labels{}
	say("The rules set this alert's severity to %s. Detections: %d, from %s to %s, about %s.",
		severityWord(a.Severity), len(a.Evidence), at(a.First), at(a.Last), l.source(a.Source))

	names := ruleNames()
	for _, d := range a.Evidence[:min(len(a.Evidence), mostDetections)] {
		name, ok := names[d.Rule]
		if !ok {
			name = "a rule made or imported here"
		}
		technique := ""
		if d.Technique != "" && detect.Technique(d.Technique) {
			technique = ", ATT&CK " + d.Technique
		}
		where := ""
		if d.Machine != "" {
			where = " on " + l.of("machine", d.Machine)
		} else if d.Host != "" {
			where = " on " + l.of("site", d.Host)
		}
		count := max(d.Count, d.Guesses)
		say("%s%s noticed %s%s: count %d, %d events, over %s.", upper(name), technique, l.source(d.Source), where, count, d.Requests,
			d.Last.Sub(d.First).Round(time.Second))
	}

	// What the events came to, in fixed words only.
	tally := map[string]int{}
	for _, e := range c.Events {
		var details struct {
			Method, Result, Type string
		}
		_ = json.Unmarshal(e.Details, &details)
		switch e.Kind {
		case string(event.KindWeb):
			if class := e.Status / 100; class >= 1 && class <= 5 {
				tally["web requests answered "+strconv.Itoa(class)+"xx"]++
			}
			if slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, details.Method) {
				tally["web requests with method "+details.Method]++
			}
		case string(event.KindApp):
			if slices.Contains([]string{"success", "failure", "denied"}, details.Result) {
				tally["application events with result "+details.Result]++
			}
		case string(event.KindHost):
			if slices.Contains([]string{event.Process, event.Script, event.Connect, event.DNS, event.File, event.Tamper}, details.Type) {
				tally["machine events of type "+details.Type]++
			}
		}
	}
	keys := make([]string, 0, len(tally))
	for k := range tally {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		cut := ""
		if c.Truncated {
			cut = " (only the first events were counted)"
		}
		say("Among the events behind this alert, %s: %d%s.", k, tally[k], cut)
	}

	history, err := s.History(ctx)
	if err != nil {
		return nil, store.Alert{}, false, err
	}
	if before := history.Sources[a.Source]; before.False+before.Expected > 0 {
		say("Earlier alerts from the same source were closed %d times as false alarms and %d times as expected activity.", before.False, before.Expected)
	}
	guard, err := block.NewGuard(ctx, s, neverBlock)
	if err != nil {
		return nil, store.Alert{}, false, err
	}
	if guard.Test(a.Source) != "" {
		say("A test that was registered here covers this source.")
	}
	if len(c.Related.Alerts) > 0 {
		say("%d other alerts are linked to this one by a shared account, session, machine or address.", len(c.Related.Alerts))
	}
	return out, a, true, nil
}

func upper(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
