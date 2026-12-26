package detect

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Rules that watch ARTEXXETRA itself: a quiet console means nothing when logs
// have stopped or a rule no longer runs.
const (
	logSilent   = "log-silent"
	logPartial  = "log-unreadable"
	ruleFailing = "rule-failing"

	// The fewest lines before a share of them means anything.
	partialLines = 20
)

// running is when this process started looking. Logs could not arrive while it
// was stopped, so their silence is counted from then at the earliest.
var running time.Time

func healthRules() []Rule {
	rule := func(id, name, severity, next string, window, threshold int) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: severity, Next: next,
			Match: Match{Log: string(event.KindApp)}, Per: "source", Count: "events", Window: window, Threshold: threshold}
	}
	return []Rule{
		// The window is how long a log may be quiet.
		rule(logSilent, "Log has stopped arriving", "high",
			"Check that the machine and whatever sends this log are running. Leave the log out of this rule if it is meant to be this quiet.", 6*3600, 1),
		// The limit is the percentage of lines that could not be read.
		rule(logPartial, "Much of a log cannot be read", "medium",
			"Compare a line of the log with the format the README gives. What cannot be read is not checked.", 3600, 10),
		rule(ruleFailing, "Detection rule is failing", "high",
			"Read the error. While a rule fails, what it looks for goes unnoticed.", 3600, 1),
	}
}

func (r Rule) isHealth() bool {
	return r.Kind == logSilent || r.Kind == logPartial || r.Kind == ruleFailing
}

func init() {
	for id, check := range map[string]func(context.Context, *store.Store, Rule) error{
		logSilent: checkSilent, logPartial: checkPartial, ruleFailing: checkFailing,
	} {
		kinds[id] = kind{}
		queryRules[id] = check
	}
}

// health records one spell of something being wrong. The same spell, seen again,
// has the same times and changes nothing, so a closed alert stays closed.
func health(ctx context.Context, s *store.Store, r Rule, source, host string, first, last time.Time, what string) error {
	d := store.Detection{Rule: r.ID, Source: source, Host: host, First: first, Last: last, Triggered: last}
	known, err := s.Overlapping(ctx, d)
	if err != nil {
		return err
	}
	for _, old := range known {
		if old.First.Equal(first.Truncate(time.Microsecond)) {
			return nil
		}
	}
	d.Requests, d.Count, d.Counted, d.FoundAs = 1, 1, "problems", "What is wrong"
	d.Found, d.Examples, d.Addresses = []string{what}, []string{}, []string{}
	return s.SaveDetection(ctx, d, nil)
}

// A log is left out by its name, or the site or machine it is for.
func leftOutLog(r Rule, a store.Arrival) bool {
	return slices.ContainsFunc(r.Exempt, func(x string) bool {
		x = strings.TrimSpace(x)
		return x == a.File || x == a.Host
	})
}

func checkSilent(ctx context.Context, s *store.Store, r Rule) error {
	arrivals, err := s.Arrivals(ctx)
	if err != nil {
		return err
	}
	limit := time.Duration(r.Window) * time.Second
	for _, a := range arrivals {
		since := a.Last
		if running.After(since) {
			since = running
		}
		if leftOutLog(r, a) || time.Since(since) < limit {
			continue
		}
		// Named by when the last line came, so a restart does not raise it again.
		err := health(ctx, s, r, "log "+a.File, a.Host, a.Last, a.Last.Add(limit),
			fmt.Sprintf("Nothing has arrived since %s", a.Last.Format(time.RFC1123)))
		if err != nil {
			return err
		}
	}
	return nil
}

func checkPartial(ctx context.Context, s *store.Store, r Rule) error {
	arrivals, err := s.Arrivals(ctx)
	if err != nil {
		return err
	}
	hour := time.Now().Truncate(time.Hour).UTC()
	for _, a := range arrivals {
		if leftOutLog(r, a) || a.Lines < partialLines || 100*a.Unreadable < r.Threshold*a.Lines {
			continue
		}
		err := health(ctx, s, r, "log "+a.File, a.Host, hour, hour,
			fmt.Sprintf("%d of the last %d lines could not be read", a.Unreadable, a.Lines))
		if err != nil {
			return err
		}
	}
	return nil
}

func checkFailing(ctx context.Context, s *store.Store, r Rule) error {
	failures, err := s.RuleFailures(ctx)
	if err != nil {
		return err
	}
	for _, f := range failures {
		if f.Rule == r.ID {
			continue
		}
		why := []rune(f.Error)
		if err := health(ctx, s, r, "rule "+f.Rule, "ARTEXXETRA", f.Since, f.Since, string(why[:min(len(why), 300)])); err != nil {
			return err
		}
	}
	return nil
}
