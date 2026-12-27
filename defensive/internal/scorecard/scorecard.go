// Package scorecard replays labelled logs through the real parsers and rules,
// and reports what was caught, what was missed and what was wrongly flagged.
package scorecard

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/applog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/hostlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
	"github.com/sjgmdcx/artexxetra/defensive/internal/weblog"
)

var parsers = map[string]func(string) (event.Event, error){"web": weblog.Parse, "app": applog.Parse, "host": hostlog.Parse}

// Case is one recording, listed in cases.json.
type Case struct {
	Name   string `json:"name"`
	From   string `json:"from"` // "recorded" from a real run, or "made up"
	Benign bool   `json:"benign"`
	Logs   []struct {
		Log  string `json:"log"` // web, app or host
		File string `json:"file"`
	} `json:"logs"`
	// Expect are the rules that must notice an attack. A case that expects
	// none is caught when any rule notices it.
	Expect []string `json:"expect"`
}

// Found is one rule that noticed something in a case.
type Found struct {
	Rule string
	// After is how far into the recording the rule had seen enough. It leaves
	// out the time taken to collect the log and to run the next check.
	After time.Duration
}

// Result is what happened to one case.
type Result struct {
	Case       Case
	Events     int
	Unreadable int
	Found      []Found // in rule order
	Missed     []string
}

// Verdict says in one word how a case went.
func (r Result) Verdict() string {
	switch {
	case r.Case.Benign && len(r.Found) > 0:
		return "false alarm"
	case r.Case.Benign:
		return "quiet"
	case len(r.Found) == 0:
		return "missed"
	case len(r.Missed) > 0:
		return "partly"
	}
	return "caught"
}

// Run replays every case in dir, each into its own empty database, with the
// built-in rules.
func Run(ctx context.Context, dir fs.FS) ([]Result, error) {
	text, err := fs.ReadFile(dir, "cases.json")
	if err != nil {
		return nil, err
	}
	var cases []Case
	if err := json.Unmarshal(text, &cases); err != nil {
		return nil, fmt.Errorf("cases.json: %w", err)
	}
	if len(cases) == 0 {
		return nil, errors.New("cases.json lists no cases")
	}
	results := make([]Result, 0, len(cases))
	for _, c := range cases {
		r, err := run(ctx, dir, c)
		if err != nil {
			return nil, fmt.Errorf("case %s: %w", c.Name, err)
		}
		results = append(results, r)
	}
	return results, nil
}

func run(ctx context.Context, dir fs.FS, c Case) (Result, error) {
	result := Result{Case: c}
	data, err := os.MkdirTemp("", "scorecard-")
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(data)
	db, err := store.Open(data)
	if err != nil {
		return result, err
	}
	defer db.Close()

	var start time.Time
	for _, l := range c.Logs {
		parse := parsers[l.Log]
		if parse == nil {
			return result, fmt.Errorf("no parser for %q logs", l.Log)
		}
		events, unreadable, err := read(dir, l.File, parse)
		if err != nil {
			return result, err
		}
		for _, e := range events {
			if start.IsZero() || e.Time.Before(start) {
				start = e.Time
			}
		}
		result.Events += len(events)
		result.Unreadable += unreadable
		if err := db.Receive(ctx, events, l.File, "shop.example", unreadable); err != nil {
			return result, err
		}
	}
	if result.Events == 0 {
		return result, errors.New("no line could be read")
	}
	if err := detect.Check(ctx, db, nil); err != nil {
		return result, err
	}
	detections, err := db.Detections(ctx, 10_000)
	if err != nil {
		return result, err
	}
	first := map[string]time.Duration{}
	for _, d := range detections {
		after := d.Triggered.Sub(start)
		if old, ok := first[d.Rule]; !ok || after < old {
			first[d.Rule] = after
		}
	}
	for rule, after := range first {
		result.Found = append(result.Found, Found{rule, after})
	}
	slices.SortFunc(result.Found, func(a, b Found) int { return strings.Compare(a.Rule, b.Rule) })
	for _, rule := range c.Expect {
		if _, ok := first[rule]; !ok {
			result.Missed = append(result.Missed, rule)
		}
	}
	return result, nil
}

func read(dir fs.FS, name string, parse func(string) (event.Event, error)) (events []event.Event, unreadable int, err error) {
	f, err := dir.Open(name)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		if lines.Text() == "" {
			continue
		}
		e, err := parse(lines.Text())
		if err != nil {
			unreadable++
			continue
		}
		e.Host = "shop.example"
		events = append(events, e)
	}
	return events, unreadable, lines.Err()
}

// The repository's header banner, as seen from defensive/intel.
const banner = `<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../src/brand/artexxetra-banner-on-dark.svg">
  <img src="../../src/brand/artexxetra-banner-on-light.svg" alt="ARTEXXETRA" width="100%">
</picture>

`

// Write prints the results as Markdown.
func Write(w io.Writer, results []Result) error {
	var out strings.Builder
	out.WriteString(banner + "# Detection scorecard\n\n")
	count := func(verdict string) (n int) {
		for _, r := range results {
			if r.Verdict() == verdict {
				n++
			}
		}
		return n
	}
	benign := count("quiet") + count("false alarm")
	fmt.Fprintf(&out, "Attack recordings: %d caught, %d partly, %d missed. Ordinary traffic: %d of %d wrongly flagged.\n\n",
		count("caught"), count("partly"), count("missed"), count("false alarm"), benign)
	out.WriteString("| Case | Traffic | Lines read | Unreadable | Result | Rules that fired (time into recording) | Expected but silent |\n|---|---|---|---|---|---|---|\n")
	rules := map[string]*[2]int{} // by rule: attack cases and ordinary cases it fired on
	for _, r := range results {
		var fired []string
		for _, f := range r.Found {
			fired = append(fired, fmt.Sprintf("%s (%s)", f.Rule, f.After.Round(100*time.Millisecond)))
			if rules[f.Rule] == nil {
				rules[f.Rule] = &[2]int{}
			}
			if r.Case.Benign {
				rules[f.Rule][1]++
			} else {
				rules[f.Rule][0]++
			}
		}
		fmt.Fprintf(&out, "| %s | %s, %s | %d | %d | %s | %s | %s |\n", r.Case.Name, map[bool]string{true: "ordinary", false: "attack"}[r.Case.Benign],
			r.Case.From, r.Events, r.Unreadable, r.Verdict(), strings.Join(fired, ", "), strings.Join(r.Missed, ", "))
	}
	out.WriteString("\n| Rule that fired | Attack recordings | Ordinary recordings (false alarms) |\n|---|---|---|\n")
	names := make([]string, 0, len(rules))
	for name := range rules {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		fmt.Fprintf(&out, "| %s | %d | %d |\n", name, rules[name][0], rules[name][1])
	}
	out.WriteString("\nThis is a small set and proves no detection rate. Rules that learn what is usual first, and rules for logs with no case here, are not tested by it. The time into a recording leaves out collecting the log (read every second) and the check that follows, which starts as events arrive.\n")
	_, err := io.WriteString(w, out.String())
	return err
}
