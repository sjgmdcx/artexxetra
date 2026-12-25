// Package replay lines up what an ARTEX run did with what our side saw of it.
package replay

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
	"github.com/sjgmdcx/artexxetra/defensive/internal/replay/align"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Outcomes of one step.
const (
	Blocked     = "blocked"  // the server refused every request
	Detected    = "detected" // a rule of ours noticed it
	LoggedOnly  = "logged"   // we have the requests, and no rule noticed
	Missed      = "missed"   // we have nothing
	NotCompared = "none"     // ARTEX recorded nothing that could be compared
)

const (
	// MaxOffset is the largest clock difference that is looked for, or accepted.
	MaxOffset = align.MaxOffset
	maxSteps  = 2000
	samples   = 5
)

// Step is one tool use, with what became of it.
type Step struct {
	Seq      int64     `json:"seq"` // 0 for requests that no tool use covers
	Time     time.Time `json:"time"`
	Tool     string    `json:"tool"`
	Summary  string    `json:"summary"`
	Worker   string    `json:"worker"`
	Outcome  string    `json:"outcome"`
	Requests int       `json:"requests"`
	Matched  int       `json:"matched"`
	Need     string    `json:"need,omitempty"` // the log that was needed
	Rules    []string  `json:"rules"`          // rules that noticed it
	Sent     []string  `json:"sent"`           // some of ARTEX's requests
	Seen     []string  `json:"seen"`           // some of our log lines
}

// Replay is one run, lined up. Text from ARTEX and from our logs is untrusted.
type Replay struct {
	Task     string         `json:"task"`
	Name     string         `json:"name"`
	Started  time.Time      `json:"started"`
	Offset   float64        `json:"offset"`  // seconds our clock is ahead of ARTEX's
	Aligned  bool           `json:"aligned"` // the offset was worked out or given
	Manual   bool           `json:"manual"`
	Sources  []netip.Addr   `json:"sources"` // the addresses taken to be ARTEX
	Requests int            `json:"requests"`
	Matched  int            `json:"matched"`
	Totals   map[string]int `json:"totals"` // steps by outcome
	Warnings []string       `json:"warnings"`
	Steps    []Step         `json:"steps"`
}

// Build lines up one imported run.
func Build(ctx context.Context, s *store.Store, id int64, offset *time.Duration) (*Replay, error) {
	run, err := s.RunSteps(ctx, id)
	if err != nil {
		return nil, err
	}
	aligned, err := align.Run(ctx, s, run, offset)
	if err != nil {
		return nil, err
	}
	out := &Replay{Task: run.TaskID, Name: run.Name, Started: run.Started, Offset: aligned.Offset.Seconds(), Aligned: aligned.Aligned,
		Manual: offset != nil, Sources: aligned.Sources, Requests: len(run.Requests), Matched: len(aligned.Matches),
		Totals: map[string]int{}, Warnings: []string{}, Steps: []Step{}}

	lines := map[int]store.Logged{}
	var first, last time.Time
	for _, m := range aligned.Matches {
		lines[m.Request] = m.Logged
		if first.IsZero() || m.Logged.Time.Before(first) {
			first = m.Logged.Time
		}
		if m.Logged.Time.After(last) {
			last = m.Logged.Time
		}
	}
	var detections []store.Detection
	if len(lines) > 0 {
		if detections, err = s.DetectionsBetween(ctx, first, last); err != nil {
			return nil, err
		}
	}

	switch earliest, err := s.Earliest(ctx); {
	case err != nil:
		return nil, err
	case earliest.IsZero():
		out.Warnings = append(out.Warnings, "We hold no log events, so every request shows as missed.")
	case earliest.After(run.Started.Add(aligned.Offset + time.Minute)):
		out.Warnings = append(out.Warnings, fmt.Sprintf("Our logs only go back to %s, after this run began. Older events have been deleted or were never collected.", earliest.Format("2 Jan 2006 15:04 MST")))
	}
	if len(run.Requests) == 0 {
		out.Warnings = append(out.Warnings, "ARTEX captured no requests for this run, so there is nothing to line up.")
	} else if !aligned.Aligned {
		out.Warnings = append(out.Warnings, "Could not line up the two clocks. No address in our logs sent the same requests.")
	}

	perStep := assign(run)
	for i, action := range run.Actions {
		out.add(run, action, perStep[i], lines, detections)
	}
	if rest := perStep[len(run.Actions)]; len(rest) > 0 {
		out.add(run, artex.Action{Started: run.Requests[rest[0]].Time, Summary: "Requests made outside any recorded tool use"}, rest, lines, detections)
	}
	slices.SortStableFunc(out.Steps, func(a, b Step) int { return a.Time.Compare(b.Time) })
	if len(out.Steps) > maxSteps {
		out.Warnings = append(out.Warnings, fmt.Sprintf("Showing the first %d of %d steps. The totals count all of them.", maxSteps, len(out.Steps)))
		out.Steps = out.Steps[:maxSteps]
	}
	return out, nil
}

// assign gives each request to one tool use that was running when it was made.
// Workers run side by side, so it prefers a tool use that names the host or path.
// The last entry holds the requests that no tool use covers.
func assign(run *artex.Run) [][]int {
	per := make([][]int, len(run.Actions)+1)
	var running []int // actions that have started and may not have ended
	next := 0
	end := func(i int) time.Time {
		if a := run.Actions[i]; !a.Finished.IsZero() {
			return a.Finished.Add(time.Second)
		}
		return run.Actions[i].Started.Add(time.Minute)
	}
	for r, request := range run.Requests {
		for next < len(run.Actions) && !run.Actions[next].Started.After(request.Time.Add(time.Second)) {
			running = append(running, next)
			next++
		}
		running = slices.DeleteFunc(running, func(i int) bool { return end(i).Before(request.Time) })
		best, score := len(run.Actions), -1
		for _, i := range running {
			points := 0
			summary := run.Actions[i].Summary
			if request.Host != "" && strings.Contains(summary, request.Host) {
				points++
			}
			if len(request.Path) > 1 && strings.Contains(summary, request.Path) {
				points += 2
			}
			if points >= score { // running is in start order, so a tie goes to the latest
				best, score = i, points
			}
		}
		per[best] = append(per[best], r)
	}
	return per
}

// Commands whose traffic never shows in a web log.
var (
	hostTools    = regexp.MustCompile(`(?:^|[\s"';|&(]|\\n)(ssh|sshpass|scp|sftp)\s`)
	networkTools = regexp.MustCompile(`(?:^|[\s"';|&(]|\\n)(nmap|masscan|naabu|nc|ncat|netcat|ping|traceroute)\s`)
	nameTools    = regexp.MustCompile(`(?:^|[\s"';|&(]|\\n)(dig|nslookup|dnsx|subfinder|amass)\s`)
)

func (out *Replay) add(run *artex.Run, action artex.Action, requests []int, lines map[int]store.Logged, detections []store.Detection) {
	step := Step{Seq: action.Seq, Time: action.Started, Tool: action.Tool, Summary: action.Summary, Worker: action.Worker,
		Requests: len(requests), Rules: []string{}, Sent: []string{}, Seen: []string{}}
	refused := 0
	rules := map[string]bool{}
	hosts := map[string]bool{}
	for _, i := range requests {
		r := run.Requests[i]
		hosts[r.Host] = true
		if len(step.Sent) < samples {
			step.Sent = append(step.Sent, fmt.Sprintf("%s %s %s %d", r.Method, r.Host, r.Path, r.Status))
		}
		l, ok := lines[i]
		if !ok {
			continue
		}
		step.Matched++
		if len(step.Seen) < samples {
			step.Seen = append(step.Seen, fmt.Sprintf("%s %s %s %s %s %d", l.Time.Format("15:04:05"), l.Host, l.Source, l.Method, l.Path, l.Status))
		}
		if l.Status == 403 || l.Status == 429 || l.Status == 444 {
			refused++
		}
		for _, d := range detections {
			if covers(d, l) {
				rules[d.Rule] = true
			}
		}
	}
	for rule := range rules {
		step.Rules = append(step.Rules, rule)
	}
	slices.Sort(step.Rules)

	switch {
	case step.Matched > 0 && refused == step.Matched:
		step.Outcome = Blocked
	case len(rules) > 0:
		step.Outcome = Detected
	case step.Matched > 0:
		step.Outcome = LoggedOnly
	case len(requests) > 0:
		step.Outcome = Missed
		names := make([]string, 0, len(hosts))
		for host := range hosts {
			names = append(names, host)
		}
		slices.Sort(names)
		step.Need = "Web access log for " + strings.Join(names[:min(len(names), 3)], ", ")
	default:
		step.Outcome = Missed
		switch {
		case hostTools.MatchString(action.Summary):
			step.Need = "Host sign-in log"
		case networkTools.MatchString(action.Summary):
			step.Need = "Network connection log"
		case nameTools.MatchString(action.Summary):
			step.Need = "DNS query log"
		default:
			step.Outcome = NotCompared
		}
	}
	out.Totals[step.Outcome]++
	out.Steps = append(out.Steps, step)
}

// covers reports whether a detection includes the logged request.
func covers(d store.Detection, l store.Logged) bool {
	if d.Host != l.Host || l.Time.Before(d.First) || l.Time.After(d.Last) {
		return false
	}
	return d.Source == l.Source.String() || d.Source == store.ActorPrefix(l.Source).String() || slices.Contains(d.Addresses, l.Source.String())
}
