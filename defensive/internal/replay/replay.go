// Package replay lines up what an ARTEX run did with what our side saw of it.
//
// ARTEX and the server that writes our logs have their own clocks, and our logs
// do not say which requests were ARTEX's. So the clock difference and ARTEX's
// address are both worked out from the requests themselves: the address and the
// difference under which the most requests agree on method, path and status.
package replay

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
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
	MaxOffset = 15 * time.Minute
	// Logs and ARTEX both record whole seconds, and a server logs a request when it ends.
	tolerance = 2 * time.Second
	// A lined-up run must agree on this many different requests.
	minAgree = 3
	// Another address counts as ARTEX too when this many of its different requests agree.
	minAgreeOther = 5
	// The most times of one request that are compared with each logged line.
	maxPerRequest = 200
	maxSteps      = 2000
	samples       = 5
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

// Match is one of ARTEX's requests and the line in our logs that records it.
type Match struct {
	Request int // index into the run's requests
	Logged  store.Logged
}

// Alignment is how a run lines up with our logs.
type Alignment struct {
	Offset  time.Duration
	Aligned bool
	Sources []netip.Addr
	Matches []Match
}

type key struct {
	method, path string
	status       int
}

// Align finds the clock difference and the addresses ARTEX used, then pairs each
// request with at most one log line. Give offset to skip working it out.
func Align(ctx context.Context, s *store.Store, run *artex.Run, offset *time.Duration) (Alignment, error) {
	a := Alignment{Sources: []netip.Addr{}}
	if len(run.Requests) == 0 {
		return a, nil
	}
	wanted := map[key][]int{}
	first, last := run.Requests[0].Time, run.Requests[0].Time
	for i, r := range run.Requests {
		wanted[key{r.Method, r.Path, r.Status}] = append(wanted[key{r.Method, r.Path, r.Status}], i)
		if r.Time.Before(first) {
			first = r.Time
		}
		if r.Time.After(last) {
			last = r.Time
		}
	}
	var candidates []store.Logged
	err := s.WebRequests(ctx, first.Add(-MaxOffset-tolerance), last.Add(MaxOffset+tolerance), func(l store.Logged) {
		if wanted[key{l.Method, l.Path, l.Status}] != nil {
			candidates = append(candidates, l)
		}
	})
	if err != nil {
		return a, err
	}

	// votes counts, for each address and clock difference, which requests agree.
	type at struct {
		source  netip.Addr
		seconds int
	}
	votes := map[at]map[key]bool{}
	weight := map[at]float64{}
	for _, l := range candidates {
		k := key{l.Method, l.Path, l.Status}
		times := wanted[k]
		for _, i := range times[:min(len(times), maxPerRequest)] {
			d := l.Time.Sub(run.Requests[i].Time)
			if d.Abs() > MaxOffset {
				continue
			}
			v := at{l.Source, int(d.Round(time.Second) / time.Second)}
			if votes[v] == nil {
				votes[v] = map[key]bool{}
			}
			votes[v][k] = true
			// A request repeated many times says little about the clocks.
			weight[v] += 1 / float64(len(times))
		}
	}
	around := func(source netip.Addr, seconds int) (agree int, total float64) {
		seen := map[key]bool{}
		for d := seconds - 1; d <= seconds+1; d++ {
			total += weight[at{source, d}]
			for k := range votes[at{source, d}] {
				seen[k] = true
			}
		}
		return len(seen), total
	}

	if offset != nil {
		a.Offset, a.Aligned = *offset, true
	}
	var best netip.Addr
	var bestTotal float64
	var bestSeconds int
	for v := range weight {
		if offset != nil && v.seconds != int(offset.Round(time.Second)/time.Second) {
			continue
		}
		agree, total := around(v.source, v.seconds)
		if agree < min(minAgree, len(wanted)) {
			continue
		}
		// Between equals, take the smallest difference, so the answer is the same every time.
		better := total > bestTotal+1e-9
		if !better && total > bestTotal-1e-9 {
			better = cmp.Or(cmp.Compare(abs(v.seconds), abs(bestSeconds)), cmp.Compare(v.seconds, bestSeconds), v.source.Compare(best)) < 0
		}
		if better {
			best, bestTotal, bestSeconds = v.source, total, v.seconds
		}
	}
	if !best.IsValid() {
		return a, nil
	}
	if offset == nil {
		a.Offset, a.Aligned = time.Duration(bestSeconds)*time.Second, true
	}
	ours := map[netip.Addr]bool{best: true}
	for v := range weight {
		if v.seconds == bestSeconds {
			if agree, _ := around(v.source, v.seconds); agree >= minAgreeOther {
				ours[v.source] = true
			}
		}
	}
	for source := range ours {
		a.Sources = append(a.Sources, source)
	}
	slices.SortFunc(a.Sources, netip.Addr.Compare)

	lines := map[key][]store.Logged{}
	for _, l := range candidates {
		if ours[l.Source] {
			k := key{l.Method, l.Path, l.Status}
			lines[k] = append(lines[k], l)
		}
	}
	used := map[int64]bool{}
	for i, r := range run.Requests {
		k := key{r.Method, r.Path, r.Status}
		want := r.Time.Add(a.Offset)
		list := lines[k]
		from, _ := slices.BinarySearchFunc(list, want.Add(-tolerance), func(l store.Logged, t time.Time) int { return l.Time.Compare(t) })
		found := -1
		for j := from; j < len(list) && !list[j].Time.After(want.Add(tolerance)); j++ {
			if used[list[j].ID] {
				continue
			}
			// Prefer the site ARTEX named, when our log uses the same name.
			if found < 0 || strings.EqualFold(list[j].Host, r.Host) && !strings.EqualFold(list[found].Host, r.Host) {
				found = j
			}
		}
		if found >= 0 {
			used[list[found].ID] = true
			a.Matches = append(a.Matches, Match{i, list[found]})
		}
	}
	return a, nil
}

func abs(n int) int { return max(n, -n) }

// Build lines up one imported run.
func Build(ctx context.Context, s *store.Store, id int64, offset *time.Duration) (*Replay, error) {
	run, err := s.RunSteps(ctx, id)
	if err != nil {
		return nil, err
	}
	aligned, err := Align(ctx, s, run, offset)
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
	return d.Source == l.Source.String() || d.Source == store.ActorPrefix(l.Source).String()
}
