// Package investigate works an alert the way a written playbook says to: it
// looks through everything stored for what the source did, answers the
// playbook's questions and says what a person could do. It changes nothing, and
// needs no model.
package investigate

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/cases"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/hunt"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Answers to a playbook's question.
const (
	Yes     = "yes"
	No      = "no"
	Unknown = "unknown" // the logs could not show it
)

// Check is one question a playbook asks, and what the logs answer.
type Check struct {
	Question string `json:"question"`
	Answer   string `json:"answer"`
	// Detail names what was found. Count is how much, and is all a model is told.
	Detail string `json:"detail,omitempty"`
	Count  int    `json:"count"`
}

// Step is something a person could do. Kind is empty when it has to be done
// outside this program.
type Step struct {
	Text    string `json:"text"`
	Kind    string `json:"kind,omitempty"`    // store.ProposeBlock or store.IsolateMachine
	Source  string `json:"source,omitempty"`  // to block
	Machine string `json:"machine,omitempty"` // to isolate
	Seconds int    `json:"seconds,omitempty"`
}

// Report is what an investigation found.
type Report struct {
	Playbook string   `json:"playbook"`
	Summary  string   `json:"summary"`
	Verdict  string   `json:"verdict"`
	Checks   []Check  `json:"checks"`
	Steps    []Step   `json:"steps"`
	Gaps     []string `json:"gaps"`
}

// Playbook names.
const (
	Passwords = "Password attack"
	General   = "Any attack"
)

const (
	before      = 24 * time.Hour // of the alert's first detection, to see what led up to it
	blockFor    = 24 * time.Hour
	isolateFor  = time.Hour
	activeAfter = time.Hour
	mostNamed   = 10
)

// found is what the stored events say about the alert's sources.
type found struct {
	signedIn, failed, served, out []string // accounts, accounts, requests, connections
	nSignedIn, nServed, nOut      int
	after                         int // what the accounts that were got into did afterwards
	last                          time.Time
}

func note(list *[]string, text string) {
	if len(*list) < mostNamed && !slices.Contains(*list, text) {
		*list = append(*list, text)
	}
}

// Run investigates an alert. It reports whether there is one.
func Run(ctx context.Context, s *store.Store, id int64) (Report, bool, error) {
	c, ok, err := cases.Get(ctx, s, id)
	if err != nil || !ok {
		return Report{}, false, err
	}
	a := c.Alert
	r := Report{Playbook: General, Checks: []Check{}, Steps: []Step{}, Gaps: []string{}}
	for _, d := range a.Evidence {
		if strings.HasPrefix(d.Technique, "T1110") {
			r.Playbook = Passwords
		}
	}

	// The addresses and machines the alert is about.
	var addresses, machines []string
	addAddress := func(text string) {
		if _, ok := address(text); ok && !slices.Contains(addresses, text) {
			addresses = append(addresses, text)
		}
	}
	addAddress(a.Source)
	for _, d := range a.Evidence {
		for _, from := range d.Addresses {
			addAddress(from)
		}
		if d.Machine != "" && !slices.Contains(machines, d.Machine) {
			machines = append(machines, d.Machine)
		}
	}

	var f found
	now := time.Now()
	if len(addresses) > 0 {
		indicators, _ := hunt.Parse(strings.Join(addresses, "\n"))
		// Accounts got into, and when.
		into := map[string]time.Time{}
		result, err := hunt.Run(ctx, s, indicators, a.First.Add(-before), now.Add(time.Minute), func(m hunt.Match) error {
			e := m.Event
			if e.Time.After(f.last) {
				f.last = e.Time
			}
			switch {
			case e.App != nil && e.App.Action == "sign-in" && e.App.Result == event.Success:
				f.nSignedIn++
				note(&f.signedIn, e.User+" on "+e.Host)
				if _, ok := into[e.Host+"\x00"+e.User]; !ok {
					into[e.Host+"\x00"+e.User] = e.Time
				}
			case e.App != nil && e.App.Action == "sign-in":
				note(&f.failed, e.User+" on "+e.Host)
			case e.App != nil:
				if at, ok := into[e.Host+"\x00"+e.User]; ok && e.Time.After(at) {
					f.after++
				}
			case e.Web != nil && e.Web.Status >= 200 && e.Web.Status < 300:
				f.nServed++
				note(&f.served, fmt.Sprintf("%s %s on %s", e.Web.Method, e.Web.Path, e.Host))
			case m.Level == hunt.Impacted && (e.Flow != nil || e.Activity != nil):
				f.nOut++
				note(&f.out, m.Shown)
			}
			return nil
		})
		if err != nil {
			return Report{}, false, err
		}
		r.Verdict, r.Gaps = result.Verdict, result.Gaps
	}

	// What was looked for and not found is only "no" if the logs could show it.
	answer := func(question string, count int, names []string, missing string) {
		c := Check{Question: question, Answer: No, Count: count, Detail: strings.Join(names, ", ")}
		switch {
		case count > 0:
			c.Answer = Yes
		case len(addresses) == 0 || missing != "" && slices.ContainsFunc(r.Gaps, func(gap string) bool { return strings.Contains(gap, missing) }):
			c.Answer = Unknown
		}
		r.Checks = append(r.Checks, c)
	}
	const (
		inbound  = "who sent you requests"
		outbound = "what your machines connected to"
	)
	answer("Did it sign in?", f.nSignedIn, f.signedIn, inbound)
	if r.Playbook == Passwords {
		answer("Which accounts were tried and refused?", len(f.failed), f.failed, inbound)
		answer("Did it do anything else from there with an account it got into?", f.after, nil, inbound)
	}
	answer("Did your server answer any of its requests?", f.nServed, f.served, inbound)
	answer("Did one of your machines connect out to it?", f.nOut, f.out, outbound)
	active := 0
	lastSeen := a.Last
	if f.last.After(lastSeen) {
		lastSeen = f.last
	}
	var seen []string
	if now.Sub(lastSeen) < activeAfter {
		active, seen = 1, []string{"last seen " + lastSeen.UTC().Format(time.RFC3339)}
	}
	answer("Is it still active?", active, seen, "")

	blocks, err := s.Blocks(ctx, store.MaxResults)
	if err != nil {
		return Report{}, false, err
	}
	var blocked []string
	for _, b := range blocks {
		if slices.Contains(addresses, b.Source) && b.Lifted == nil && b.Until.After(now) && !b.Challenge {
			note(&blocked, b.Source)
		}
	}
	answer("Is it blocked now?", len(blocked), blocked, "")
	var linked []string
	for _, other := range c.Related.Alerts {
		note(&linked, fmt.Sprintf("alert %d from %s", other.ID, other.Source))
	}
	answer("Are other alerts part of the same attack?", len(c.Related.Alerts), linked, "")

	// What a person could do, worst first.
	if f.nSignedIn > 0 {
		r.Steps = append(r.Steps, Step{Text: "Treat these accounts as taken over: end their sessions and reset their passwords (" + strings.Join(f.signedIn, ", ") + ")."})
	}
	for _, machine := range machines {
		if f.nOut > 0 || len(addresses) == 0 {
			r.Steps = append(r.Steps, Step{Text: "Isolate " + machine + " while you look at what ran on it.",
				Kind: store.IsolateMachine, Machine: machine, Seconds: int(isolateFor.Seconds())})
		}
	}
	for _, from := range addresses[:min(len(addresses), mostNamed)] {
		if !slices.Contains(blocked, from) {
			r.Steps = append(r.Steps, Step{Text: "Block " + from + " for 24 hours.", Kind: store.ProposeBlock, Source: from, Seconds: int(blockFor.Seconds())})
		}
	}
	if len(r.Gaps) > 0 {
		r.Steps = append(r.Steps, Step{Text: "Collect the missing logs before you call it over."})
	}

	switch {
	case f.nSignedIn > 0:
		r.Summary = "It got into an account."
	case f.nOut > 0:
		r.Summary = "A machine of yours connected to it."
	case f.nServed > 0:
		r.Summary = "Your server answered some of its requests. Nothing here shows that it got in."
	case len(addresses) == 0:
		r.Summary = "No outside address is known for this alert, so the logs can't say where it came from."
	default:
		r.Summary = "Nothing here shows that it got anywhere."
	}
	if r.Verdict == "" {
		r.Verdict = hunt.TooLittle
	}
	return r, true, nil
}

func address(text string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(text); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(text)
	return p, err == nil
}

// Note is the report as it is kept on the case.
func (r Report) Note() string {
	lines := []string{fmt.Sprintf("%s playbook. %s Verdict: %s.", r.Playbook, r.Summary, r.Verdict)}
	for _, c := range r.Checks {
		line := c.Question + " " + c.Answer
		if c.Detail != "" {
			line += ": " + c.Detail
		}
		lines = append(lines, "- "+line)
	}
	return strings.Join(lines, "\n")
}
