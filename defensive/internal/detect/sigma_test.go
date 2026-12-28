package detect

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

const sigmaProgram = `title: Made-up tool wipes backups
id: 11111111-2222-3333-4444-555555555555
author: Test Writer
level: informational
tags: [attack.t1490]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\tool.exe'
    CommandLine|contains: ' wipe'
  condition: selection
`

const sigmaRequest = `title: Made-up debug page
author: Test Writer
level: high
logsource: {category: webserver}
detection:
  selection:
    cs-uri|contains: '/debug/dump?all='
    sc-status: 200
  condition: selection
`

func TestSigmaImportTestAndSwitchOn(t *testing.T) {
	s := opened(t)
	ctx := t.Context()
	at := time.Now().Add(-10 * time.Minute)
	run := func(machine, command string) event.Event {
		return event.Event{Time: at, Kind: event.KindHost, Host: machine, Activity: &event.Activity{Type: event.Process, Program: `C:\x\tool.exe`, Command: command}}
	}
	request := event.Event{Time: at, Kind: event.KindWeb, Source: netip.MustParseAddr("192.0.2.9"), Web: &event.Web{Method: "GET", Path: "/debug/dump", Query: "all=1", Status: 200}}
	checkEvents(t, s, run("one", "tool.exe wipe"), run("two", "tool.exe list"), request)

	ids := []string{}
	for source, matches := range map[string]int{sigmaProgram: 1, sigmaRequest: 1} {
		result, err := TrySigma(ctx, s, source)
		if err != nil {
			t.Fatal(err)
		}
		if result.Matches != matches || result.Author != "Test Writer" || len(result.Examples) != 1 {
			t.Fatalf("tried: %+v", result)
		}
		id, err := ImportSigma(ctx, s, source)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}

	// Imported rules are off.
	checkEvents(t, s, run("three", "tool.exe wipe"))
	found, err := s.Detections(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range found {
		if strings.HasPrefix(d.Rule, "sigma-") {
			t.Fatalf("a rule that is off fired: %+v", d)
		}
	}

	for _, id := range ids {
		r := sigmaRule(t, s, id)
		r.Enabled = true
		if _, err := Save(ctx, s, r, Traffic{}, ""); err != nil {
			t.Fatal(err)
		}
	}
	later := request
	later.Source = netip.MustParseAddr("192.0.2.10")
	machines, sources := map[string]bool{}, map[string]bool{}
	checkEvents(t, s, run("four", "tool.exe wipe"), run("five", "tool.exe list"), later)
	detections, err := s.Detections(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range detections {
		if !strings.HasPrefix(d.Rule, "sigma-") {
			continue
		}
		if d.Machine != "" {
			machines[d.Machine] = true
			if !strings.Contains(strings.Join(d.Found, " "), "Sigma rule by Test Writer") {
				t.Errorf("the author is not named: %q", d.Found)
			}
		} else {
			sources[d.Source] = true
		}
	}
	if !machines["four"] || machines["five"] {
		t.Errorf("machines %v", machines)
	}
	if !sources["192.0.2.10"] {
		t.Errorf("sources %v", sources)
	}

	// The source changes only by importing again, which switches the rule off.
	r := sigmaRule(t, s, "sigma-made-up-tool-wipes-backups")
	r.Sigma = strings.Replace(r.Sigma, " wipe", " list", 1)
	if _, err := Save(ctx, s, r, Traffic{}, ""); err == nil {
		t.Error("the source was changed by saving")
	}
	id, err := ImportSigma(ctx, s, r.Sigma)
	if err != nil || id != r.ID {
		t.Fatalf("imported again as %q: %v", id, err)
	}
	if again := sigmaRule(t, s, id); again.Enabled || again.Severity != "low" {
		t.Errorf("after importing again: on %v, %s", again.Enabled, again.Severity)
	}
}

func sigmaRule(t *testing.T, s *store.Store, id string) Rule {
	t.Helper()
	saved, err := Catalog(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range saved {
		if r.ID == id {
			return r.Rule
		}
	}
	t.Fatalf("no rule %s", id)
	return Rule{}
}
