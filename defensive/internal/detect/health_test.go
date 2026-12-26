package detect

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func found(t *testing.T, s *store.Store, rule string) []store.Detection {
	t.Helper()
	all, err := s.Detections(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Detection
	for _, d := range all {
		if d.Rule == rule {
			out = append(out, d)
		}
	}
	return out
}

func TestOneFailingRuleDoesNotStopTheOthers(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// The first rule that runs from a query is made to crash.
	real := queryRules[gateRefused]
	queryRules[gateRefused] = func(context.Context, *store.Store, Rule) error { panic("broken for the test") }
	defer func() { queryRules[gateRefused] = real }()
	if err := s.Arrived(t.Context(), "shop.log", 30, 15, time.Now()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := Check(t.Context(), s, nil); err == nil || !strings.Contains(err.Error(), gateRefused) {
			t.Fatalf("error: %v", err)
		}
	}
	if d := found(t, s, ruleFailing); len(d) != 1 || d[0].Source != "rule "+gateRefused || !strings.Contains(d[0].Found[0], "broken for the test") {
		t.Fatalf("failing: %+v", d)
	}
	if d := found(t, s, logPartial); len(d) != 1 || d[0].Source != "log shop.log" {
		t.Fatalf("another rule did not run: %+v", d)
	}
	alerts, err := s.Alerts(t.Context(), 10)
	if err != nil || len(alerts) != 2 {
		t.Fatalf("alerts: %+v %v", alerts, err)
	}
	queryRules[gateRefused] = real
	if err := Check(t.Context(), s, nil); err != nil {
		t.Fatal(err)
	}
	if f, err := s.RuleFailures(t.Context()); err != nil || len(f) != 0 {
		t.Fatalf("still failing: %+v %v", f, err)
	}
}

func TestSilentLog(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Arrived(t.Context(), "shop.log", 1, 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	r, ok := builtin(logSilent)
	if !ok {
		t.Fatal("no rule")
	}
	check := func(window int) int {
		r.Window = window
		if err := checkSilent(t.Context(), s, r); err != nil {
			t.Fatal(err)
		}
		return len(found(t, s, logSilent))
	}
	if n := check(3600); n != 0 {
		t.Fatalf("a log just heard from is silent: %d", n)
	}
	time.Sleep(1100 * time.Millisecond)
	r.Exempt = []string{"shop.log"}
	if n := check(1); n != 0 {
		t.Fatalf("a log left out was flagged: %d", n)
	}
	r.Exempt = nil
	// After a restart, a log has the whole window again before it counts.
	running = time.Now()
	if n := check(1); n != 0 {
		t.Fatalf("flagged at once after a restart: %d", n)
	}
	running = time.Time{}
	if n := check(1); n != 1 {
		t.Fatalf("not flagged: %d", n)
	}
	before := found(t, s, logSilent)[0]
	if n := check(1); n != 1 || found(t, s, logSilent)[0].ID != before.ID {
		t.Fatalf("flagged again: %d", n)
	}
}
