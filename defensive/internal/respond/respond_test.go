package respond

import (
	"context"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// noticed records that a rule has just seen a source.
func noticed(t *testing.T, s *store.Store, rule, source string) {
	t.Helper()
	now := time.Now()
	if err := s.SaveDetection(context.Background(), store.Detection{Rule: rule, Source: source, Host: "shop.example",
		First: now, Last: now, Triggered: now}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyBlocksOnlyWithinItsLimits(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := Policy{Store: s, Limit: 2}
	const rule = "path-guessing"
	mode := func(mode string) {
		t.Helper()
		if err := s.SetPolicy(ctx, store.Policy{Rule: rule, Mode: mode, Minutes: 60}); err != nil {
			t.Fatal(err)
		}
	}
	outcome := func(source string) string {
		t.Helper()
		noticed(t, s, rule, source)
		if err := p.Apply(ctx); err != nil {
			t.Fatal(err)
		}
		all, err := s.Decisions(ctx, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range all {
			if d.Source == source {
				return d.Outcome
			}
		}
		return ""
	}
	blocked := func() int {
		t.Helper()
		all, err := s.Blocks(ctx, 100)
		if err != nil {
			t.Fatal(err)
		}
		return len(all)
	}

	if got := outcome("203.0.113.1"); got != "" || blocked() != 0 {
		t.Errorf("with no policy: %q, %d blocks", got, blocked())
	}
	mode(store.PolicyDry)
	if got := outcome("203.0.113.2"); got != store.DecidedWould || blocked() != 0 {
		t.Errorf("dry run: %q, %d blocks", got, blocked())
	}
	mode(store.PolicyAct)
	for _, source := range []string{"203.0.113.3", "203.0.113.4"} {
		if got := outcome(source); got != store.DecidedBlock {
			t.Errorf("%s: %q", source, got)
		}
	}
	// Past the limit, a person is asked.
	if got := outcome("203.0.113.5"); got != store.DecidedAsk || blocked() != 2 {
		t.Errorf("past the limit: %q, %d blocks", got, blocked())
	}
	if got := outcome("10.1.2.3"); got != store.DecidedHeld {
		t.Errorf("a private address: %q", got)
	}
	if got := outcome("account alice"); got != "" {
		t.Errorf("an account: %q", got)
	}
	if _, err := s.StartStop(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	p.Limit = 100
	if got := outcome("203.0.113.6"); got != store.DecidedHeld || blocked() != 2 {
		t.Errorf("during a stop: %q, %d blocks", got, blocked())
	}
}

func TestOldActivityAndFalseAlarmsAreNotBlocked(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const rule = "path-guessing"
	if err := s.SetPolicy(ctx, store.Policy{Rule: rule, Mode: store.PolicyAct, Minutes: 60}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := s.SaveDetection(ctx, store.Detection{Rule: rule, Source: "203.0.113.1", Host: "shop.example", First: old, Last: old, Triggered: old}, nil); err != nil {
		t.Fatal(err)
	}
	noticed(t, s, rule, "203.0.113.2")
	if err := s.GroupAlerts(ctx, map[string]int{rule: 1}); err != nil {
		t.Fatal(err)
	}
	alerts, err := s.Alerts(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range alerts {
		if _, err := s.CloseAlert(ctx, a.ID, "False alarm: our monitor"); err != nil {
			t.Fatal(err)
		}
	}
	p := Policy{Store: s, Limit: 10}
	if err := p.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	all, err := s.Decisions(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].Source != "203.0.113.2" || all[0].Outcome != store.DecidedAsk {
		t.Errorf("decisions: %+v", all)
	}
}
