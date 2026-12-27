package detect

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func failedSignIn(at time.Time, user string) event.Event {
	return event.Event{Time: at, Kind: event.KindApp, Source: netip.MustParseAddr("192.0.2.7"), Host: "shop", User: user,
		App: &event.App{Action: "sign-in", Result: "failure"}}
}

func opened(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestLongWindow(t *testing.T) {
	s := opened(t)
	ctx := t.Context()
	rule := Rule{ID: "slow-guessing", Name: "Slow guessing", Kind: KindCount, Enabled: true, Severity: "high", Next: "Look.",
		Match: Match{Log: "app", Action: "sign-in", Result: "failure"}, Per: "source", Count: "accounts", Window: 30 * 86400, Threshold: 4}
	if err := rule.Validate(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	add := func(daysAgo int, user string) {
		t.Helper()
		if err := s.Receive(ctx, []event.Event{failedSignIn(now.Add(-time.Duration(daysAgo)*24*time.Hour), user)}, "app", "shop", 0); err != nil {
			t.Fatal(err)
		}
		if err := checkCount(ctx, s, rule); err != nil {
			t.Fatal(err)
		}
		// The events are gone before the next one, so only the tally counts.
		if err := s.Prune(ctx, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	add(45, "old") // outside the window by the last one
	add(25, "a")
	add(18, "b")
	add(10, "b") // the same account counts once
	add(9, "c")
	if d := found(t, s, rule.ID); len(d) != 0 {
		t.Fatalf("too soon: %+v", d)
	}
	add(0, "d")
	d := found(t, s, rule.ID)
	if len(d) != 1 || d[0].Count != 4 || !d[0].Last.Equal(now) || !d[0].First.Equal(now.Add(-25*24*time.Hour)) {
		t.Fatalf("got %+v", d)
	}
	// A change to what is counted starts a new tally.
	changed := rule
	changed.Count = "events"
	if changed.holding() == rule.holding() {
		t.Fatal("the tally was kept")
	}
}

func TestCooldown(t *testing.T) {
	for _, cooldown := range []int{0, 3600} {
		s := opened(t)
		ctx := t.Context()
		rule := Rule{ID: "guessing", Name: "Guessing", Kind: KindCount, Enabled: true, Severity: "high", Next: "Look.",
			Match: Match{Log: "app", Action: "sign-in"}, Per: "source", Count: "events", Window: 60, Threshold: 3, Cooldown: cooldown}
		start := time.Now().Add(-2 * time.Hour)
		for _, after := range []time.Duration{0, 30 * time.Minute} {
			var events []event.Event
			for i := range 3 {
				events = append(events, failedSignIn(start.Add(after+time.Duration(i)*time.Second), "a"))
			}
			if err := s.Receive(ctx, events, "app", "shop", 0); err != nil {
				t.Fatal(err)
			}
			if err := checkCount(ctx, s, rule); err != nil {
				t.Fatal(err)
			}
		}
		want := 2
		if cooldown > 0 {
			want = 1
		}
		if d := found(t, s, rule.ID); len(d) != want {
			t.Fatalf("cooldown %d: got %d detections", cooldown, len(d))
		}
	}
}

func TestChain(t *testing.T) {
	s := opened(t)
	ctx := t.Context()
	rule, ok := builtin(probedThenInjected)
	if !ok {
		t.Fatal("no built-in chain")
	}
	if err := rule.Validate(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	noticed := func(id string, ago time.Duration, source string) {
		t.Helper()
		at := now.Add(-ago)
		d := store.Detection{Rule: id, Source: source, Host: "shop", First: at, Last: at, Triggered: at}
		d.Requests, d.Addresses = 5, []string{}
		if err := s.SaveDetection(ctx, d, nil); err != nil {
			t.Fatal(err)
		}
	}
	noticed(injection, 3*time.Hour, "192.0.2.7")     // before the guessing
	noticed(pathGuessing, 2*time.Hour, "192.0.2.7")  // the chain's first step
	noticed(injection, time.Hour, "192.0.2.8")       // another source
	noticed(pathGuessing, 30*time.Hour, "192.0.2.9") // too long ago
	noticed(injection, time.Minute, "192.0.2.9")
	check := func() []store.Detection {
		t.Helper()
		for range 2 { // checking again changes nothing
			if err := checkChain(ctx, s, rule); err != nil {
				t.Fatal(err)
			}
		}
		return found(t, s, rule.ID)
	}
	if d := check(); len(d) != 0 {
		t.Fatalf("got %+v", d)
	}
	noticed(injection, 0, "192.0.2.7")
	d := check()
	if len(d) != 1 || d[0].Source != "192.0.2.7" || d[0].Requests != 10 || len(d[0].Found) != 2 || !d[0].First.Equal(now.Add(-2*time.Hour)) {
		t.Fatalf("got %+v", d)
	}
}

func TestCheckedOnArrival(t *testing.T) {
	s := opened(t)
	if err := s.Receive(t.Context(), []event.Event{failedSignIn(time.Now(), "a")}, "app", "shop", 0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.NewEvents():
	default:
		t.Fatal("nothing said the events arrived")
	}
	if pause(time.Millisecond) != checkGap || pause(time.Hour) != checkEvery {
		t.Fatal("wrong pause")
	}
}
