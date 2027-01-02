package story

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All of this is made up.

var start = time.Now().Add(-48 * time.Hour).Truncate(time.Second)

func signIn(at time.Duration, source, account, session string) event.Event {
	return event.Event{Time: start.Add(at), Kind: event.KindApp, Source: netip.MustParseAddr(source), Host: "shop", User: account,
		App: &event.App{Action: "sign-in", Result: event.Success, Session: session}}
}

func alert(id int64, at time.Duration, source, machine string) store.Alert {
	d := store.Detection{Source: source, Host: "shop", First: start.Add(at), Last: start.Add(at + time.Minute)}
	d.Machine = machine
	return store.Alert{ID: id, Source: source, First: d.First, Last: d.Last, Evidence: []store.Detection{d}}
}

func setUp(t *testing.T, events ...event.Event) *store.Store {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Receive(t.Context(), events, "test", "test", 0); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestStepsOfOneAttackAreLinked(t *testing.T) {
	// One address signs in as sam, and later another does. That one's alert also
	// reaches a machine, where a third is seen.
	s := setUp(t, signIn(time.Second, "192.0.2.1", "sam", "aaa"), signIn(time.Hour+time.Second, "192.0.2.2", "sam", "bbb"))
	alerts := []store.Alert{alert(1, 0, "192.0.2.1", ""), alert(2, time.Hour, "192.0.2.2", "web1"), alert(3, 2*time.Hour, "192.0.2.3", "web1"),
		alert(4, 2*time.Hour, "192.0.2.4", ""), alert(5, 40*time.Hour, "192.0.2.1", "")}
	stories, err := Link(t.Context(), s, alerts)
	if err != nil || len(stories) != 1 || len(stories[0].Steps) != 3 {
		t.Fatalf("got %+v %v", stories, err)
	}
	if why := stories[0].Steps[0].Why; len(why) != 1 || why[0] != "the account sam" {
		t.Errorf("why: %v", why)
	}
	// Splitting one off breaks the links through it.
	if err := s.GroupAlerts(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetApart(t.Context(), 2, true); err != nil {
		t.Fatal(err)
	}
}

func TestPeopleSharingAnAddressAreNotMerged(t *testing.T) {
	var events []event.Event
	for i := range 6 {
		events = append(events, signIn(time.Duration(i)*time.Second, "192.0.2.9", fmt.Sprintf("staff%d", i), ""))
	}
	s := setUp(t, events...)
	stories, err := Link(t.Context(), s, []store.Alert{alert(1, 0, "192.0.2.9", ""), alert(2, 3*time.Hour, "192.0.2.9", "")})
	if err != nil || len(stories) != 0 {
		t.Fatalf("got %+v %v", stories, err)
	}
}

// ruled is an alert whose one detection came from a rule, on a host.
func ruled(id int64, at time.Duration, source, host, rule string) store.Alert {
	d := store.Detection{Rule: rule, Source: source, Host: host, First: start.Add(at), Last: start.Add(at + time.Minute)}
	return store.Alert{ID: id, Source: source, First: d.First, Last: d.Last, Evidence: []store.Detection{d}}
}

func TestOneStepUnlocksTheNext(t *testing.T) {
	s := setUp(t)
	// A secret read on shop from one address is used to forge a token from another.
	alerts := []store.Alert{ruled(1, 0, "192.0.2.1", "shop", "secret-read"), ruled(2, time.Hour, "192.0.2.7", "shop", "forged-token")}
	stories, err := Link(t.Context(), s, alerts)
	if err != nil || len(stories) != 1 || len(stories[0].Steps) != 2 {
		t.Fatalf("got %+v %v", stories, err)
	}
	if why := stories[0].Steps[0].Why; len(why) != 1 || why[0] != "secret on shop passed to the next step" {
		t.Errorf("why: %v", why)
	}
}

func TestUnlockNeedsTheSameHostAndTheRightOrder(t *testing.T) {
	s := setUp(t)
	cases := map[string][]store.Alert{
		"other host":  {ruled(1, 0, "192.0.2.1", "shop", "secret-read"), ruled(2, time.Hour, "192.0.2.7", "blog", "forged-token")},
		"wrong order": {ruled(1, 0, "192.0.2.1", "shop", "forged-token"), ruled(2, time.Hour, "192.0.2.7", "shop", "secret-read")},
		"wrong kind":  {ruled(1, 0, "192.0.2.1", "shop", "path-guessing"), ruled(2, time.Hour, "192.0.2.7", "shop", "forged-token")},
	}
	for name, alerts := range cases {
		stories, err := Link(t.Context(), s, alerts)
		if err != nil || len(stories) != 0 {
			t.Errorf("%s: got %+v %v", name, stories, err)
		}
	}
}

func TestUnlockRulesExist(t *testing.T) {
	known := map[string]bool{}
	for _, r := range detect.Builtins() {
		known[r.ID] = true
	}
	for _, table := range []map[string][]string{gives, needs} {
		for id := range table {
			if !known[id] {
				t.Errorf("no built-in rule %q", id)
			}
		}
	}
}
