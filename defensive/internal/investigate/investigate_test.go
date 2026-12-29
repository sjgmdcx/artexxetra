package investigate

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All of this is made up.

func TestWorksAPasswordAttackByThePlaybook(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	now := time.Now().Add(-10 * time.Minute).UTC()
	app := func(at time.Time, user, action, result string) event.Event {
		return event.Event{Time: at, Kind: event.KindApp, Source: netip.MustParseAddr("203.0.113.9"), Host: "shop.example", User: user,
			App: &event.App{Action: action, Result: result}}
	}
	var events []event.Event
	for i := range 30 {
		events = append(events, app(now.Add(time.Duration(i)*time.Second), "sam", "sign-in", event.Failure))
	}
	events = append(events, app(now.Add(time.Minute), "sam", "sign-in", event.Success), app(now.Add(2*time.Minute), "sam", "export", event.Success))
	if err := s.Add(t.Context(), events, store.Log{File: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := detect.Check(t.Context(), s, nil); err != nil {
		t.Fatal(err)
	}
	alerts, err := s.Alerts(t.Context(), 10)
	if err != nil || len(alerts) != 1 {
		t.Fatalf("alerts %v, %v", alerts, err)
	}
	r, ok, err := Run(t.Context(), s, alerts[0].ID)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	answers := map[string]string{}
	for _, c := range r.Checks {
		answers[c.Question] = c.Answer
	}
	if r.Playbook != Passwords || r.Verdict != "impacted" || r.Summary != "It got into an account." {
		t.Errorf("got %s %s %q", r.Playbook, r.Verdict, r.Summary)
	}
	for question, want := range map[string]string{
		"Did it sign in?": Yes, "Did it do anything else from there with an account it got into?": Yes,
		"Did one of your machines connect out to it?": Unknown, // nothing logs what machines connect to
		"Is it blocked now?":                          No,
	} {
		if answers[question] != want {
			t.Errorf("%s %s, want %s", question, answers[question], want)
		}
	}
	if len(r.Steps) != 3 || !strings.Contains(r.Steps[0].Text, "sam on shop.example") || r.Steps[1].Source != "203.0.113.9" {
		t.Errorf("steps %+v", r.Steps)
	}
	if _, ok, err := Run(t.Context(), s, 999); ok || err != nil {
		t.Error("an alert that is not there", ok, err)
	}
}
