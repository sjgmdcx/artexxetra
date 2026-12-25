package detect

import (
	"slices"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All traffic here is made up.

var practice = Traffic{Practice: true}

func spray() Rule {
	return Rule{Name: "Password spraying", Kind: KindCount, Enabled: true, Severity: "high", Technique: "T1110.003", Next: "Block the source.",
		Match: Match{Log: "app", Action: "sign-in", Result: "failure"}, Per: "source", Count: "accounts", Window: 600, Threshold: 10}
}

func TestPathGuessingOnPracticeTraffic(t *testing.T) {
	out, err := Try(t.Context(), newStore(t), PathGuessing(), practice)
	if err != nil {
		t.Fatal(err)
	}
	if out.Attacks != 2 || out.Caught != 2 || out.FalseAlarms != 0 || out.Normal == 0 {
		t.Errorf("got %+v", out)
	}
}

func TestMovingTheLimitShowsBothSides(t *testing.T) {
	out, err := Try(t.Context(), newStore(t), spray(), practice)
	if err != nil {
		t.Fatal(err)
	}
	if out.Caught != 1 || out.FalseAlarms != 0 {
		t.Errorf("at 10: %+v", out)
	}
	at := func(threshold int) Point {
		return out.Points[slices.IndexFunc(out.Points, func(p Point) bool { return p.Threshold == threshold })]
	}
	// The office that shares an address has a few accounts that fail to sign in.
	if at(2).FalseAlarms == 0 || at(50).Caught != 0 {
		t.Errorf("got points %+v", out.Points)
	}
}

func TestSavedRulesHaveTestsAndHistory(t *testing.T) {
	s := newStore(t)
	id, err := Save(t.Context(), s, spray(), practice, "first")
	if err != nil {
		t.Fatal(err)
	}
	current := func() Saved {
		t.Helper()
		all, err := Catalog(t.Context(), s)
		if err != nil {
			t.Fatal(err)
		}
		return all[slices.IndexFunc(all, func(r Saved) bool { return r.ID == id })]
	}
	first := current()
	if id != "password-spraying" || first.Version != 1 || !first.tests.Pass(first.Rule) {
		t.Fatalf("got %+v", first)
	}
	for _, e := range slices.Concat(first.tests.Attack, first.tests.Normal) {
		if e.Source.As4()[0] != 10 || e.Host != "site-1" {
			t.Fatalf("a test kept who or where: %+v", e)
		}
	}

	changed := first.Rule
	changed.Threshold = 20
	if _, err := Save(t.Context(), s, changed, practice, ""); err != nil {
		t.Fatal(err)
	}
	if err := Restore(t.Context(), s, id, 1); err != nil {
		t.Fatal(err)
	}
	if got := current(); got.Version != 3 || got.Threshold != 10 || len(got.Versions) != 3 {
		t.Errorf("got %+v", got)
	}
}

func TestRuleThatCatchesNothingIsNotSaved(t *testing.T) {
	s := newStore(t)
	r := spray()
	r.Threshold = 1000
	if _, err := Save(t.Context(), s, r, practice, ""); err == nil {
		t.Error("saved without an attack test")
	}
	// With no events of our own there is nothing to make either test from.
	if _, err := Save(t.Context(), s, spray(), Traffic{}, ""); err == nil {
		t.Error("saved without any traffic")
	}
}

func TestBuiltInRuleCanBeTunedAndRestored(t *testing.T) {
	s := newStore(t)
	r := PathGuessing()
	r.Threshold, r.Enabled = 30, true
	if _, err := Save(t.Context(), s, r, practice, ""); err != nil {
		t.Fatal(err)
	}
	if err := Restore(t.Context(), s, pathGuessing, 0); err != nil {
		t.Fatal(err)
	}
	rules, err := Rules(t.Context(), s)
	if err != nil || len(rules) != len(builtins()) || rules[0].Threshold != shortGuesses {
		t.Errorf("got %+v, %v", rules, err)
	}
}

func TestSavedRuleDetects(t *testing.T) {
	for _, per := range []string{"source", "account"} {
		s := newStore(t)
		r := spray()
		if per == "account" {
			r.Name, r.Per, r.Count = "Password guessing", "account", "events"
		}
		if _, err := Save(t.Context(), s, r, practice, ""); err != nil {
			t.Fatal(err)
		}
		var events []event.Event
		for i := range 25 {
			user := "sam"
			if per == "source" {
				user = string(rune('a' + i))
			}
			e := (&traffic{})
			e.add(time.Duration(i)*time.Second, "192.0.2.5", "/login", 401, "")
			events = append(events, e.events[0], event.Event{Time: e.events[0].Time, Kind: event.KindApp, Source: e.events[0].Source, Host: "shop", User: user,
				App: &event.App{Action: "sign-in", Result: event.Failure}})
		}
		// In batches, so that one attack must still be one detection.
		for batch := range slices.Chunk(events, 7) {
			if err := s.Add(t.Context(), batch, store.Log{File: "x"}); err != nil {
				t.Fatal(err)
			}
			if err := Check(t.Context(), s, nil); err != nil {
				t.Fatal(err)
			}
		}
		all, err := s.Detections(t.Context(), 10)
		if err != nil {
			t.Fatal(err)
		}
		// Built-in rules may notice the same traffic.
		found := slices.DeleteFunc(all, func(d store.Detection) bool { _, ok := builtin(d.Rule); return ok })
		if len(found) != 1 || found[0].Count < 25 {
			t.Errorf("per %s: got %+v", per, found)
		}
		if per == "account" && (found[0].Source != "account sam" || !slices.Equal(found[0].Addresses, []string{"192.0.2.5"})) {
			t.Errorf("got %+v", found[0])
		}
	}
}
