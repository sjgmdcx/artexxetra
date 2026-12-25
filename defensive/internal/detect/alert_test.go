package detect

import (
	"slices"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All traffic here is made up.

func TestAlerts(t *testing.T) {
	s := newStore(t)
	denied := Rule{Name: "Refused pages", Kind: KindCount, Enabled: true, Severity: "high", Technique: "", Next: "Block the source.",
		Match: Match{Log: "web", Statuses: []int{403}}, Per: "source", Count: "events", Window: 600, Threshold: 5}
	// Practice traffic has no refused pages, so the rule is stored without going through Save.
	denied.ID = "refused-pages"
	if err := store1(t.Context(), s, denied, Tests{}, ""); err != nil {
		t.Fatal(err)
	}
	add := func(tr *traffic) {
		t.Helper()
		if err := s.Add(t.Context(), tr.events, store.Log{File: "x"}); err != nil {
			t.Fatal(err)
		}
		if err := Check(t.Context(), s, nil); err != nil {
			t.Fatal(err)
		}
	}
	alerts := func() []store.Alert {
		t.Helper()
		found, err := s.Alerts(t.Context(), 10)
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	refused := func(from time.Duration, source string) *traffic {
		tr := &traffic{}
		for i := range 8 {
			tr.add(from+time.Duration(i)*time.Second, source, "/admin", 403, "")
		}
		return tr
	}

	// One source sets off two rules, and another sets off one.
	first := &traffic{}
	first.guess(0, "192.0.2.1", 30, time.Second)
	first.events = append(first.events, refused(time.Minute, "192.0.2.1").events...)
	add(first)
	add(refused(time.Minute, "192.0.2.2"))
	got := alerts()
	if len(got) != 2 || len(got[0].Evidence)+len(got[1].Evidence) != 3 || got[0].Severity != slices.Index(Severities, "high") {
		t.Fatalf("got %+v", got)
	}
	i := slices.IndexFunc(got, func(a store.Alert) bool { return a.Source == "192.0.2.1" })
	id := got[i].ID

	// More of the same joins the open alert.
	add(refused(5*time.Minute, "192.0.2.1"))
	if got = alerts(); len(got) != 2 {
		t.Fatalf("got %+v", got)
	}

	// Once closed it stays closed, until there is new activity.
	if ok, err := s.CloseAlert(t.Context(), id, "our own scanner"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := Check(t.Context(), s, nil); err != nil {
		t.Fatal(err)
	}
	if got = alerts(); len(got) != 2 || got[1].ID != id || got[1].Reason != "our own scanner" {
		t.Fatalf("got %+v", got)
	}
	add(refused(10*time.Minute, "192.0.2.1"))
	if got = alerts(); len(got) != 3 || got[2].ID != id || got[2].Closed == nil {
		t.Fatalf("got %+v", got)
	}

	if ok, err := s.ReopenAlert(t.Context(), id); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if got = alerts(); got[0].Closed != nil || got[1].Closed != nil || got[2].Closed != nil {
		t.Errorf("got %+v", got)
	}

	// Hours later is a new alert, even from the same source.
	add(refused(5*time.Hour, "192.0.2.2"))
	if got = alerts(); len(got) != 4 {
		t.Errorf("got %d alerts", len(got))
	}
}
