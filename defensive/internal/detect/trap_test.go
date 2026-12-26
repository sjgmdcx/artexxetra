package detect

import (
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All of this is made up.

func TestUsingAFirewallDecoyRaisesAnAlert(t *testing.T) {
	var tr traffic
	for i, trap := range []string{"page", "login", ""} {
		source := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}[i]
		tr.add(time.Duration(i)*time.Second, source, "/backup/settings.old", 200, "")
		tr.events[i].Web.Trap = trap
	}
	s := newStore(t)
	if err := s.Add(t.Context(), tr.events, store.Log{File: "x"}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := Check(t.Context(), s, nil); err != nil {
			t.Fatal(err)
		}
	}
	found, err := s.Detections(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range found {
		got[d.Rule] += d.Source
	}
	if len(found) != 2 || got[trapPage] != "192.0.2.1" || got[trapLogin] != "192.0.2.2" {
		t.Errorf("got %+v", found)
	}
}
