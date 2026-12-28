package detect

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/intel"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All of this is made up.

func TestNewIntelligenceSearchesWhatWasAlreadyJudged(t *testing.T) {
	now := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	indicator := func(id, value string, from time.Time) intel.Indicator {
		return intel.Indicator{ID: id, Kind: intel.Address, Value: value, Name: "made up", Modified: now, From: from, Until: now.Add(24 * time.Hour)}
	}
	web := func(at time.Time, source string) event.Event {
		return event.Event{Time: at, Kind: event.KindWeb, Source: netip.MustParseAddr(source), Host: "shop.example",
			Web: &event.Web{Method: "GET", Path: "/", Status: 200}}
	}
	s := newStore(t)
	check := func() {
		t.Helper()
		if err := Check(t.Context(), s, nil); err != nil {
			t.Fatal(err)
		}
	}
	save := func(i intel.Indicator) {
		t.Helper()
		if err := s.SaveIndicators(t.Context(), "test", intel.Feed{Indicators: []intel.Indicator{i}}, now.Add(-intel.Lifetime)); err != nil {
			t.Fatal(err)
		}
		check()
		check()
	}
	past := func() map[string]int {
		t.Helper()
		found, err := s.Detections(t.Context(), 100)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]int{}
		for _, d := range found {
			if d.Rule == listedPast {
				got[d.Source] += d.Requests
			}
		}
		return got
	}
	add := func(events ...event.Event) {
		t.Helper()
		if err := s.Add(t.Context(), events, store.Log{File: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	// A first feed is judged by the other rules, so only what predates its
	// dates is the past rule's to raise.
	add(web(now, "203.0.113.1"), web(now.Add(-48*time.Hour), "203.0.113.1"))
	save(indicator("indicator--1", "203.0.113.1/32", now.Add(-time.Hour)))
	if got := past(); len(got) != 1 || got["203.0.113.1"] != 1 {
		t.Errorf("after the first feed: %v", got)
	}
	// A later indicator: its events have all been judged without it.
	add(web(now, "203.0.113.2"))
	check()
	save(indicator("indicator--2", "203.0.113.2/32", now.Add(-time.Hour)))
	if got := past(); got["203.0.113.2"] != 1 || got["203.0.113.1"] != 1 {
		t.Errorf("after the second: %v", got)
	}
}
