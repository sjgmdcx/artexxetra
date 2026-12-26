package detect

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/intel"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All of this is made up.

func TestListedIndicatorsAreFoundWhileTheyApply(t *testing.T) {
	now := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	indicator := func(id, kind, value string, port int, until time.Time) intel.Indicator {
		return intel.Indicator{ID: id, Kind: kind, Value: value, Port: port, Name: "made up", Modified: now,
			From: now.Add(-24 * time.Hour), Until: until}
	}
	later := now.Add(24 * time.Hour)
	feed := intel.Feed{Indicators: []intel.Indicator{
		indicator("indicator--1", intel.Address, "203.0.113.0/28", 0, later),
		indicator("indicator--2", intel.Domain, "bad.example", 0, later),
		indicator("indicator--3", intel.Address, "198.51.100.1/32", 0, now.Add(-time.Minute)), // expired
		indicator("indicator--4", intel.Address, "198.51.100.2/32", 443, later),
	}}
	web := func(source string) event.Event {
		return event.Event{Time: now, Kind: event.KindWeb, Source: netip.MustParseAddr(source), Host: "shop.example",
			Web: &event.Web{Method: "GET", Path: "/", Status: 200}}
	}
	out := func(source, destination string, port int, object string) event.Event {
		return event.Event{Time: now, Kind: event.KindSensor, Source: netip.MustParseAddr(source), Host: "network",
			Flow: &event.Flow{Action: event.Lookup, Destination: destination, Port: port, Object: object}}
	}
	events := []event.Event{
		web("203.0.113.4"),
		web("198.51.100.1"), // listed once, but expired
		web("203.0.113.99"), // not listed
		out("10.0.0.5", "10.0.0.53", 53, "c2.bad.example"),
		out("10.0.0.6", "10.0.0.53", 53, "notbad.example"),
		out("10.0.0.7", "198.51.100.2", 80, ""), // listed on another port
		{Time: now, Kind: event.KindHost, Host: "web1", Activity: &event.Activity{Type: event.Connect, Program: "/tmp/x", Address: "198.51.100.2", Port: 443}},
	}
	s := newStore(t)
	if err := s.Add(t.Context(), events, store.Log{File: "x"}); err != nil {
		t.Fatal(err)
	}
	// Events wait until there is something to match them against.
	if err := Check(t.Context(), s, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveIndicators(t.Context(), "test", feed, now.Add(-intel.Lifetime)); err != nil {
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
	got := map[string]bool{}
	for _, d := range found {
		if strings.HasPrefix(d.Rule, "intel-") {
			got[d.Rule+" "+d.Source] = true
		}
	}
	for _, want := range []string{listedSource + " 203.0.113.4", listedDestination + " 10.0.0.5", listedDestination + " machine web1"} {
		if !got[want] {
			t.Errorf("missed %s", want)
		}
	}
	if len(got) != 3 {
		t.Errorf("got %v", got)
	}
}
