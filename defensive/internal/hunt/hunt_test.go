package hunt

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All of this is made up.

func open(t *testing.T, events ...event.Event) *store.Store {
	t.Helper()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Add(t.Context(), events, store.Log{File: "x"}); err != nil {
		t.Fatal(err)
	}
	return s
}

var now = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func request(at time.Time, source, path string, status int) event.Event {
	return event.Event{Time: at, Kind: event.KindWeb, Source: netip.MustParseAddr(source), Host: "shop.example",
		Web: &event.Web{Method: "GET", Path: path, Status: status, UserAgent: "made-up-scanner/1"}}
}

func host(at time.Time, kind, name, address string) event.Event {
	return event.Event{Time: at, Kind: event.KindHost, Host: "web1",
		Activity: &event.Activity{Type: kind, Program: "/tmp/x", Name: name, Address: address, Port: 443}}
}

func TestParse(t *testing.T) {
	found, refused := Parse("203.0.113.9\n198.51.100.0/24\nBad.Example.\n/shell.jsp\nagent: Made-Up-Scanner\n# note\n\n10.0.0.0/8\nhello\n/a\n")
	if len(found) != 5 || len(refused) != 3 {
		t.Fatalf("found %v, refused %v", found, refused)
	}
	if found[2].Value != "bad.example" || found[4].Value != "made-up-scanner" {
		t.Errorf("found %v", found)
	}
}

func TestVerdicts(t *testing.T) {
	from, to := now.Add(-12*time.Hour), now.Add(time.Hour)
	everything := []event.Event{
		request(now, "203.0.113.9", "/shell.jsp", 404),
		host(now, event.DNS, "c2.bad.example", ""),
		host(now, event.Connect, "", "192.0.2.50"),
	}
	for _, c := range []struct {
		name, look, verdict string
		events              []event.Event
	}{
		{"asked and refused", "203.0.113.9", Suspected, everything},
		{"looked up only", "bad.example", Suspected, everything},
		{"a machine connected out", "192.0.2.50", Impacted, everything},
		{"not there, and the logs would show it", "198.51.100.200\ngood.example\n/nothing.php", NoSign, everything},
		{"no log of outgoing connections", "198.51.100.200", TooLittle, everything[:1]},
		{"no log of lookups", "good.example", TooLittle, everything[:1]},
		{"nothing stored at all", "/nothing.php", TooLittle, nil},
	} {
		indicators, _ := Parse(c.look)
		got, err := Run(t.Context(), open(t, c.events...), indicators, from, to, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got.Verdict != c.verdict {
			t.Errorf("%s: %s, want %s (%v)", c.name, got.Verdict, c.verdict, got.Gaps)
		}
	}
}

func TestSaysWhichDaysAreMissing(t *testing.T) {
	s := open(t, request(now.AddDate(0, 0, -6), "192.0.2.1", "/", 200), request(now.AddDate(0, 0, -3), "192.0.2.1", "/", 200))
	indicators, _ := Parse("/nothing.php")
	got, err := Run(t.Context(), s, indicators, now.AddDate(0, 0, -30), now, nil)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(got.Gaps, " ")
	for _, want := range []string{"only start on 14 December", "stop on 17 December", "nothing on 2 of 4 days"} {
		if !strings.Contains(all, want) {
			t.Errorf("gaps %q lack %q", all, want)
		}
	}
}

func TestMarksAndFeedDates(t *testing.T) {
	s := open(t,
		request(now, "203.0.113.9", "/upload/artx_s5.php", 200),
		request(now, "203.0.113.7", "/", 200),
	)
	indicators := []Indicator{{Kind: Mark}, {Kind: Address, Value: "203.0.113.7/32", Feed: "a feed", From: now.Add(time.Hour), Until: now.Add(2 * time.Hour)}}
	got, err := Run(t.Context(), s, indicators, now.Add(-time.Hour), now.Add(time.Minute), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != Impacted || len(got.Hits) != 2 || got.Hits[0].Value != "file artx_s5.php" || got.Hits[1].Why != "seen outside the dates the feed gives" {
		t.Errorf("got %s %+v", got.Verdict, got.Hits)
	}
}
