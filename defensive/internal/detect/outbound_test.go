package detect

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All of this is made up.
var hostStart = time.Now().Add(-20 * 24 * time.Hour).Truncate(time.Second)

func webAt(at time.Duration, source, path string) event.Event {
	return event.Event{Time: hostStart.Add(at), Kind: event.KindWeb, Source: netip.MustParseAddr(source), Host: "shop.example",
		Web: &event.Web{Method: "GET", Path: path, Status: 200}}
}

func did(at time.Duration, a event.Activity) event.Event {
	return event.Event{Time: hostStart.Add(at), Kind: event.KindHost, Host: "web1", Activity: &a}
}

func connect(program, address, name string) event.Activity {
	return event.Activity{Type: event.Connect, Program: program, Address: address, Name: name, Port: 443}
}

var shopSites = Sites{"web1": {"shop.example"}}

func checkEvents(t *testing.T, s *store.Store, events ...event.Event) []store.Detection {
	t.Helper()
	if err := s.Receive(t.Context(), events, "test", "test", 0); err != nil {
		t.Fatal(err)
	}
	for range 2 { // checking again changes nothing
		if err := Check(t.Context(), s, shopSites); err != nil {
			t.Fatal(err)
		}
	}
	found, err := s.Detections(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(found, func(d store.Detection) bool {
		_, ok := hostRules[d.Rule]
		return !ok
	})
}

func TestNewDestinationAfterAWebRequest(t *testing.T) {
	s := newStore(t)
	day := 24 * time.Hour
	usual := []event.Event{}
	// Ten days of a server talking to its database, its payment provider and
	// its cloud's metadata service, while people shop.
	for i := range 10 {
		at := time.Duration(i) * day
		usual = append(usual, webAt(at, "198.51.100.1", "/basket"),
			did(at+time.Second, connect("php-fpm", "10.0.0.5", "")),
			did(at+time.Second, connect("php-fpm", "192.0.2.10", "pay.example")),
			did(at+time.Second, connect("cloud-agent", "169.254.169.254", "")),
			did(at+time.Second, connect("php-fpm", "127.0.0.1", "")))
	}
	// Something new with no web request near it, such as an update.
	usual = append(usual, did(10*day+time.Hour, connect("apk", "192.0.2.20", "mirror.example")))
	if got := checkEvents(t, s, usual...); len(got) != 0 {
		t.Fatalf("normal traffic was flagged: %+v", got)
	}

	at := 11 * day
	got := checkEvents(t, s,
		webAt(at, "203.0.113.9", "/fetch"),
		did(at+time.Second, event.Activity{Type: event.DNS, Program: "php-fpm", Name: "x1.callback.example"}),
		did(at+2*time.Second, connect("php-fpm", "203.0.113.50", "x1.callback.example")),
		did(at+3*time.Second, connect("php-fpm", "169.254.169.254", "")))
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	for _, d := range got {
		if d.Source != "203.0.113.9" || d.Host != "shop.example" || len(d.Examples) != 1 || !strings.Contains(d.Examples[0], "/fetch") {
			t.Errorf("not tied to the request: %+v", d)
		}
	}
	// A flagged destination stays flagged, and allowing it stops that.
	later := checkEvents(t, s, webAt(at+day, "203.0.113.9", "/fetch"),
		did(at+day+time.Second, connect("php-fpm", "203.0.113.50", "x1.callback.example")))
	if len(later) != 3 {
		t.Fatalf("flagged destination: %+v", later)
	}
	rule, _ := builtin(newDestination)
	rule.Exempt = []string{"x1.callback.example"}
	if _, err := Save(t.Context(), s, rule, Traffic{}, "ours"); err != nil {
		t.Fatal(err)
	}
	after := checkEvents(t, s, webAt(at+2*day, "203.0.113.9", "/fetch"),
		did(at+2*day+time.Second, connect("php-fpm", "203.0.113.50", "x1.callback.example")))
	if len(after) != 3 {
		t.Fatalf("an allowed destination was flagged: %+v", after)
	}
}

func TestNewestEventsWaitForTheirWebLog(t *testing.T) {
	s := newStore(t)
	rule, _ := builtin(newDestination)
	rule.LearnDays = 0
	if _, err := Save(t.Context(), s, rule, Traffic{}, ""); err != nil {
		t.Fatal(err)
	}
	e := did(0, connect("php-fpm", "203.0.113.50", ""))
	e.Time = time.Now()
	checkEvents(t, s, e)
	if at, err := s.RuleProgress(t.Context(), newDestination); err != nil || at != 0 {
		t.Fatal("judged at once:", at, err)
	}
}
