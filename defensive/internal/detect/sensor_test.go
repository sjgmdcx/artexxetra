package detect

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All of this is made up.

func sensed(t *testing.T, events []event.Event, changed ...Rule) map[string]string {
	t.Helper()
	s := newStore(t)
	for _, r := range changed {
		if _, err := Save(t.Context(), s, r, practice, "test"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Add(t.Context(), events, store.Log{File: "x"}); err != nil {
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
		got[d.Rule] += d.Source + " " + strings.Join(d.Examples, "; ")
	}
	return got
}

func sense(at time.Duration, source, action, destination string, port int, object, note string) event.Event {
	return event.Event{Time: time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC).Add(at), Kind: event.KindSensor,
		Source: netip.MustParseAddr(source), Host: "network",
		Flow: &event.Flow{Action: action, Destination: destination, Port: port, Protocol: "tcp", Object: object, Note: note}}
}

func TestSensorTraffic(t *testing.T) {
	var events []event.Event
	for i := range 40 {
		name := fmt.Sprintf("%d.t.tunnel.example", i)
		events = append(events, sense(time.Duration(i)*time.Second, "10.0.0.5", event.Lookup, "10.0.0.53", 53, name, event.LongName))
	}
	for i := range 20 {
		// Every minute, give or take two seconds.
		events = append(events, sense(time.Duration(i*60+i%3)*time.Second, "10.0.0.6", event.Connection, "203.0.113.5", 443, "", ""))
	}
	events = append(events,
		sense(time.Hour, "10.0.0.7", event.Handshake, "203.0.113.6", 8443, "", "self-signed certificate"),
		sense(time.Hour, "10.0.0.8", event.Signature, "203.0.113.7", 4444, "", "LOCAL test signature"))
	got := sensed(t, events)
	for rule, want := range map[string]string{
		dnsTunnel:    "10.0.0.5 ",
		beacon:       "10.0.0.6 203.0.113.5 port 443 about every 1m",
		selfSigned:   "10.0.0.7 203.0.113.6 port 8443",
		sensorSigned: "10.0.0.8 LOCAL test signature: 203.0.113.7 port 4444",
	} {
		if !strings.HasPrefix(got[rule], want) {
			t.Errorf("%s: got %q", rule, got[rule])
		}
	}
	if len(got) != 4 {
		t.Errorf("got %v", got)
	}
}

func TestOrdinarySensorTraffic(t *testing.T) {
	var events []event.Event
	at := time.Duration(0)
	for i := range 40 {
		// Someone browsing, at uneven gaps.
		at += time.Duration(3+i*i%97) * time.Second
		events = append(events, sense(at, "10.0.0.6", event.Connection, "203.0.113.5", 443, "", ""))
		// Short names, and a monitor on the local network on a timer.
		events = append(events, sense(at, "10.0.0.5", event.Lookup, "10.0.0.53", 53, fmt.Sprintf("img%d.cdn.example", i), ""))
		events = append(events, sense(time.Duration(i)*time.Minute, "10.0.0.9", event.Connection, "10.0.0.5", 443, "", ""))
	}
	// A device on the local network with its own certificate.
	events = append(events, sense(time.Hour, "10.0.0.7", event.Handshake, "10.0.0.1", 443, "", "self-signed certificate"))
	if got := sensed(t, events); len(got) != 0 {
		t.Errorf("got %v", got)
	}
}

func TestAnExpectedDestinationIsLeftAlone(t *testing.T) {
	var events []event.Event
	for i := range 40 {
		events = append(events,
			sense(time.Duration(i)*time.Second, "10.0.0.5", event.Lookup, "10.0.0.53", 53, fmt.Sprintf("%d.av.example", i), event.LongName),
			sense(time.Duration(i)*time.Minute, "10.0.0.6", event.Connection, "203.0.113.5", 443, "", ""))
	}
	tunnel, _ := builtin(dnsTunnel)
	tunnel.Exempt = []string{"av.example"}
	calls, _ := builtin(beacon)
	calls.Exempt = []string{"203.0.113.0/24"}
	if got := sensed(t, events, tunnel, calls); len(got) != 0 {
		t.Errorf("got %v", got)
	}
}

func TestATouchOnAHoneypot(t *testing.T) {
	var events []event.Event
	for i, note := range []string{"connected", "tried to sign in as root", "ran id"} {
		events = append(events, sense(time.Duration(i)*time.Second, "192.0.2.9", event.Honeypot, "10.0.0.20", 2222, "", note))
	}
	events = append(events, sense(time.Hour, "10.0.0.7", event.Honeypot, "10.0.0.20", 2121, "", "connected"))
	got := sensed(t, events)
	if len(got) != 2 || got[honeyTouch] != "192.0.2.9 port 2222: connected; port 2222: tried to sign in as root; port 2222: ran id" ||
		got[honeyInside] != "10.0.0.7 port 2121: connected" {
		t.Errorf("got %v", got)
	}
}
