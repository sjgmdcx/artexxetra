package detect

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// All traffic here is made up.

func (tr *traffic) flow(at time.Duration, source, destination string, port int) {
	tr.events = append(tr.events, event.Event{Time: start.Add(at), Kind: event.KindNet, Source: netip.MustParseAddr(source), Host: "network",
		Flow: &event.Flow{Destination: destination, Port: port, Protocol: "tcp"}})
}

func TestScansAreDetected(t *testing.T) {
	var tr traffic
	for i := range 25 {
		tr.flow(time.Duration(i)*time.Second, "192.0.2.1", "192.0.2.100", i+1)
		tr.flow(time.Duration(i)*time.Second, "192.0.2.2", fmt.Sprintf("192.0.2.%d", i+101), 22)
	}
	var got []string
	for _, d := range tr.detections(t) {
		got = append(got, d.Rule+" "+d.Source)
		if len(d.Examples) == 0 {
			t.Errorf("no examples: %+v", d)
		}
	}
	slices.Sort(got)
	if want := []string{"machine-sweep 192.0.2.2", "port-scan 192.0.2.1"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestBusyOrdinaryTrafficStaysQuiet(t *testing.T) {
	var tr traffic
	for i := range 500 {
		tr.flow(time.Duration(i)*time.Second, "192.0.2.1", "192.0.2.100", 443)
		tr.flow(time.Duration(i)*time.Second, "192.0.2.3", fmt.Sprintf("192.0.2.%d", 100+i%5), []int{22, 80, 443}[i%3])
	}
	if got := tr.detections(t); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestApprovedScannerIsLeftOut(t *testing.T) {
	r, _ := builtin(portScan)
	r.Exempt = []string{"198.51.100.0/24"}
	s := newStore(t)
	p := &practiceSet{}
	normalFlows(p)
	for i := range 60 {
		p.flow(false, time.Duration(i)*time.Second, "198.51.100.77", "192.0.2.5", i+20)
		p.flow(true, time.Duration(i)*time.Second, "203.0.113.80", "192.0.2.5", i+20)
	}
	tests, err := testsFrom(r, p.events, p.attack)
	if err != nil || !tests.Pass(r) {
		t.Fatal(err)
	}
	if _, err := Save(t.Context(), s, r, practice, ""); err != nil {
		t.Fatal(err)
	}
}
