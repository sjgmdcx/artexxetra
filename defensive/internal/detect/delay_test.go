package detect

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// All traffic here is constructed.

// timed adds a web request with the time the server took to answer.
func (tr *traffic) timed(at time.Duration, source, path, query string, status int, elapsedMs int64) {
	tr.events = append(tr.events, event.Event{Time: start.Add(at.Truncate(time.Second)), Kind: event.KindWeb, Source: netip.MustParseAddr(source),
		Host: "shop", Web: &event.Web{Method: "GET", Path: path, Query: query, Status: status, Elapsed: elapsedMs}})
}

func TestDoublingDelaysAreDetected(t *testing.T) {
	var tr traffic
	// A fast normal answer, then waits of about 1, 2 and 4 seconds, each answer
	// fast in between.
	for i, ms := range []int64{90, 1100, 95, 2200, 92, 4300} {
		q := "id=7"
		if ms > delaySlowMs {
			q = fmt.Sprintf("id=7%%20AND%%20SLEEP(%d)", ms/1000)
		}
		tr.timed(time.Duration(i)*20*time.Second, "192.0.2.1", "/product", q, 200, ms)
	}
	if got := tr.by(t, delayProbing); len(got) != 1 || got[0].Count < 3 {
		t.Errorf("got %+v", got)
	}
}

func TestSlowPagesStayQuiet(t *testing.T) {
	var tr traffic
	// Reports that are sometimes slow, but never twice as slow after a fast answer.
	for i, ms := range []int64{120, 950, 1100, 110, 1500, 130, 1000, 1200, 2000} {
		tr.timed(time.Duration(i)*time.Minute, "192.0.2.1", "/report", "from=2026-01", 200, ms)
	}
	// Requests with no response time are not judged.
	for i := range 6 {
		tr.request(time.Duration(i)*time.Second, "192.0.2.2", "GET", "/product", "id=7", 200)
	}
	if got := tr.by(t, delayProbing); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}
