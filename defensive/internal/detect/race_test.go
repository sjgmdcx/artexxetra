package detect

import (
	"slices"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// All traffic here is made up.

func (tr *traffic) post(at time.Duration, source, path string, status int, length, encoding string) {
	tr.request(0, source, "POST", path, "", status)
	e := &tr.events[len(tr.events)-1]
	e.Time, e.Web.ContentLength, e.Web.TransferEncoding = start.Add(at), length, encoding
}

func TestRacesAndSmuggling(t *testing.T) {
	var tr traffic
	for i := range 8 {
		tr.post(time.Duration(i)*30*time.Millisecond, "192.0.2.1", "/coupon", 200, "10", "")
	}
	tr.post(time.Hour, "192.0.2.2", "/", 200, "4, 6", "")
	tr.post(time.Hour, "192.0.2.3", "/", 200, "4", "chunked")
	tr.post(time.Hour, "192.0.2.4", "/", 200, "", "chunked, identity")
	var got []string
	for _, d := range tr.detections(t) {
		got = append(got, d.Rule+" "+d.Source)
	}
	slices.Sort(got)
	want := []string{"race 192.0.2.1", "request-smuggling 192.0.2.2", "request-smuggling 192.0.2.3", "request-smuggling 192.0.2.4"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestDoubleClicksRetriesAndBeaconsStayQuiet(t *testing.T) {
	var tr traffic
	tr.events = []event.Event{}
	for i := range 2 {
		tr.post(time.Duration(i)*100*time.Millisecond, "192.0.2.1", "/coupon", 200, "10", "")
	}
	for i := range 6 {
		tr.post(time.Duration(i)*50*time.Millisecond, "192.0.2.2", "/pay", 500, "10", "")
		// Different actions at once, as one page's scripts send.
		tr.post(time.Duration(i)*50*time.Millisecond, "192.0.2.3", "/part/"+string(rune('a'+i)), 200, "", "chunked")
	}
	if got := tr.detections(t); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}
