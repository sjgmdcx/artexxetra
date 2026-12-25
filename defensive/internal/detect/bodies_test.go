package detect

import (
	"fmt"
	"testing"
	"time"
)

// All traffic here is constructed.

func TestBodyProbingIsDetected(t *testing.T) {
	var tr traffic
	for i := range 15 {
		tr.request(time.Duration(i)*time.Second, "192.0.2.1", "POST", "/api/users", "", []int{400, 422}[i%2])
	}
	if got := tr.by(t, bodyProbing); len(got) != 1 || got[0].Count < 12 {
		t.Errorf("got %+v", got)
	}
}

func TestRefusalsOfOrdinaryUseStayQuiet(t *testing.T) {
	var tr traffic
	for i := range 11 {
		at := time.Duration(i) * time.Second
		tr.request(at, "192.0.2.1", "POST", "/api/users", "", 422)
		// Refusals spread over many addresses, and reads.
		tr.request(at, "192.0.2.2", "POST", fmt.Sprintf("/api/form%d", i), "", 400)
		tr.request(at, "192.0.2.3", "GET", "/api/search", "", 400)
		tr.request(at+20*time.Second, "192.0.2.3", "GET", "/api/search", "", 400)
	}
	// One body sent again and again.
	for i := range 40 {
		tr.request(time.Duration(i)*time.Second, "192.0.2.4", "POST", "/api/sync", "", 400)
		tr.events[len(tr.events)-1].Web.ContentLength = "118"
	}
	if got := tr.by(t, bodyProbing); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}
