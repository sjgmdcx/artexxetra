package detect

import (
	"fmt"
	"testing"
	"time"
)

// All traffic here is constructed.

func TestAccountReplayIsDetected(t *testing.T) {
	var tr traffic
	for i := range 4 {
		at, object := time.Duration(i)*time.Second*5, fmt.Sprintf("order/%d", i)
		tr.use(at, "192.0.2.1", "alice", object, "success")
		tr.use(at+time.Second, "192.0.2.1", "", object, "denied")
		tr.use(at+2*time.Second, "192.0.2.1", "bob", object, "success")
	}
	got := tr.by(t, replayedAccess)
	if len(got) != 1 || got[0].Count != 4 || len(got[0].Found) == 0 {
		t.Errorf("got %+v", got)
	}
}

func TestSharedAddressesStayQuiet(t *testing.T) {
	var tr traffic
	for i := range 50 {
		at, object := time.Duration(i)*time.Second*5, fmt.Sprintf("doc/%d", i)
		// Colleagues who may both read a document.
		tr.use(at, "192.0.2.1", "ann", object, "success")
		tr.use(at+time.Second, "192.0.2.1", "ben", object, "success")
		// One person who is refused their own things.
		tr.use(at, "192.0.2.2", "cat", fmt.Sprintf("admin/%d", i%2), "denied")
	}
	if got := tr.by(t, replayedAccess); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}
