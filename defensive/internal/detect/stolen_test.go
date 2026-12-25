package detect

import (
	"fmt"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// All traffic here is made up.

const day = 24 * time.Hour

// settled is a service account that always signs in from one place.
func settled(tr *traffic) {
	for i := range 6 {
		tr.signIn(time.Duration(i)*time.Hour, "192.0.2.10", "svc-deploy", event.Success)
	}
}

func TestStolenCredentialIsDetected(t *testing.T) {
	var tr traffic
	settled(&tr)
	tr.add(day, "192.0.2.66", "/app/.env", 200, "")
	// The service account, from somewhere it has never been.
	tr.signIn(2*day, "192.0.2.99", "svc-deploy", event.Success)
	// Any account, from the address that took the file.
	tr.signIn(day+time.Hour, "192.0.2.66", "newcomer", event.Success)
	got := tr.by(t, stolenCredential)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	for _, d := range got {
		if len(d.Examples) != 1 || d.Examples[0] != "shop /app/.env, taken by 192.0.2.66" || len(d.Found) != 1 {
			t.Errorf("%+v", d)
		}
	}
}

func TestNormalChangesOfPlaceStayQuiet(t *testing.T) {
	var tr traffic
	settled(&tr)
	// A person who moves about.
	for i := range 8 {
		tr.signIn(time.Duration(i)*time.Hour, fmt.Sprintf("198.51.100.%d", i), "sam", event.Success)
	}
	// Refused, and ordinary files.
	tr.add(day, "192.0.2.66", "/.env", 404, "")
	tr.add(day, "192.0.2.66", "/site.css", 200, "")
	tr.signIn(day+time.Hour, "192.0.2.99", "svc-deploy", event.Success)
	// After a real exposure: the person moves again, and the service stays put.
	tr.add(2*day, "192.0.2.66", "/.env", 200, "")
	tr.signIn(2*day+time.Hour, "198.51.100.200", "sam", event.Success)
	tr.signIn(2*day+time.Hour, "192.0.2.10", "svc-deploy", event.Success)
	// Long after.
	tr.signIn(12*day, "192.0.2.98", "svc-deploy", event.Success)
	if got := tr.by(t, stolenCredential); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}
