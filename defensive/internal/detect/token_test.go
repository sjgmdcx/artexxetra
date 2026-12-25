package detect

import (
	"slices"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// All traffic here is made up.

func (tr *traffic) token(at time.Duration, source, result, reason, algorithm, key string) {
	tr.signIn(at, source, "sam", result)
	a := tr.events[len(tr.events)-1].App
	a.Action, a.Reason, a.Algorithm, a.KeyID = "token", reason, algorithm, key
}

func TestForgedAndAlteredTokens(t *testing.T) {
	var tr traffic
	tr.token(0, "192.0.2.1", event.Success, "", "None", "")
	tr.token(0, "192.0.2.2", event.Failure, "no such key", "HS256", "x' UNION SELECT 'k")
	for i := range 6 {
		tr.token(time.Duration(i)*time.Second, "192.0.2.3", event.Failure, "signature is invalid", "HS256", "main")
	}
	var got []string
	for _, d := range tr.detections(t) {
		got = append(got, d.Rule+" "+d.Source)
		if d.Source == "192.0.2.1" && !slices.Equal(d.Found, []string{"sam"}) {
			t.Errorf("an accepted token was not reported: %+v", d)
		}
	}
	slices.Sort(got)
	want := []string{"forged-token 192.0.2.1", "forged-token 192.0.2.2", "tampered-token 192.0.2.3"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestExpiredAndStrayTokensStayQuiet(t *testing.T) {
	var tr traffic
	for i := range 100 {
		tr.token(time.Duration(i)*time.Second, "192.0.2.1", event.Failure, "signature expired", "RS256", "2026-01")
	}
	for i := range 4 {
		tr.token(time.Duration(i)*time.Second, "192.0.2.2", event.Failure, "unknown key", "RS256", "2025-12")
	}
	if got := tr.detections(t); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}
