package detect

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// All traffic here is constructed.

func TestPasswordAttacksAreDetected(t *testing.T) {
	// rules returns which rules fired, in order of name.
	rules := func(tr *traffic) []string {
		var ids []string
		for _, d := range tr.detections(t) {
			ids = append(ids, d.Rule)
		}
		slices.Sort(ids)
		return ids
	}
	tests := map[string]struct {
		traffic func(*traffic)
		want    []string
	}{
		"one account guessed until it gives": {func(tr *traffic) {
			for i := range 30 {
				tr.signIn(time.Duration(i)*time.Second, "192.0.2.1", "sam", event.Failure)
			}
			tr.signIn(time.Minute, "192.0.2.1", "sam", event.Success)
		}, []string{passwordGuessing, accountBreached}},
		"reused passwords, one of which works": {func(tr *traffic) {
			for i := range 20 {
				tr.signIn(time.Duration(i)*time.Second, "192.0.2.1", fmt.Sprintf("person%d", i), event.Failure)
			}
			tr.signIn(time.Minute, "192.0.2.1", "unlucky", event.Success)
		}, []string{passwordSpray, sprayBreached}},
		"default names": {func(tr *traffic) {
			for i, user := range []string{"admin", "Root", "test@shop.example"} {
				tr.signIn(time.Duration(i)*time.Second, "192.0.2.1", user, event.Failure)
			}
		}, []string{defaultAccounts}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var tr traffic
			tc.traffic(&tr)
			slices.Sort(tc.want)
			if got := rules(&tr); !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestOrdinarySignInsStayQuiet(t *testing.T) {
	var tr traffic
	// One person who mistypes four times, then an office of 200 behind one
	// address, where every third person mistypes.
	for i := range 4 {
		tr.signIn(time.Duration(i)*time.Second, "192.0.2.1", "sam", event.Failure)
	}
	tr.signIn(time.Minute, "192.0.2.1", "sam", event.Success)
	for i := range 200 {
		at, user := time.Duration(i)*5*time.Second, fmt.Sprintf("person%d", i)
		if i%3 == 0 {
			tr.signIn(at, "192.0.2.2", user, event.Failure)
		}
		tr.signIn(at+2*time.Second, "192.0.2.2", user, event.Success)
	}
	if got := tr.detections(t); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}
