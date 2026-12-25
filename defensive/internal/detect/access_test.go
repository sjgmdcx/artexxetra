package detect

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All traffic here is constructed.

func (tr *traffic) use(at time.Duration, source, user, object, result string) {
	tr.signIn(at, source, user, result)
	a := tr.events[len(tr.events)-1].App
	a.Action, a.Object = "read", object
}

func TestAccessControlAbuseIsDetected(t *testing.T) {
	var tr traffic
	for i := range 6 {
		tr.use(time.Duration(i)*time.Second, "192.0.2.1", "mallory", fmt.Sprintf("order/%d", i), "denied")
	}
	if got := tr.by(t, refusedRecords); len(got) != 1 || got[0].Source != "account mallory" {
		t.Errorf("refused: got %+v", got)
	}

	tr = traffic{}
	for i := range 20 {
		tr.use(time.Duration(i)*time.Second, "192.0.2.1", "mallory", fmt.Sprintf("order/%d", 100+i), "success")
	}
	if got := tr.by(t, walkingRecords); len(got) != 1 || got[0].Count != 20 || len(got[0].Found) == 0 {
		t.Errorf("walking: got %+v", got)
	}

	// One person's records, then the same requests under another account.
	tr = traffic{}
	for i := range 6 {
		tr.use(time.Duration(i)*time.Minute, "192.0.2.2", "alice", fmt.Sprintf("order/%d", i*7), "success")
	}
	for i := range 6 {
		tr.use(time.Hour+time.Duration(i)*time.Second, "192.0.2.1", "mallory", fmt.Sprintf("order/%d", i*7), "success")
	}
	got := tr.by(t, othersRecords)
	if len(got) != 1 || got[0].Source != "account mallory" || got[0].Count != 6 || !slices.Equal(got[0].Addresses, []string{"192.0.2.1"}) {
		t.Errorf("others: got %+v", got)
	}
}

func TestOrdinaryRecordUseStaysQuiet(t *testing.T) {
	var tr traffic
	for person := range 50 {
		user := fmt.Sprintf("person%d", person)
		for i := range 20 {
			at := time.Duration(person*100+i) * time.Second
			// Their own records, numbered as they were made across the site,
			// and things that everyone reads.
			tr.use(at, "192.0.2.1", user, fmt.Sprintf("order/%d", person+i*50), "success")
			tr.use(at, "192.0.2.1", user, fmt.Sprintf("product/%d", i), "success")
		}
		tr.use(time.Duration(person)*time.Second, "192.0.2.1", user, "admin/panel", "denied")
	}
	if got := tr.detections(t); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

func TestSupportAccountsCanBeExempt(t *testing.T) {
	var tr traffic
	for i := range 20 {
		tr.use(time.Duration(i)*time.Second, "192.0.2.1", "alice", fmt.Sprintf("order/%d", i), "success")
		tr.use(time.Hour+time.Duration(i)*time.Second, "192.0.2.2", "support", fmt.Sprintf("order/%d", i), "success")
	}
	for _, r := range accessRules() {
		if r.ID == refusedRecords {
			continue
		}
		r.Exempt = []string{"support", "alice"}
		events := make([]store.Record, len(tr.events))
		for i, e := range tr.events {
			events[i] = store.Record{ID: int64(i + 1), Time: e.Time, Kind: "app", Source: e.Source, Host: e.Host, User: e.User, Object: e.App.Object, Result: e.App.Result}
		}
		slices.SortStableFunc(events, func(a, b store.Record) int { return a.Time.Compare(b.Time) })
		if found, _ := r.run(events); len(found) != 0 {
			t.Errorf("%s: got %+v", r.ID, found)
		}
	}
}
