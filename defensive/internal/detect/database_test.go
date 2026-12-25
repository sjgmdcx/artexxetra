package detect

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// All of this is made up.

func (tr *traffic) query(at time.Duration, source, user, action string, rows int64, note string) {
	e := event.Event{Time: start.Add(at), Kind: event.KindDB, Host: "db1", User: user,
		DB: &event.DB{Action: action, Class: "read", Object: "public.customers", Rows: rows, Note: note}}
	if source != "" {
		e.Source = netip.MustParseAddr(source)
	}
	tr.events = append(tr.events, e)
}

// databaseDays is ten days of an application, a nightly backup over the local
// socket and a report.
func databaseDays() *traffic {
	var tr traffic
	for d := range 10 {
		at := time.Duration(d) * 24 * time.Hour
		tr.query(at, "", "backup", "COPY", 4_000_000, "")
		tr.query(at+time.Minute, "", "backup", "COPY", 1_000_000, "")
		for i := range 50 {
			tr.query(at+time.Hour+time.Duration(i)*time.Second, "192.0.2.1", "shop", "SELECT", 20, "")
		}
		tr.query(at+2*time.Hour, "192.0.2.2", "report", "SELECT", 300_000, "")
	}
	return &tr
}

func TestBulkTheftAndARansomNoteAreDetected(t *testing.T) {
	tr := databaseDays()
	at := 10*24*time.Hour + 3*time.Hour
	for i := range 19 {
		tr.query(at+time.Duration(i)*25*time.Second, "192.0.2.1", "shop", "SELECT", 1_000_000, "")
	}
	tr.query(at+20*time.Minute, "192.0.2.1", "shop", "INSERT", 1, "Send 0.1 BTC")
	// The backup account, used from somewhere else.
	tr.query(at+time.Hour, "203.0.113.9", "backup", "COPY", 4_000_000, "")
	got := cloudFound(t, &traffic{events: tr.events[:len(tr.events)-1]})
	if d := got[bulkRead]; d.Source != "account shop" || d.Count != 19000 {
		t.Errorf("bulk read: %+v", d)
	}
	if d := got[ransomNote]; d.Source != "account shop" || len(d.Examples) != 1 {
		t.Errorf("ransom note: %+v", d)
	}
	if got := cloudFound(t, &traffic{events: append(databaseDays().events, tr.events[len(tr.events)-1])}); got[bulkRead].Source != "account backup" {
		t.Errorf("backup account from a new place: %+v", got)
	}
}

func TestBackupsReportsAndOrdinaryUseStayQuiet(t *testing.T) {
	tr := databaseDays()
	at := 10 * 24 * time.Hour
	// The data has grown, so the backup and report are bigger than before.
	tr.query(at, "", "backup", "COPY", 7_000_000, "")
	tr.query(at+2*time.Hour, "192.0.2.2", "report", "SELECT", 450_000, "")
	tr.query(at+3*time.Hour, "192.0.2.1", "shop", "UPDATE", 2_000_000, "")
	tr.query(at+4*time.Hour, "203.0.113.9", "shop", "SELECT", 500, "")
	if got := cloudFound(t, tr); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}
