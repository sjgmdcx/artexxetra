package httpapi

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func newStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestEvents(t *testing.T) {
	s := newStore(t)
	var events []event.Event
	for i := range 5 {
		events = append(events, event.Event{Time: time.Date(2026, 12, 24, 12, 0, i/2, 0, time.UTC), Kind: event.KindWeb,
			Source: netip.MustParseAddr("192.0.2.1"), Host: "shop", Web: &event.Web{Path: fmt.Sprintf("/<b>%d", i)}})
	}
	if err := s.Add(t.Context(), events, store.Log{File: "access.log", Host: "shop", Stored: 5, Skipped: 1}); err != nil {
		t.Fatal(err)
	}
	h := New(Config{Console: files, Store: s})

	var got []string
	for next, first := "", true; first || next != ""; first = false {
		rec := get(h, "/api/events?limit=2&source=192.0.2.1&host=shop&path="+url.QueryEscape("/<b>")+"&before="+next)
		var page eventPage
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || rec.Code != 200 {
			t.Fatal(rec.Code, err)
		}
		for _, e := range page.Events {
			got = append(got, e.Web.Path)
		}
		next = page.Next
	}
	if want := "[/<b>4 /<b>3 /<b>2 /<b>1 /<b>0]"; fmt.Sprint(got) != want {
		t.Errorf("pages gave %v, want %v", got, want)
	}

	for _, bad := range []string{"from=yesterday", "to=1", "source=shop", "source=1.2.3.4/99", "limit=0", "limit=9999", "before=x"} {
		if rec := get(h, "/api/events?"+bad); rec.Code != 400 {
			t.Errorf("%s returned %d, want 400", bad, rec.Code)
		}
	}
	if body := get(h, "/api/logs").Body.String(); body != `[{"file":"access.log","host":"shop","stored":5,"skipped":1}]`+"\n" {
		t.Errorf("logs returned %s", body)
	}
}
