package store

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

var start = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func open(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func web(minute int, source, host, path string) event.Event {
	return event.Event{Time: start.Add(time.Duration(minute) * time.Minute), Kind: event.KindWeb, Source: netip.MustParseAddr(source), Host: host,
		Web: &event.Web{Method: "GET", Path: path, Status: 200}}
}

func TestSearch(t *testing.T) {
	s := open(t, t.TempDir())
	events := []event.Event{
		web(0, "192.0.2.1", "shop", "/a"),
		web(1, "192.0.2.200", "shop", "/a/100%_b"),
		web(1, "198.51.100.1", "api", "/a"),
		web(2, "2001:db8::1", "api", "/c"),
	}
	if err := s.Add(t.Context(), events, Log{File: "x"}); err != nil {
		t.Fatal(err)
	}
	tests := map[string]struct {
		q    Query
		want []int64
	}{
		"everything, newest first": {Query{}, []int64{4, 3, 2, 1}},
		"from is included":         {Query{From: start.Add(time.Minute)}, []int64{4, 3, 2}},
		"to is not included":       {Query{To: start.Add(time.Minute)}, []int64{1}},
		"address":                  {Query{Source: netip.MustParsePrefix("192.0.2.1/32")}, []int64{1}},
		"IPv4 network":             {Query{Source: netip.MustParsePrefix("192.0.2.77/24")}, []int64{2, 1}},
		"IPv6 network":             {Query{Source: netip.MustParsePrefix("2001:db8::/64")}, []int64{4}},
		"host":                     {Query{Host: "api"}, []int64{4, 3}},
		"path is not a pattern":    {Query{Path: "%_"}, []int64{2}},
		"together":                 {Query{Host: "api", Path: "/a"}, []int64{3}},
		"limit":                    {Query{Limit: 1}, []int64{4}},
		"next page in one second":  {Query{BeforeTime: start.Add(time.Minute), BeforeID: 3}, []int64{2, 1}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := s.Search(t.Context(), tc.q)
			if err != nil {
				t.Fatal(err)
			}
			ids := []int64{}
			for _, e := range got {
				ids = append(ids, e.ID)
				want := events[e.ID-1]
				want.ID = e.ID
				if !reflect.DeepEqual(e, want) {
					t.Errorf("got %+v, want %+v", e, want)
				}
			}
			if !reflect.DeepEqual(ids, tc.want) {
				t.Errorf("got events %v, want %v", ids, tc.want)
			}
		})
	}
}

func TestReopenKeepsProgress(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "with space?#")
	want := Log{File: "/var/log/access.log", Host: "shop", Offset: 9, Head: []byte("head"), Stored: 2, Skipped: 1}
	s := open(t, dir)
	if err := s.Add(t.Context(), nil, want); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if got, err := open(t, dir).Log(t.Context(), want.File); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, %v, want %+v", got, err, want)
	}
	info, err := os.Stat(filepath.Join(dir, "artexxetra.db"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("the database can be read by others: %v", info.Mode())
	}
}

func TestPrune(t *testing.T) {
	s := open(t, t.TempDir())
	if err := s.Add(t.Context(), []event.Event{web(0, "192.0.2.1", "shop", "/old"), web(5, "192.0.2.1", "shop", "/new")}, Log{File: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Prune(t.Context(), start.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Search(t.Context(), Query{}); len(got) != 1 || got[0].Web.Path != "/new" {
		t.Errorf("got %+v, want only the new event", got)
	}
}
