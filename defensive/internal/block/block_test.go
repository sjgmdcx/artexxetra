package block

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func TestSomeAddressesAreNeverBlocked(t *testing.T) {
	keep := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	for text, blockable := range map[string]bool{
		"203.0.113.9": true, "2001:db8::1": true, "2001:db8::/64": true, "::ffff:203.0.113.9": true,
		"127.0.0.1": false, "::1": false, "10.1.2.3": false, "192.168.1.1": false, "100.100.1.1": false,
		"::ffff:10.0.0.1": false, "fe80::1": false, "fd00::1": false, "198.51.100.7": false,
	} {
		p, err := Source(text)
		if err != nil {
			t.Fatal(text, err)
		}
		if got := Never(p, keep) == ""; got != blockable {
			t.Errorf("%s: blockable %t, want %t", text, got, blockable)
		}
	}
	for _, text := range []string{"", "example.com", "203.0.113.0/24", "2001:db8::/32", "0.0.0.0/0"} {
		if _, err := Source(text); err == nil {
			t.Errorf("accepted %q", text)
		}
	}
}

func TestABlockEndsAndCanBeUndone(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	add := func(source string, length time.Duration) bool {
		done, err := s.AddBlock(t.Context(), source, "test", length)
		if err != nil {
			t.Fatal(err)
		}
		return done
	}
	list := func(keep ...netip.Prefix) string {
		out, err := List(t.Context(), s, keep)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if !add("203.0.113.9", time.Hour) || add("203.0.113.9", time.Hour) || !add("203.0.113.10", time.Millisecond) {
		t.Fatal("a source is blocked once at a time")
	}
	time.Sleep(5 * time.Millisecond)
	if got := list(); !strings.HasPrefix(got, "203.0.113.9 3") || strings.Count(got, "\n") != 1 {
		t.Fatalf("list %q", got)
	}
	if got := list(netip.MustParsePrefix("203.0.113.0/24")); got != "" {
		t.Fatalf("a never-block address is listed: %q", got)
	}
	if done, err := s.LiftBlock(t.Context(), 1); !done || err != nil || list() != "" {
		t.Fatal("not undone", done, err, list())
	}
	blocks, err := s.Blocks(t.Context(), 10)
	if err != nil || len(blocks) != 2 || blocks[1].Lifted == nil {
		t.Fatalf("the record was lost: %+v %v", blocks, err)
	}
}

func TestUseShowsWhoElseIsThere(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := netip.MustParsePrefix("203.0.113.9/32")
	var events []event.Event
	for _, account := range []string{"ann", "ben", "ann"} {
		events = append(events, event.Event{Time: time.Now(), Kind: event.KindApp, Source: p.Addr(), Host: "shop", User: account,
			App: &event.App{Action: "sign-in", Result: event.Success}})
	}
	events = append(events, event.Event{Time: time.Now(), Kind: event.KindWeb, Source: p.Addr(), Host: "shop",
		Web: &event.Web{Method: "GET", Path: "/", Status: 200, UserAgent: "a"}})
	if err := s.Receive(t.Context(), events, "test", "shop", 0); err != nil {
		t.Fatal(err)
	}
	use, err := s.UseOf(t.Context(), p)
	if err != nil || use.SignedIn != 2 || use.Requests != 1 || use.Browsers != 1 || len(use.Sites) != 1 {
		t.Fatalf("%+v %v", use, err)
	}
}
