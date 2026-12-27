package block

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func TestProtectedSourcesAreNotListed(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, source := range []string{"203.0.113.9", "198.51.100.7", "192.0.2.5", "192.0.2.200"} {
		if _, err := s.AddBlock(ctx, source, "test", time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	// Protected after they were blocked.
	now, later := time.Now(), time.Now().Add(time.Hour)
	add := func(kind, prefix string, starts time.Time, until *time.Time) {
		if err := s.AddKnown(ctx, store.Known{Kind: kind, Prefix: prefix, Name: "Red team, ticket 7", Starts: starts, Until: until}); err != nil {
			t.Fatal(err)
		}
	}
	add(store.KnownTest, "203.0.113.0/24", now, &later)
	add(store.KnownTest, "198.51.100.7/32", later, nil) // not started
	name, prefixes, err := ReadWarninglist(strings.NewReader(`{"name":"Resolvers","type":"cidr","list":["192.0.2.5","192.0.2.64/26","2001:db8:1::5","2001:db8:2::/48"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetShared(ctx, name, prefixes); err != nil {
		t.Fatal(err)
	}

	list, err := List(ctx, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	for source, want := range map[string]bool{"203.0.113.9": false, "198.51.100.7": true, "192.0.2.5": false, "192.0.2.200": true} {
		if got := strings.Contains(list, source+" "); got != want {
			t.Errorf("%s listed: %v, want %v", source, got, want)
		}
	}
	guard, err := NewGuard(ctx, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := guard.Test("203.0.113.9"); got != "Red team, ticket 7" {
		t.Errorf("test = %q", got)
	}

	// A block of an IPv6 /64 is refused if it would cover a listed address, or
	// sits inside a listed network.
	for source, want := range map[string]bool{"2001:db8:1::9": true, "2001:db8:2:3::1": true, "2001:db8:3::1": false} {
		p, err := Source(source)
		if err != nil {
			t.Fatal(err)
		}
		if why, err := guard.Never(p); err != nil || why != "" != want {
			t.Errorf("%s: %q, %v", source, why, err)
		}
	}

	// Removing the list frees its addresses.
	if err := s.SetShared(ctx, name, nil); err != nil {
		t.Fatal(err)
	}
	if list, err = List(ctx, s, nil); err != nil || !strings.Contains(list, "192.0.2.5 ") {
		t.Errorf("after removal: %q, %v", list, err)
	}
}

func TestNetworkRefusesWhatWouldSwitchBlockingOff(t *testing.T) {
	for _, text := range []string{"0.0.0.0/0", "::/0", "::/8", "1.0.0.0/7", "example.com", ""} {
		if p, err := Network(text); err == nil {
			t.Errorf("%q was taken as %s", text, p)
		}
	}
	for text, want := range map[string]string{"203.0.113.9": "203.0.113.9/32", "203.0.113.9/24": "203.0.113.0/24", "::ffff:203.0.113.9": "203.0.113.9/32"} {
		if p, err := Network(text); err != nil || p != netip.MustParsePrefix(want) {
			t.Errorf("%q = %v, %v", text, p, err)
		}
	}
}

func TestWarninglistMustBeAddresses(t *testing.T) {
	for _, text := range []string{`{"name":"x","type":"hostname","list":["a.example"]}`, `{"name":"x","type":"cidr","list":["0.0.0.0/0"]}`, `{"type":"cidr","list":["192.0.2.1"]}`, `no`} {
		if _, _, err := ReadWarninglist(strings.NewReader(text)); err == nil {
			t.Errorf("%s was taken", text)
		}
	}
}
