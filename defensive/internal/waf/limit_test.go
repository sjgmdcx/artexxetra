package waf

import (
	"net/netip"
	"testing"
	"time"
)

func TestAFloodIsSlowedAndOthersAreNot(t *testing.T) {
	s := start(t, Config{Rate: 5})
	for i := range 5 {
		if status, _ := s.ask(t, "GET", "/", "", ""); status != 200 {
			t.Fatalf("request %d: %d", i, status)
		}
	}
	status, line := s.ask(t, "GET", "/", "", "")
	if status != 429 || line.Firewall != Limited || len(s.got) != 5 {
		t.Errorf("got %d %+v, %d reached the application", status, line, len(s.got))
	}
	s = start(t, Config{Rate: 1, Unlimited: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	for range 3 {
		if status, _ := s.ask(t, "GET", "/", "", ""); status != 200 {
			t.Fatalf("unlimited source: %d", status)
		}
	}
}

func TestTheBucketFillsAgain(t *testing.T) {
	l := newLimiter(60)
	one, two := netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("192.0.2.2/32")
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for range 60 {
		if l.take(one, now) != 0 {
			t.Fatal("refused within the burst")
		}
	}
	if wait := l.take(one, now); wait != time.Second {
		t.Errorf("wait %s", wait)
	}
	if l.take(two, now) != 0 || l.take(one, now.Add(time.Second)) != 0 {
		t.Error("another source, or the same one a second later, was refused")
	}
}
