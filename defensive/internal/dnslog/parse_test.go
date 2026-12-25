package dnslog

import "testing"

// All lines here are constructed.

func TestLookupsAreRead(t *testing.T) {
	for _, line := range []string{
		"2026-12-25T10:00:00Z dnsmasq[812]: query[A] A1b2.Collect.example from 127.0.0.1",
		"2026-12-25T10:00:00Z web1 daemon.info dnsmasq[812]: query[TXT] a1b2.collect.example. from ::1",
		"Dec 25 10:00:00 dnsmasq[812]: 7 127.0.0.1/40000 query[AAAA] a1b2.collect.example from 127.0.0.1",
	} {
		if e, err := Parse(line); err != nil || e.Activity.Name != "a1b2.collect.example" || e.Activity.Program != Program {
			t.Errorf("%s: got %+v %v", line, e.Activity, err)
		}
	}
}

func TestOtherLinesAreRefused(t *testing.T) {
	for _, line := range []string{
		"2026-12-25T10:00:00Z dnsmasq[812]: reply example.com is 192.0.2.1",
		"2026-12-25T10:00:00Z dnsmasq[812]: query[A] example.com from 192.0.2.9",
		"2026-12-25T10:00:00Z dnsmasq[812]: query[PTR] 1.2.0.192.in-addr.arpa from 127.0.0.1",
		"2026-12-25T10:00:00Z app: dnsmasq[1]: query[A] example.com from 127.0.0.1",
	} {
		if e, err := Parse(line); err == nil {
			t.Errorf("kept %+v from %s", e.Activity, line)
		}
	}
}
