package sshlog

import "testing"

func TestParse(t *testing.T) {
	for line, want := range map[string][3]string{
		"Dec 24 19:13:12 web1 sshd[812]: Accepted publickey for deploy from 192.0.2.1 port 50000 ssh2: ED25519 SHA256:abc":           {"deploy", "192.0.2.1", "success"},
		"Dec 24 19:13:12 web1 auth.info sshd-session[9]: Failed password for invalid user admin from 192.0.2.2 port 1 ssh2":          {"admin", "192.0.2.2", "failure"},
		"2026-12-24T19:13:12+00:00 web1 sshd[1]: Failed password for invalid user x from 10.0.0.1 port 2 from 192.0.2.3 port 1 ssh2": {"x from 10.0.0.1 port 2", "192.0.2.3", "failure"},
	} {
		e, err := Parse(line)
		if err != nil || e.User != want[0] || e.Source.String() != want[1] || e.App.Result != want[2] {
			t.Errorf("%s: %+v %v", line, e, err)
		}
	}
	for _, line := range []string{"Dec 24 19:13:12 web1 myapp: sshd: Accepted password for root from 192.0.2.1 port 1",
		"Dec 24 19:13:12 web1 sshd[1]: Server listening on 0.0.0.0 port 22."} {
		if _, err := Parse(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}
