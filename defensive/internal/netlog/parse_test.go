package netlog

import (
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	for _, line := range []string{
		"Dec 24 19:13:12 web1 kern.warn kernel: [1.2] IN=eth0 OUT= MAC=aa SRC=192.0.2.1 DST=192.0.2.2 LEN=60 PROTO=TCP SPT=5555 DPT=22 SYN",
		"2026-12-24T19:13:12+00:00 web1 kernel: SRC=192.0.2.1 DST=192.0.2.2 PROTO=TCP SPT=5555 DPT=22",
		`{"time":"2026-12-24T19:13:12Z","source":"192.0.2.1","destination":"192.0.2.2","port":22,"protocol":"TCP"}`,
	} {
		e, err := Parse(line)
		if err != nil || e.Source.String() != "192.0.2.1" || e.Flow.Destination != "192.0.2.2" || e.Flow.Port != 22 || e.Flow.Protocol != "tcp" {
			t.Errorf("%s: %+v %v", line, e, err)
		}
		if e.Time.Month() != time.December {
			t.Errorf("time %v", e.Time)
		}
	}
	for _, line := range []string{"", "Dec 24 19:13:12 web1 sshd: hello", `{"time":"2026-12-24T19:13:12Z","source":"x"}`,
		"Dec 24 19:13:12 web1 kernel: SRC=192.0.2.1 DST=192.0.2.2 PROTO=ICMP"} {
		if _, err := Parse(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}
