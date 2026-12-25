package detect

import (
	"testing"
	"time"
)

func TestAnAttackToolStartingIsFlaggedUnlessExpected(t *testing.T) {
	s := newStore(t)
	rule, _ := builtin(attackTool)
	rule.Exempt = []string{"/opt/lab/artex"}
	if _, err := Save(t.Context(), s, rule, Traffic{}, ""); err != nil {
		t.Fatal(err)
	}
	got := checkEvents(t, s,
		did(0, started("/bin/bash", "/opt/lab/artex", "artex")),
		did(time.Hour, started("/bin/sh", "/usr/bin/docker", "docker run -d tomicdd/artex")))
	if len(got) != 1 || got[0].Rule != attackTool {
		t.Fatalf("got %+v", got)
	}
}
