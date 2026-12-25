package detect

import (
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/dnslog"
)

// A lookup read from the resolver's log, naming a site nobody used before, is
// tied to the web request just ahead of it.
func TestResolverLogFeedsTheNewDestinationRule(t *testing.T) {
	s := newStore(t)
	rule, _ := builtin(newDestination)
	rule.LearnDays = 0
	if _, err := Save(t.Context(), s, rule, Traffic{}, ""); err != nil {
		t.Fatal(err)
	}
	line := hostStart.Add(time.Second).Format(time.Stamp) + " dnsmasq[7]: query[A] x1.callback.example from 127.0.0.1"
	lookup, err := dnslog.Parse(line)
	if err != nil {
		t.Fatal(line, err)
	}
	lookup.Host = "web1"
	got := checkEvents(t, s, webAt(0, "203.0.113.9", "/fetch"), lookup)
	if len(got) != 1 || got[0].Source != "203.0.113.9" || !strings.Contains(got[0].Examples[0], "/fetch") {
		t.Fatalf("got %+v", got)
	}
}
