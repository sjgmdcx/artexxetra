package detect

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All traffic here is constructed.

func (tr *traffic) signIn(at time.Duration, source, user, result string) {
	tr.events = append(tr.events, event.Event{Time: start.Add(at.Truncate(time.Second)), Kind: event.KindApp, Source: netip.MustParseAddr(source),
		Host: "shop", User: user, App: &event.App{Action: "sign-in", Result: result}})
}

// fired returns the addresses of the one detection by a rule.
func (tr *traffic) fired(t *testing.T, rule string) (count int, addresses []string) {
	t.Helper()
	found := tr.detections(t)
	found = slices.DeleteFunc(found, func(d store.Detection) bool { return d.Rule != rule })
	if len(found) != 1 || found[0].Source != "several addresses on shop" {
		t.Fatalf("got %+v, want one detection by %s", found, rule)
	}
	return found[0].Count, found[0].Addresses
}

func TestAttacksSpreadOverAddressesAreDetected(t *testing.T) {
	t.Run("a list of paths split between rotating addresses, slowly", func(t *testing.T) {
		var tr traffic
		// Each address asks twice, so none comes near the limit for one source.
		for i := range 200 {
			tr.add(time.Duration(i)*time.Minute, fmt.Sprintf("192.0.2.%d", i/2+1), fmt.Sprintf("/guess%d", i), 404, "")
		}
		count, addresses := tr.fired(t, spreadPaths)
		if count < 190 || len(addresses) < 95 {
			t.Errorf("got %d paths from %d addresses", count, len(addresses))
		}
	})
	t.Run("one password tried from many addresses", func(t *testing.T) {
		var tr traffic
		for i := range 100 {
			tr.signIn(time.Duration(i)*30*time.Second, fmt.Sprintf("192.0.2.%d", i%25+1), fmt.Sprintf("person%d", i), event.Failure)
		}
		if count, addresses := tr.fired(t, spreadSpray); count < 90 || len(addresses) != 25 {
			t.Errorf("got %d accounts from %d addresses", count, len(addresses))
		}
	})
}

func TestSharedAndAutomatedTrafficIsNotOneAttack(t *testing.T) {
	tests := map[string]func(*traffic){
		"bots that all ask for the same things": func(tr *traffic) {
			for i := range 500 {
				for k, path := range []string{"/wp-login.php", "/.env", "/admin.php"} {
					tr.add(time.Duration(i*10+k)*time.Second, fmt.Sprintf("192.0.%d.%d", i/250, i%250+1), path, 404, "")
				}
			}
		},
		"a crawler on many addresses that meets some dead links": func(tr *traffic) {
			for i := range 2000 {
				status := 200
				if i%9 == 0 {
					status = 404
				}
				tr.add(time.Duration(i)*5*time.Second, fmt.Sprintf("192.0.2.%d", i%40+1), fmt.Sprintf("/page-%d", i), status, "")
			}
		},
		"a content network in front of the site": func(tr *traffic) {
			for i := range 3000 {
				status := 200
				if i%20 == 0 {
					status = 404
				}
				tr.add(time.Duration(i)*time.Second, fmt.Sprintf("192.0.2.%d", i%15+1), fmt.Sprintf("/page-%d", i), status, "")
			}
		},
		"a crawler after pages were removed": func(tr *traffic) {
			for i := range 200 {
				tr.add(time.Duration(i)*time.Second, "198.51.100.1", fmt.Sprintf("/page-%d", i), 200, "")
				tr.add(24*time.Hour+time.Duration(i)*time.Minute, fmt.Sprintf("192.0.2.%d", i%30+1), fmt.Sprintf("/page-%d", i), 404, "")
			}
		},
		"visitors who mistype a password and get in": func(tr *traffic) {
			for i := range 200 {
				source, user := fmt.Sprintf("192.0.2.%d", i+1), fmt.Sprintf("person%d", i)
				tr.signIn(time.Duration(i)*10*time.Second, source, user, event.Failure)
				tr.signIn(time.Duration(i)*10*time.Second+5*time.Second, source, user, event.Success)
			}
		},
		"a few who give up on a busy site": func(tr *traffic) {
			for i := range 1000 {
				result := event.Success
				if i%20 == 0 {
					result = event.Failure
				}
				tr.signIn(time.Duration(i)*3*time.Second, fmt.Sprintf("192.0.%d.%d", i/250, i%250+1), fmt.Sprintf("person%d", i), result)
			}
		},
	}
	for name, build := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var tr traffic
			build(&tr)
			if got := tr.detections(t); len(got) != 0 {
				t.Errorf("got %+v, want no detections", got)
			}
		})
	}
}

func TestBuiltInRulesPassOnPracticeTraffic(t *testing.T) {
	for _, r := range builtins() {
		if err := r.Validate(); err != nil {
			t.Errorf("%s: %v", r.ID, err)
		}
		if r.onHost() {
			continue // their tests are in the code
		}
		tests, err := defaultTests(r)
		if err != nil || !tests.Pass(r) {
			t.Errorf("%s: %v", r.ID, err)
		}
		result, err := Try(t.Context(), newStore(t), r, practice)
		if err != nil || result.Caught == 0 || result.FalseAlarms != 0 {
			t.Errorf("%s: %+v, %v", r.ID, result, err)
		}
	}
}
