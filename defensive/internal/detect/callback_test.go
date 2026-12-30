package detect

import (
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// webQueryAt is a web request with a query string, as the web log records it.
func webQueryAt(at time.Duration, source, path, query string) event.Event {
	e := webAt(at, source, path)
	e.Web.Query = query
	return e
}

func callbacksOf(found []store.Detection) []store.Detection {
	var out []store.Detection
	for _, d := range found {
		if d.Rule == callback {
			out = append(out, d)
		}
	}
	return out
}

// learned is ten days of ordinary traffic: a basket page, the database, and a
// payment provider the shop returns to. All of it is made up.
func learned() []event.Event {
	var usual []event.Event
	day := 24 * time.Hour
	for i := range 10 {
		at := time.Duration(i) * day
		usual = append(usual, webAt(at, "198.51.100.1", "/basket"),
			did(at+time.Second, connect("php-fpm", "10.0.0.5", "")),
			did(at+time.Second, connect("php-fpm", "192.0.2.10", "pay.example")))
	}
	return usual
}

func TestCallbackNamedInTheRequest(t *testing.T) {
	s := newStore(t)
	day := 24 * time.Hour
	if got := callbacksOf(checkEvents(t, s, learned()...)); len(got) != 0 {
		t.Fatalf("learning flagged: %+v", got)
	}

	at := 11 * day
	got := callbacksOf(checkEvents(t, s,
		webQueryAt(at, "203.0.113.9", "/fetch", "url=http://x1.callback.example/a"),
		did(at+time.Second, event.Activity{Type: event.DNS, Program: "php-fpm", Name: "x1.callback.example"}),
		did(at+2*time.Second, connect("php-fpm", "203.0.113.50", "x1.callback.example"))))
	if len(got) != 1 {
		t.Fatalf("want one callback detection, got %+v", got)
	}
	d := got[0]
	if d.Source != "203.0.113.9" || d.Host != "shop.example" || d.Technique != "T1190" {
		t.Errorf("not tied to the request: %+v", d)
	}
	if len(d.Examples) != 1 || !strings.Contains(d.Examples[0], "/fetch?url=http://x1.callback.example/a") {
		t.Errorf("example does not show the named request: %+v", d.Examples)
	}
}

func TestCallbackStaysQuietOnOrdinaryTraffic(t *testing.T) {
	s := newStore(t)
	day := 24 * time.Hour
	checkEvents(t, s, learned()...)
	at := 11 * day
	got := callbacksOf(checkEvents(t, s,
		// A return from the payment provider, which the machine has always called.
		webQueryAt(at, "198.51.100.1", "/return", "to=https://pay.example/done"),
		did(at+time.Second, connect("php-fpm", "192.0.2.10", "pay.example")),
		// A server calling its own site, and a request that names it.
		webQueryAt(at+time.Minute, "198.51.100.1", "/home", "next=https://shop.example/"),
		did(at+time.Minute+time.Second, connect("php-fpm", "10.0.0.5", "shop.example")),
		// A name that is not in the request, looked up while a request is near.
		webQueryAt(at+2*time.Minute, "198.51.100.1", "/search", "q=shoes"),
		did(at+2*time.Minute+time.Second, event.Activity{Type: event.DNS, Program: "php-fpm", Name: "cdn.example"}),
		// A name that only contains the callback name, which is a different name.
		webQueryAt(at+3*time.Minute, "198.51.100.1", "/fetch", "url=http://ax1.callback.example/a"),
		did(at+3*time.Minute+time.Second, connect("php-fpm", "203.0.113.60", "x1.callback.example")),
		// The same name, but the request came ten minutes before the lookup.
		webQueryAt(at+4*time.Minute, "203.0.113.9", "/fetch", "url=http://x2.callback.example/a"),
		did(at+14*time.Minute, connect("php-fpm", "203.0.113.70", "x2.callback.example"))))
	if len(got) != 0 {
		t.Fatalf("ordinary traffic was flagged: %+v", got)
	}
}

func TestCallbackAllowedName(t *testing.T) {
	s := newStore(t)
	day := 24 * time.Hour
	checkEvents(t, s, learned()...)
	rule, _ := builtin(callback)
	rule.Exempt = []string{"x3.callback.example"}
	if _, err := Save(t.Context(), s, rule, Traffic{}, "ours"); err != nil {
		t.Fatal(err)
	}
	at := 11 * day
	got := callbacksOf(checkEvents(t, s,
		webQueryAt(at, "203.0.113.9", "/fetch", "url=http://x3.callback.example/a"),
		did(at+time.Second, connect("php-fpm", "203.0.113.50", "x3.callback.example"))))
	if len(got) != 0 {
		t.Fatalf("an allowed name was flagged: %+v", got)
	}
}

func TestCallbackAddressInTheRequest(t *testing.T) {
	s := newStore(t)
	day := 24 * time.Hour
	checkEvents(t, s, learned()...)
	at := 11 * day
	got := callbacksOf(checkEvents(t, s,
		webQueryAt(at, "203.0.113.9", "/fetch", "host=203.0.113.77"),
		did(at+time.Second, connect("php-fpm", "203.0.113.77", "")))) // the address, with no name
	if len(got) != 1 {
		t.Fatalf("an address named in the request was not flagged: %+v", got)
	}
}
