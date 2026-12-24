package detect

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Practice is made-up traffic for writing rules before there is a lab run. None
// of it was recorded. Attack marks the events that belong to an attack.
func Practice() (events []store.Record, attack []bool) {
	start := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	add := func(hostile bool, at time.Duration, source string, e store.Record) {
		e.ID = int64(len(events) + 1)
		e.Time, e.Source, e.Host = start.Add(at), netip.MustParseAddr(source), "practice"
		events, attack = append(events, e), append(attack, hostile)
	}
	web := func(method, path string, status int) store.Record {
		return store.Record{Kind: "web", Method: method, Path: path, Status: status}
	}
	app := func(user, action, object, result string) store.Record {
		return store.Record{Kind: "app", User: user, Action: action, Object: object, Result: result, Method: "POST", Path: "/" + action}
	}

	// Attacks: a fast and a slow sweep for paths, a password spray, a password
	// guessed again and again, and one account reading other people's orders.
	for i := range 60 {
		add(true, time.Duration(i)*time.Second/2, "203.0.113.10", web("GET", fmt.Sprintf("/guess-%d-old", i), 404))
	}
	for i := range 45 {
		add(true, time.Duration(i)*4*time.Minute, "203.0.113.11", web("GET", fmt.Sprintf("/slow-%d-bak", i), 404))
	}
	for i := range 30 {
		add(true, time.Duration(i)*8*time.Second, "203.0.113.20", app(fmt.Sprintf("user%d", i), "sign-in", "", "failure"))
	}
	for i := range 40 {
		add(true, time.Duration(i)*3*time.Second, "203.0.113.21", app("admin", "sign-in", "", "failure"))
	}
	for i := range 50 {
		result := "denied"
		if i%10 == 0 {
			result = "success"
		}
		add(true, time.Duration(i)*2*time.Second, "203.0.113.30", app("mallory", "read", fmt.Sprintf("order/%d", 1000+i), result))
	}

	// Normal use: visitors who meet a broken link, people who mistype a
	// password, an office that shares one address, and shoppers.
	pages := []string{"/", "/products", "/about", "/basket", "/help"}
	for v := range 8 {
		source := fmt.Sprintf("198.51.100.%d", v+1)
		for i := range 25 {
			path := pages[(v+i)%len(pages)]
			add(false, time.Duration(v*7+i*20)*time.Second, source, web("GET", path, 200))
		}
		add(false, time.Duration(v)*time.Minute, source, web("GET", "/summer-sale", 404))
		user := fmt.Sprintf("shopper%d", v)
		for i := range v % 4 {
			add(false, time.Duration(i*9)*time.Second, source, app(user, "sign-in", "", "failure"))
		}
		add(false, time.Minute, source, app(user, "sign-in", "", "success"))
		for i := range 3 + v {
			add(false, time.Duration(2+i)*time.Minute, source, app(user, "read", fmt.Sprintf("order/%d", v*100+i), "success"))
		}
	}
	for i := range 40 {
		result := "success"
		if i%9 == 0 {
			result = "failure"
		}
		add(false, time.Duration(i)*15*time.Second, "198.51.100.200", app(fmt.Sprintf("staff%d", i%20), "sign-in", "", result))
	}
	return events, attack
}
