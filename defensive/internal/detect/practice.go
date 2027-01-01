package detect

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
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

// practiceFor returns the practice traffic for a rule. A built-in rule that is
// not a plain count has attacks of its own.
func practiceFor(id string) ([]store.Record, []bool) {
	build, ok := practices[id]
	if !ok {
		return Practice()
	}
	p := &practiceSet{}
	build(p)
	return p.events, p.attack
}

var practices = map[string]func(*practiceSet){}

type practiceSet struct {
	events []store.Record
	attack []bool
}

func (p *practiceSet) add(hostile bool, at time.Duration, source string, e store.Record) {
	e.ID = int64(len(p.events) + 1)
	e.Time, e.Source, e.Host = time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC).Add(at), netip.MustParseAddr(source), "practice"
	p.events, p.attack = append(p.events, e), append(p.attack, hostile)
}

func (p *practiceSet) web(hostile bool, at time.Duration, source, method, path, query string, status int) {
	p.add(hostile, at, source, store.Record{Kind: "web", Method: method, Path: path, Query: query, Status: status})
}

func (p *practiceSet) app(hostile bool, at time.Duration, source, user, action, object, result string) {
	p.add(hostile, at, source, store.Record{Kind: "app", User: user, Action: action, Object: object, Result: result, Method: "POST", Path: "/" + action})
}

func init() {
	practices[spreadPaths] = func(p *practiceSet) {
		// A list of paths split between 30 addresses.
		for i := range 150 {
			p.web(true, time.Duration(i)*20*time.Second, fmt.Sprintf("203.0.113.%d", i%30+1), "GET", fmt.Sprintf("/backup-%d.zip", i), "", 404)
		}
		// Visitors, and bots that all ask for the same few things.
		for v := range 40 {
			source := fmt.Sprintf("198.51.100.%d", v+1)
			for i := range 6 {
				p.web(false, time.Duration(v*60+i*30)*time.Second, source, "GET", fmt.Sprintf("/page-%d", (v+i)%12), "", 200)
			}
			for i, path := range []string{"/wp-login.php", "/.env"} {
				p.web(false, time.Duration(v*70+i)*time.Second, fmt.Sprintf("192.0.2.%d", v+1), "GET", path, "", 404)
			}
			p.web(false, time.Duration(v)*time.Minute, source, "GET", fmt.Sprintf("/typo-%d", v%9), "", 404)
		}
	}
	practices[spreadSpray] = func(p *practiceSet) {
		for i := range 60 {
			p.app(true, time.Duration(i)*20*time.Second, fmt.Sprintf("203.0.113.%d", i%20+1), fmt.Sprintf("victim%d", i), "sign-in", "", "failure")
		}
		for v := range 80 {
			source, user := fmt.Sprintf("198.51.100.%d", v+1), fmt.Sprintf("shopper%d", v)
			if v%7 == 0 {
				p.app(false, time.Duration(v)*30*time.Second, source, user, "sign-in", "", "failure")
			}
			p.app(false, time.Duration(v)*30*time.Second+10*time.Second, source, user, "sign-in", "", "success")
		}
	}
}

func (p *practiceSet) device(hostile bool, at time.Duration, source, action string) {
	p.add(hostile, at, source, store.Record{Kind: string(event.KindDevice), Action: action})
}
