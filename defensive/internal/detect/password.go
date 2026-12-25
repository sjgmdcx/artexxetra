package detect

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Password attacks (ATT&CK T1110) show in sign-in logs: many failures against
// one account, one address failing on many accounts, default names being tried,
// and, the one that matters most, a success at the end of it. Sign-ins are the
// application events whose action is sign-in.
//
// Someone who mistypes a few times and gets in must stay quiet. The limits come
// from reasoning about that. They have not been tuned on a lab run.
const (
	passwordGuessing = "password-guessing"
	passwordSpray    = "password-spray"
	defaultAccounts  = "default-accounts"
	accountBreached  = "signin-after-failures"
	sprayBreached    = "signin-after-spray"
)

// Names that software comes with, or that attackers try first.
var defaultNames = []string{"admin", "administrator", "root", "test", "guest", "user", "demo", "support", "operator", "sa",
	"postgres", "mysql", "oracle", "tomcat", "manager", "ubuntu", "pi", "info"}

func isDefaultName(user string) bool {
	name, _, _ := strings.Cut(strings.ToLower(user), "@")
	return slices.Contains(defaultNames, name)
}

func passwordRules() []Rule {
	signIn := func(result string) Match { return Match{Log: "app", Action: "sign-in", Result: result} }
	return []Rule{
		{ID: passwordGuessing, Name: "Password guessing against one account", Kind: KindCount, Enabled: true, Severity: "medium", Technique: "T1110.001",
			Next:  "Check that the account has not signed in since, and require a second factor.",
			Match: signIn(event.Failure), Per: "account", Count: "events", Window: 600, Threshold: 10},
		{ID: passwordSpray, Name: "Password spray or reused passwords", Kind: passwordSpray, Enabled: true, Severity: "medium", Technique: "T1110.003",
			Next:  "Block or challenge the source, and check whether it signed in to any account.",
			Match: signIn(""), Per: "source", Count: "accounts", Window: 600, Threshold: 8},
		{ID: defaultAccounts, Name: "Default account names tried", Kind: defaultAccounts, Enabled: true, Severity: "low", Technique: "T1078.001",
			Next:  "Check that no default account is enabled with its original password.",
			Match: signIn(event.Failure), Per: "source", Count: "accounts", Window: 3600, Threshold: 3},
		{ID: accountBreached, Name: "Sign-in after repeated failures", Kind: accountBreached, Enabled: true, Severity: "high", Technique: "T1110.001",
			Next:  "Confirm with the account's owner. If it was not them, end its sessions and reset the password.",
			Match: signIn(""), Per: "account", Count: "events", Window: 600, Threshold: 5},
		{ID: sprayBreached, Name: "Sign-in after a password spray", Kind: sprayBreached, Enabled: true, Severity: "critical", Technique: "T1110.004",
			Next:  "Treat the account on the Signed in list as taken: end its sessions, reset the password and check what it did.",
			Match: signIn(""), Per: "source", Count: "accounts", Window: 600, Threshold: 5},
	}
}

func failure(e store.Record) bool { return e.Result == event.Failure && e.User != "" }
func success(e store.Record) bool { return e.Result == event.Success && e.User != "" }

// neverIn returns the accounts that failed and did not once succeed.
func neverIn(events []store.Record) map[string]bool {
	never := map[string]bool{}
	for _, e := range events {
		if failure(e) {
			never[e.User] = true
		}
	}
	for _, e := range events {
		if success(e) {
			delete(never, e.User)
		}
	}
	return never
}

func sprayPasswordEpisodes(r Rule, events []store.Record) ([]episode, int) {
	// An office behind one address has people who mistype, and then get in.
	never := neverIn(events)
	return slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(_ int, e store.Record) []any {
		if !failure(e) || !never[e.User] {
			return nil
		}
		return []any{e.User}
	})
}

func defaultAccountEpisodes(r Rule, events []store.Record) ([]episode, int) {
	episodes, peak := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(_ int, e store.Record) []any {
		if !failure(e) || !isDefaultName(e.User) {
			return nil
		}
		name, _, _ := strings.Cut(strings.ToLower(e.User), "@")
		return []any{name}
	})
	for i := range episodes {
		episodes[i].examples = accounts(episodes[i].events)
	}
	return episodes, peak
}

func accounts(events []store.Record) []string {
	var names []string
	for _, e := range events {
		if len(names) < maxSamples && !slices.Contains(names, e.User) {
			names = append(names, e.User)
		}
	}
	return names
}

// afterFailures finds successes that follow enough failures within the window.
// For one account, every failure counts. For one address, the failures are on
// different accounts that it never got into, and the success is on another.
func afterFailures(r Rule, events []store.Record, bySource bool) (episodes []episode, peak int) {
	window := time.Duration(r.Window) * time.Second
	var never map[string]bool
	if bySource {
		never = neverIn(events)
	}
	var recent []store.Record
	for _, e := range events {
		for len(recent) > 0 && e.Time.Sub(recent[0].Time) > window {
			recent = recent[1:]
		}
		if failure(e) {
			if !bySource || never[e.User] {
				recent = append(recent, e)
			}
			continue
		}
		if !success(e) {
			continue
		}
		count := len(recent)
		if bySource {
			different := map[string]bool{}
			for _, f := range recent {
				different[f.User] = true
			}
			count = len(different)
		}
		peak = max(peak, count)
		if count < r.Threshold {
			continue
		}
		found := episode{first: recent[0].Time, last: e.Time, triggered: e.Time, count: count,
			events: append(slices.Clone(recent), e), found: []string{e.User}}
		found.examples = accounts(found.events)
		episodes = append(episodes, found)
	}
	// Several successes after the same failures are one stretch.
	joined := merge(episodes)
	for i := range joined {
		joined[i].found = []string{}
		for _, e := range joined[i].events {
			if success(e) && len(joined[i].found) < maxSamples && !slices.Contains(joined[i].found, e.User) {
				joined[i].found = append(joined[i].found, e.User)
			}
		}
		joined[i].examples = accounts(joined[i].events)
	}
	return joined, peak
}

func init() {
	failed := "accounts that failed and never got in"
	kinds[passwordSpray] = kind{episodes: sprayPasswordEpisodes, relevant: failure, counted: failed}
	kinds[defaultAccounts] = kind{episodes: defaultAccountEpisodes,
		relevant: func(e store.Record) bool { return failure(e) && isDefaultName(e.User) }, counted: "default account names"}
	kinds[accountBreached] = kind{relevant: success, counted: "failures before a success", foundAs: "Signed in",
		episodes: func(r Rule, events []store.Record) ([]episode, int) { return afterFailures(r, events, false) }}
	kinds[sprayBreached] = kind{relevant: success, counted: "failed accounts before a success", foundAs: "Signed in",
		episodes: func(r Rule, events []store.Record) ([]episode, int) { return afterFailures(r, events, true) }}

	practices[passwordGuessing] = func(p *practiceSet) {
		for i := range 40 {
			p.app(true, time.Duration(i)*3*time.Second, "203.0.113.70", "sam", "sign-in", "", "failure")
		}
		normalSignIns(p)
	}
	practices[passwordSpray] = func(p *practiceSet) {
		for i := range 30 {
			p.app(true, time.Duration(i)*8*time.Second, "203.0.113.71", fmt.Sprintf("person%d", i), "sign-in", "", "failure")
		}
		normalSignIns(p)
	}
	practices[defaultAccounts] = func(p *practiceSet) {
		for i, user := range []string{"admin", "root", "test", "guest", "postgres"} {
			p.app(true, time.Duration(i)*time.Second, "203.0.113.72", user, "sign-in", "", "failure")
		}
		normalSignIns(p)
	}
	practices[accountBreached] = func(p *practiceSet) {
		for i := range 8 {
			p.app(true, time.Duration(i)*5*time.Second, "203.0.113.73", "sam", "sign-in", "", "failure")
		}
		p.app(true, time.Minute, "203.0.113.73", "sam", "sign-in", "", "success")
		normalSignIns(p)
	}
	practices[sprayBreached] = func(p *practiceSet) {
		for i := range 10 {
			p.app(true, time.Duration(i)*5*time.Second, "203.0.113.74", fmt.Sprintf("person%d", i), "sign-in", "", "failure")
		}
		p.app(true, time.Minute, "203.0.113.74", "unlucky", "sign-in", "", "success")
		normalSignIns(p)
	}
}

// normalSignIns is people who mistype and get in, and an office that shares one address.
func normalSignIns(p *practiceSet) {
	for v := range 8 {
		source, user := fmt.Sprintf("198.51.100.%d", v+1), fmt.Sprintf("shopper%d", v)
		for i := range v % 4 {
			p.app(false, time.Duration(v*60+i*9)*time.Second, source, user, "sign-in", "", "failure")
		}
		p.app(false, time.Duration(v*60+40)*time.Second, source, user, "sign-in", "", "success")
	}
	for i := range 40 {
		user := fmt.Sprintf("staff%d", i)
		if i%3 == 0 {
			p.app(false, time.Duration(i)*15*time.Second, "198.51.100.200", user, "sign-in", "", "failure")
		}
		p.app(false, time.Duration(i)*15*time.Second+5*time.Second, "198.51.100.200", user, "sign-in", "", "success")
	}
	p.app(false, time.Hour, "198.51.100.201", "admin", "sign-in", "", "failure")
	p.app(false, time.Hour+time.Second, "198.51.100.201", "admin", "sign-in", "", "success")
}
