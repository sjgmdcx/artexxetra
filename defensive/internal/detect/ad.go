package detect

import (
	"fmt"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/adlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Attacks on an Active Directory domain, from its controllers' own events. Sign-ins
// are read by the password rules. The limits come from reasoning, not from a lab
// run.
const (
	adWeakTickets = "ad-weak-tickets"
	adManyTickets = "ad-many-tickets"
	adNoPreauth   = "ad-no-preauth"
	adReplication = "ad-replication"
	adAdminAdded  = "ad-admin-added"
	adAnonymous   = "ad-anonymous"
)

// adAtOnce are the rules where one event is enough.
var adAtOnce = map[string]string{adReplication: adlog.Replication, adAdminAdded: adlog.AdminAdded}

func adRules() []Rule {
	app := func(action string) Match { return Match{Log: string(event.KindApp), Action: action} }
	rule := func(id, name, kind, severity, technique, action, per, count string, window, threshold int, next string) Rule {
		return Rule{ID: id, Name: name, Kind: kind, Enabled: true, Severity: severity, Technique: technique, Next: next,
			Match: app(action), Per: per, Count: count, Window: window, Threshold: threshold}
	}
	const reset = "Give those service accounts long random passwords, turn off RC4, and check where this account signs in from."
	return []Rule{
		rule(adWeakTickets, "Kerberos tickets asked for in the old cipher", KindCount, "high", "T1558.003", adlog.WeakTicket, "account", "paths", 600, 3, reset),
		rule(adManyTickets, "Kerberos tickets for many services", KindCount, "medium", "T1558.003", adlog.Ticket, "account", "paths", 300, 10, reset),
		rule(adNoPreauth, "Tickets given without a password check", KindCount, "high", "T1558.004", adlog.NoPreauth, "source", "accounts", 3600, 2,
			"Require pre-authentication on those accounts and change their passwords."),
		rule(adReplication, "Account copying directory passwords", adReplication, "critical", "T1003.006", "", "account", "events", 600, 1,
			"Unless it is your directory sync, treat every password in the domain as stolen."),
		rule(adAdminAdded, "Member added to an administrator group", adAdminAdded, "high", "T1098", "", "account", "events", 600, 1,
			"If nobody you know did this, remove the member and check what both accounts did."),
		rule(adAnonymous, "Repeated anonymous sessions", KindCount, "low", "T1087.002", adlog.Anonymous, "source", "events", 600, 5,
			"Restrict anonymous access on the domain controller."),
	}
}

func init() {
	for id, action := range adAtOnce {
		kinds[id] = atOnce(func(e store.Record) bool { return e.Action == action })
	}

	// Staff going about their day: sign-ins, a few tickets, the odd one in the
	// old cipher and a lone anonymous session.
	normal := func(p *practiceSet) {
		for v := range 6 {
			source, user := fmt.Sprintf("198.51.100.%d", v+1), fmt.Sprintf("member%d", v)
			at := time.Duration(v) * time.Minute
			p.app(false, at, source, user, adlog.SignIn, "", "success")
			for i, action := range []string{adlog.Ticket, adlog.Ticket, adlog.Ticket, adlog.WeakTicket} {
				p.app(false, at+time.Duration(i)*time.Second, source, user, action, "", "success")
				p.events[len(p.events)-1].Path = fmt.Sprintf("service%d", i)
			}
			p.app(false, at, source, user, adlog.NoPreauth, "", "success")
			p.app(false, at, source, user, adlog.Anonymous, "", "success")
		}
	}
	attacks := map[string]struct {
		action string
		times  int
	}{adWeakTickets: {adlog.WeakTicket, 4}, adManyTickets: {adlog.Ticket, 12}, adNoPreauth: {adlog.NoPreauth, 3},
		adReplication: {adlog.Replication, 1}, adAdminAdded: {adlog.AdminAdded, 1}, adAnonymous: {adlog.Anonymous, 6}}
	for id, attack := range attacks {
		practices[id] = func(p *practiceSet) {
			for i := range attack.times {
				user := "mallory"
				if id == adNoPreauth {
					user = fmt.Sprintf("victim%d", i)
				}
				p.app(true, time.Duration(i)*time.Second, "203.0.113.90", user, attack.action, "", "success")
				p.events[len(p.events)-1].Path = fmt.Sprintf("target%d", i)
			}
			normal(p)
		}
	}
}
