package detect

import (
	"fmt"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/entralog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Takeover of Microsoft 365 accounts, which never touches your own servers.
// Password sprays and guessing are found by the password rules, which read these
// sign-ins too. These are for what phishing does and what follows it.
const (
	entraDeviceCode = "entra-device-code"
	entraConsent    = "entra-app-consent"
	entraCredential = "entra-app-credential"
	entraForwarding = "entra-mail-forwarding"
)

var entraActions = map[string]string{entraDeviceCode: entralog.DeviceCode, entraConsent: entralog.Consent,
	entraCredential: entralog.AppCredential, entraForwarding: entralog.Forwarding}

func entraRules() []Rule {
	rule := func(id, name, severity, technique, next string) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: severity, Technique: technique, Next: next,
			Match: Match{Log: string(event.KindApp)}, Per: "account", Count: "events", Window: 600, Threshold: 1}
	}
	return []Rule{
		rule(entraDeviceCode, "Sign-in with a device code", "high", "T1528",
			"Ask them whether they typed a code in. If not, revoke their sessions, and block this sign-in method."),
		rule(entraConsent, "Consent given to an application", "medium", "T1528",
			"Check the application and what it may read. Remove it if nobody can say why it is there."),
		rule(entraCredential, "Secret or certificate added to an application", "high", "T1098.001",
			"If nobody you know did this, remove it and check what that account and application did."),
		rule(entraForwarding, "Mail set to forward or redirect", "high", "T1114.003",
			"Ask the owner. If it was not them, remove the rule, reset the password and revoke their sessions."),
	}
}

func init() {
	for id, action := range entraActions {
		k := atOnce(func(e store.Record) bool { return e.Action == action })
		k.counted = "records"
		kinds[id] = k

		practices[id] = func(p *practiceSet) {
			p.app(true, 0, "203.0.113.91", "mallory@example.com", action, "target", "success")
			for v := range 6 {
				source, user := fmt.Sprintf("198.51.100.%d", v+1), fmt.Sprintf("member%d@example.com", v)
				p.app(false, time.Duration(v)*time.Minute, source, user, entralog.SignIn, "", "success")
			}
		}
	}
}
