package detect

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Forged tokens (ATT&CK T1606, T1550.001) show only in the log of whatever
// checks them, which has to say why it refused one. ARTEX's API guide tries
// unsigned tokens, changed signing methods, odd key names and a public key used
// as a secret. An expired token is normal and is never counted.
//
// Some signs can't happen by accident: no signing method at all, or a key name
// that is a path or a query. One is enough. A bad signature can follow a key
// change, so it takes several from one source.
const (
	forgedToken   = "forged-token"
	tamperedToken = "tampered-token"
)

func tokenRules() []Rule {
	app := Match{Log: string(event.KindApp)}
	return []Rule{
		{ID: forgedToken, Name: "Forged token tried", Kind: forgedToken, Enabled: true, Severity: "high", Technique: "T1606",
			Next:  "Check that tokens are refused unless signed by the method and key you chose. If one was accepted, end all sessions.",
			Match: app, Per: "source", Count: "events", Window: 600, Threshold: 1},
		{ID: tamperedToken, Name: "Altered tokens refused", Kind: tamperedToken, Enabled: true, Severity: "medium", Technique: "T1550.001",
			Next:  "Check whether any token from this source was accepted, and that signing keys have not been exposed.",
			Match: app, Per: "source", Count: "events", Window: 600, Threshold: 5},
	}
}

var (
	// Characters no real key name needs, which reach for files or databases.
	oddKeyName = regexp.MustCompile(`\.\.|[/\\'"; |$<>]|(?i:\bunion\b)`)
	altered    = regexp.MustCompile(`(?i)signature|algorithm|\balg\b|unsigned|unknown[-_ ]?key|\bkid\b|malformed|tamper`)
	expired    = regexp.MustCompile(`(?i)expired`)
)

func unsigned(e store.Record) bool { return strings.EqualFold(e.Algorithm, "none") }

func forged(e store.Record) bool { return unsigned(e) || oddKeyName.MatchString(e.KeyID) }

func tampered(e store.Record) bool {
	return e.Result != event.Success && !forged(e) && !expired.MatchString(e.Reason) && altered.MatchString(e.Reason)
}

// tokenEpisodes counts the events that pass, and says what was wrong with them.
func tokenEpisodes(r Rule, events []store.Record, concerns func(store.Record) bool) ([]episode, int) {
	episodes, peak := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(i int, e store.Record) []any {
		if !concerns(e) || r.leftOut(e.Source) {
			return nil
		}
		return []any{i}
	})
	for i := range episodes {
		found := &episodes[i]
		for _, e := range found.events {
			if !concerns(e) {
				continue
			}
			var sign []string
			if e.Algorithm != "" {
				sign = append(sign, "method "+e.Algorithm)
			}
			if e.KeyID != "" {
				sign = append(sign, "key "+e.KeyID)
			}
			if e.Reason != "" {
				sign = append(sign, e.Reason)
			}
			if text := strings.Join(sign, ", "); len(found.examples) < maxSamples && !slices.Contains(found.examples, text) {
				found.examples = append(found.examples, text)
			}
			if e.Result == event.Success && len(found.found) < maxSamples && !slices.Contains(found.found, e.User) {
				found.found = append(found.found, e.User)
			}
		}
	}
	return episodes, peak
}

func init() {
	for id, concerns := range map[string]func(store.Record) bool{forgedToken: forged, tamperedToken: tampered} {
		kinds[id] = kind{relevant: concerns, counted: "tokens that could not have been issued by you", foundAs: "Accepted as",
			episodes: func(r Rule, events []store.Record) ([]episode, int) { return tokenEpisodes(r, events, concerns) }}
	}
	practices[forgedToken] = func(p *practiceSet) {
		p.token(true, 0, "203.0.113.90", "mallory", "failure", "", "none", "")
		p.token(true, time.Second, "203.0.113.90", "mallory", "failure", "unknown key", "HS256", "../../dev/null")
		normalTokens(p)
	}
	practices[tamperedToken] = func(p *practiceSet) {
		for i := range 8 {
			p.token(true, time.Duration(i)*time.Second, "203.0.113.91", "mallory", "failure", "bad signature", "HS256", "main")
		}
		normalTokens(p)
	}
}

// normalTokens is sessions expiring, and one old token after a key change.
func normalTokens(p *practiceSet) {
	for v := range 20 {
		source := "198.51.100." + string(rune('1'+v%9))
		for i := range 8 {
			p.token(false, time.Duration(v*60+i)*time.Second, source, "shopper", "failure", "token expired", "RS256", "2026-01")
		}
		p.token(false, time.Duration(v*60+30)*time.Second, source, "shopper", "failure", "unknown key", "RS256", "2025-12")
		p.token(false, time.Duration(v*60+40)*time.Second, source, "shopper", "success", "", "RS256", "2026-01")
	}
}

func (p *practiceSet) token(hostile bool, at time.Duration, source, user, result, reason, algorithm, key string) {
	p.add(hostile, at, source, store.Record{Kind: "app", User: user, Action: "token", Result: result, Reason: reason, Algorithm: algorithm, KeyID: key})
}
