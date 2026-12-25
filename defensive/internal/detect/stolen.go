package detect

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A stolen credential shows as a sign-in from a new place after a file that
// holds secrets was handed out (ATT&CK T1552.001, then T1078). ARTEX saves what
// it finds and passes it to later steps.
//
// People change address all the time, so a new place alone says nothing. It
// counts when it is the address that took the file, or when the account is one
// that has always signed in from the same one or two places, as service accounts
// do. The limits come from reasoning about that. They have not been tuned on a
// lab run.
const (
	stolenCredential = "stolen-credential"
	exposedFor       = 7 * 24 * time.Hour
	steadySignIns    = 5 // sign-ins before an account can be called settled
	steadyPlaces     = 2
)

var secretFile = regexp.MustCompile(`(?i)(?:^|/)(?:\.env(?:\.[\w.-]+)?|\.git/config|\.git-credentials|\.aws/credentials|\.htpasswd|\.npmrc|id_(?:rsa|ed25519|ecdsa)|wp-config\.php[.~][\w.~-]+|docker-compose\.ya?ml|[^/]+\.(?:pem|key|kdbx|sql|bak|old)(?:\.(?:gz|zip))?)$`)

func stolenRules() []Rule {
	return []Rule{{ID: stolenCredential, Name: "New place signed in after a secret file was taken", Kind: stolenCredential, Enabled: true,
		Severity: "high", Technique: "T1078",
		Next:  "Treat the secrets in that file as stolen: change them all, end this account's sessions and remove the file.",
		Match: Match{Log: string(event.KindApp)}, Per: "account", Count: "events", Window: int(exposedFor / time.Second / 7), Threshold: 1}}
}

// queryRules look across sites and logs, so they can't be judged one group at a
// time, or tried on traffic.
var queryRules = map[string]func(context.Context, *store.Store, Rule) error{}

func init() {
	queryRules[stolenCredential] = checkStolen
	kinds[stolenCredential] = kind{}
}

// eachNew passes each new event of one kind to look, in the order stored,
// stopping at one that is too recent to judge.
func eachNew(ctx context.Context, s *store.Store, progress string, kind event.Kind, ready time.Time, look func(store.Record) error) error {
	after, err := s.RuleProgress(ctx, progress)
	if err != nil {
		return err
	}
	last, err := s.LastEvent(ctx)
	if err != nil {
		return err
	}
	for after < last {
		upTo := min(after+batchSize, last)
		records, err := s.Records(ctx, store.Records{After: after, UpTo: upTo, Kind: string(kind)})
		if err != nil {
			return err
		}
		// Records come in time order. Stop before the first stored one that is
		// too recent, so that none is passed over.
		for _, e := range records {
			if !ready.IsZero() && e.Time.After(ready) && e.Time.Before(time.Now().Add(5*time.Minute)) {
				upTo = min(upTo, e.ID-1)
			}
		}
		for _, e := range records {
			if e.ID <= upTo {
				if err := look(e); err != nil {
					return err
				}
			}
		}
		if upTo <= after {
			return nil
		}
		if err := s.SetRuleProgress(ctx, progress, upTo); err != nil {
			return err
		}
		after = upTo
	}
	return nil
}

func checkStolen(ctx context.Context, s *store.Store, r Rule) error {
	// First note which secret files were handed out, and to whom.
	err := eachNew(ctx, s, r.ID+"/web", event.KindWeb, time.Time{}, func(e store.Record) error {
		if (e.Status != 200 && e.Status != 206) || e.Method != "GET" || !secretFile.MatchString(e.Path) ||
			r.leftOut(e.Source) || r.allowed(e.Path) {
			return nil
		}
		// One entry for each taker, file and day.
		key := store.ActorPrefix(e.Source).String() + " " + e.Time.Format(time.DateOnly) + " " + e.Path
		_, _, err := s.Remember(ctx, r.ID, e.Host, key, e.Time)
		return err
	})
	if err != nil {
		return err
	}
	return eachNew(ctx, s, r.ID, event.KindApp, time.Now().Add(-settle), func(e store.Record) error {
		if e.Action != "sign-in" || !success(e) || r.leftOut(e.Source) || r.allowed(e.User) {
			return nil
		}
		// A sign-in within the window of being served is as early as theft gets.
		exposed, err := s.Remembered(ctx, r.ID, e.Time.Add(-exposedFor), e.Time)
		if err != nil || len(exposed) == 0 {
			return err
		}
		history, err := s.Records(ctx, store.Records{Kind: string(event.KindApp), User: e.User, To: e.Time.Add(-time.Microsecond)})
		if err != nil {
			return err
		}
		place := store.ActorPrefix(e.Source)
		places, signIns := map[netip.Prefix]bool{}, 0
		for _, old := range history {
			if old.Action == "sign-in" && success(old) {
				places[store.ActorPrefix(old.Source)] = true
				signIns++
			}
		}
		if places[place] {
			return nil
		}
		var taken []string
		byTaker := false
		for _, x := range exposed {
			taker, rest, _ := strings.Cut(x.Key, " ")
			_, path, _ := strings.Cut(rest, " ")
			same := taker == place.String()
			if same && !byTaker {
				byTaker, taken = true, nil // the taker's files are the ones to show
			}
			if same == byTaker && len(taken) < maxSamples {
				taken = append(taken, fmt.Sprintf("%s %s, taken by %s", x.Machine, path, strings.TrimSuffix(strings.TrimSuffix(taker, "/32"), "/128")))
			}
		}
		if !byTaker && (signIns < steadySignIns || len(places) > steadyPlaces) {
			return nil
		}
		source := place.String()
		if place.IsSingleIP() {
			source = place.Addr().String()
		}
		d := store.Detection{Rule: r.ID, Source: source, Host: e.Host, First: e.Time, Last: e.Time, Triggered: e.Time}
		d.Technique, d.Requests, d.Count, d.Counted = r.Technique, 1, len(taken), "secret files taken before this sign-in"
		d.Examples, d.Found, d.FoundAs, d.Addresses = taken, []string{e.User}, "Signed in", []string{e.Source.String()}
		known, err := s.Overlapping(ctx, d)
		if err != nil {
			return err
		}
		return s.SaveDetection(ctx, d, known)
	})
}
