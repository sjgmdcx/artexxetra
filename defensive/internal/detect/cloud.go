package detect

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A stolen cloud key shows as the identity doing things it never did, from
// somewhere it never was (ATT&CK T1078.004). ARTEX operators have gone from a
// web shell to hundreds of API calls within half an hour.
//
// A new address alone says nothing: people move, and each run of a pipeline may
// come from another one. So a scheduled job or deployment is left alone for doing
// what it has always done, wherever it runs from. The limits come from
// reasoning, not from a lab run.
const (
	cloudNewActions    = "cloud-new-actions"
	cloudNewCredential = "cloud-new-credential"
	cloudRefused       = "cloud-refused"
	cloudBurst         = "cloud-burst"
	// An identity seen at more places than this moves about, so calls from a new
	// one are not a burst worth telling.
	settledPlaces = 2
)

// Calls that leave the caller, or someone else, with another way in.
var makesCredential = []string{"iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:CreateUser",
	"iam:CreateServiceSpecificCredential", "iam:AttachUserPolicy", "iam:PutUserPolicy", "sts:GetFederationToken",
	// Azure: a role granted to someone. Google Cloud: a service account key, a
	// new service account, or a project's policy changed.
	"azure:Microsoft.Authorization/roleAssignments/write",
	"gcp:iam:CreateServiceAccountKey", "gcp:iam:CreateServiceAccount", "gcp:cloudresourcemanager:SetIamPolicy"}

func cloudRules() []Rule {
	rule := func(id, name, severity, technique, next string, window, threshold, learn int) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: severity, Technique: technique, Next: next,
			Match: Match{Log: string(event.KindCloud)}, Per: "account", Count: "events", Window: window, Threshold: threshold, LearnDays: learn}
	}
	const revoke = "If nobody you know did this, deactivate the key or end the role's sessions, then see what it changed."
	return []Rule{
		rule(cloudNewActions, "Cloud identity doing new things from a new place", "high", "T1078.004", revoke, 1800, 5, 7),
		rule(cloudNewCredential, "Cloud credentials made from a new place", "critical", "T1098.001",
			"If nobody you know did this, delete what was made, then deactivate the key that made it.", 3600, 1, 7),
		rule(cloudRefused, "Cloud key refused again and again", "medium", "T1580",
			"Something is trying what this key can do. Check who holds it.", 600, 10, 0),
		rule(cloudBurst, "Burst of cloud calls from a new place", "high", "T1078.004", revoke, 1800, 100, 7),
	}
}

// cloudLoad reads an identity's history only for the rules, and the calls, that
// need it.
func cloudLoad(r Rule, fresh []store.Record, read func(time.Time) ([]store.Record, error)) ([]store.Record, error) {
	switch {
	case r.Kind == cloudRefused:
		if !slices.ContainsFunc(fresh, func(e store.Record) bool { return e.Result == event.Denied }) {
			return nil, nil
		}
		return read(fresh[0].Time.Add(-time.Duration(r.Window) * time.Second))
	case r.Kind == cloudNewCredential && !slices.ContainsFunc(fresh, func(e store.Record) bool { return slices.Contains(makesCredential, e.Action) }):
		return nil, nil
	}
	return read(time.Time{})
}

// cloudEpisodes judges one identity's calls, which must be in time order.
func cloudEpisodes(r Rule, learned time.Time, events []store.Record) []episode {
	places, actions := map[netip.Prefix]bool{}, map[string]bool{}
	old := 0 // events already counted as usual
	keys := func(i int, e store.Record) []any {
		for ; old < len(events) && events[old].Time.Before(e.Time.Add(-usualAfter)); old++ {
			if p := events[old]; p.Source.IsValid() {
				places[store.ActorPrefix(p.Source)] = true
				actions[p.Action] = true
			}
		}
		// Calls with no address are AWS acting for someone.
		if !e.Source.IsValid() || r.leftOut(e.Source) {
			return nil
		}
		if r.Kind == cloudRefused {
			if e.Result == event.Denied {
				return []any{e.Action}
			}
			return nil
		}
		// Only an identity with a past can do something new.
		if e.Time.Before(learned) || len(places) == 0 || places[store.ActorPrefix(e.Source)] {
			return nil
		}
		switch r.Kind {
		case cloudNewActions:
			if !actions[e.Action] {
				return []any{e.Action}
			}
		case cloudNewCredential:
			if !actions[e.Action] && success(e) && slices.Contains(makesCredential, e.Action) {
				return []any{e.Action}
			}
		case cloudBurst:
			if len(places) <= settledPlaces {
				return []any{i}
			}
		}
		return nil
	}
	episodes, _ := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, keys)
	for i := range episodes {
		found := &episodes[i]
		// The episode holds every event of its window that counted.
		found.examples = []string{}
		for _, e := range found.events {
			if len(found.examples) < maxSamples && !slices.Contains(found.examples, e.Action) {
				found.examples = append(found.examples, e.Action)
			}
		}
	}
	return episodes
}

func init() {
	for id, counted := range map[string]string{
		cloudNewActions: "actions it had not used before", cloudNewCredential: "kinds of credential change",
		cloudRefused: "different actions refused", cloudBurst: "calls",
	} {
		kinds[id] = kind{counted: counted}
		queryRules[id] = func(ctx context.Context, s *store.Store, r Rule) error {
			return checkHistory(ctx, s, r, event.KindCloud, cloudLoad, cloudEpisodes)
		}
	}
}
