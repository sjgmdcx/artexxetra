package detect

import (
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/cloudlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A Kubernetes audit log is a cloud audit log: the rules about an identity
// behaving unlike itself apply to it as they are. These add the things that are
// worth telling the first time.
const (
	kubeSelfCheck  = "kube-permission-check"
	kubeShell      = "kube-service-shell"
	kubeAnonymous  = "kube-anonymous"
	kubePrivileged = "kube-privileged"
	kubeAdmin      = "kube-cluster-admin"
	anonymousUser  = "system:anonymous"
)

func serviceAccount(e store.Record) bool { return strings.HasPrefix(e.User, "system:serviceaccount:") }

// kubeMatches says which calls each rule is about.
var kubeMatches = map[string]func(store.Record) bool{
	// An application's own account asking what it may do is what someone does
	// after taking its token. People and dashboards do it all day.
	kubeSelfCheck: func(e store.Record) bool {
		return serviceAccount(e) && (e.Action == "k8s:create selfsubjectaccessreviews" || e.Action == "k8s:create selfsubjectrulesreviews")
	},
	kubeShell: func(e store.Record) bool {
		return serviceAccount(e) && success(e) && (strings.HasSuffix(e.Action, " pods/exec") || strings.HasSuffix(e.Action, " pods/attach"))
	},
	kubeAnonymous: func(e store.Record) bool {
		return e.User == anonymousUser && success(e) && strings.HasPrefix(e.Action, "k8s:")
	},
	kubePrivileged: func(e store.Record) bool { return success(e) && strings.HasSuffix(e.Action, cloudlog.Privileged) },
	kubeAdmin:      func(e store.Record) bool { return success(e) && strings.HasSuffix(e.Action, cloudlog.ClusterAdmin) },
}

func kubeRules() []Rule {
	rule := func(id, name, severity, technique, next string) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: severity, Technique: technique, Next: next,
			Match: Match{Log: string(event.KindCloud)}, Per: "account", Count: "events", Window: 600, Threshold: 1}
	}
	return []Rule{
		rule(kubeSelfCheck, "Service account checking what it may do", "medium", "T1613",
			"Check the pod that uses this account. If it has no reason to ask, treat its token as stolen."),
		rule(kubeShell, "Service account opened a shell in a pod", "high", "T1609",
			"If it isn't a deployment tool you know, delete the pod that holds the token and see what ran."),
		rule(kubeAnonymous, "Kubernetes answered someone not signed in", "critical", "T1190",
			"Remove the role bound to system:anonymous or system:unauthenticated, then see what was read."),
		rule(kubePrivileged, "Workload given control of its node", "high", "T1611",
			"Check you meant to run it. If not, delete it and treat its node as taken."),
		rule(kubeAdmin, "Cluster administrator rights given", "critical", "T1098.006",
			"If nobody you know did this, delete the binding and see what the account did since."),
	}
}

// atOnce judges calls that are worth telling by themselves.
func atOnce(matches func(store.Record) bool) kind {
	return kind{
		relevant: matches,
		counted:  "calls",
		episodes: func(r Rule, events []store.Record) ([]episode, int) {
			episodes, peak := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(i int, e store.Record) []any {
				if matches(e) && !r.leftOut(e.Source) {
					return []any{i}
				}
				return nil
			})
			for i := range episodes {
				found := &episodes[i]
				found.examples = []string{}
				for _, e := range found.events {
					if text := strings.TrimSpace(e.Action + " " + e.Path); len(found.examples) < maxSamples && !slices.Contains(found.examples, text) {
						found.examples = append(found.examples, text)
					}
				}
			}
			return episodes, peak
		},
	}
}

func init() {
	for id, matches := range kubeMatches {
		kinds[id] = atOnce(matches)
		practices[id] = func(p *practiceSet) {
			call := func(hostile bool, at time.Duration, source, user, action string) {
				p.add(hostile, at, source, store.Record{Kind: "cloud", User: user, Action: action, Result: event.Success})
			}
			const taken = "system:serviceaccount:shop:web"
			attacker := taken
			if id == kubeAnonymous {
				attacker = anonymousUser
			}
			call(true, 0, "203.0.113.80", attacker, map[string]string{
				kubeSelfCheck: "k8s:create selfsubjectrulesreviews", kubeShell: "k8s:create pods/exec", kubeAnonymous: "k8s:list secrets",
				kubePrivileged: "k8s:create pods" + cloudlog.Privileged, kubeAdmin: "k8s:create clusterrolebindings" + cloudlog.ClusterAdmin,
			}[id])
			for i := range 4 {
				at := time.Duration(i) * time.Minute
				call(false, at, "198.51.100.9", "sam@example.com", "k8s:create selfsubjectaccessreviews")
				call(false, at, "198.51.100.9", "sam@example.com", "k8s:create pods/exec")
				call(false, at, "198.51.100.10", "system:serviceaccount:shop:web", "k8s:get configmaps")
				call(false, at, "198.51.100.11", "system:serviceaccount:ci:deploy", "k8s:create pods")
			}
		}
	}
}
