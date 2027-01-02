package detect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Kinds of rule.
const (
	KindPaths = "paths" // path guessing, which is built in
	KindCount = "count" // one actor does something too often
	// Every other kind is built in, and is listed in kinds.
)

// Severities, least first.
var Severities = []string{"low", "medium", "high", "critical"}

// Match selects the events a count rule looks at. Empty fields match everything.
type Match struct {
	Log          string `json:"log"` // web or app
	Method       string `json:"method,omitempty"`
	PathContains string `json:"pathContains,omitempty"`
	Statuses     []int  `json:"statuses,omitempty"`
	Action       string `json:"action,omitempty"`
	Result       string `json:"result,omitempty"`
	Flag         string `json:"flag,omitempty"` // what was wrong with a text
}

// Rule is one detection rule. A count rule fires when, for one source or account
// on one site, the matching events in the window reach the threshold.
type Rule struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Enabled   bool   `json:"enabled"`
	Severity  string `json:"severity"`
	Technique string `json:"technique,omitempty"` // MITRE ATT&CK
	Next      string `json:"next"`                // the one step to suggest

	Match  Match  `json:"match"`
	Per    string `json:"per"`    // source or account
	Count  string `json:"count"`  // events, paths, accounts or objects
	Window int    `json:"window"` // seconds

	Threshold     int `json:"threshold"`
	LongThreshold int `json:"longThreshold,omitempty"` // path guessing over 24 hours
	Sources       int `json:"sources,omitempty"`       // addresses that must take part, for a rule about many of them
	LearnDays     int `json:"learnDays,omitempty"`     // days a host rule spends learning what is usual
	// Exempt are accounts that are meant to work across many records, such as
	// support staff. On a host rule they are expected programs, files and
	// destinations.
	Exempt []string `json:"exempt,omitempty"`
	// Decoys are the paths, accounts or records that a decoy rule watches.
	Decoys []string `json:"decoys,omitempty"`
	// Steps are the rules a chain rule joins, in order.
	Steps []string `json:"steps,omitempty"`
	// Cooldown is how long after a detection more of the same from the same
	// source joins it, rather than being a new one. In seconds.
	Cooldown int `json:"cooldown,omitempty"`
	// Sigma is the source of an imported Sigma rule, which also names its author.
	Sigma string `json:"sigma,omitempty"`
}

// cooled widens what a new detection is looked for in by the cooldown.
func (r Rule) cooled(d store.Detection) store.Detection {
	d.First = d.First.Add(-time.Duration(r.Cooldown) * time.Second)
	return d
}

// cools reports whether a cooldown can be set for the rule.
func (r Rule) cools() bool {
	return r.Kind == KindCount || r.Kind == KindPaths || r.Kind == KindChain
}

// stage is when in a check the rule runs.
func (r Rule) stage() int {
	switch {
	case r.isHealth():
		return 2
	case r.Kind == KindChain:
		return 1
	}
	return 0
}

// builtins are the rules that exist before anyone saves one, in the order shown.
func builtins() []Rule {
	return slices.Concat([]Rule{PathGuessing()}, mappingRules(), bodyRules(), injectionRules(), quoteRules(), batchRules(), delayRules(), accessRules(), replayRules(), passwordRules(), spreadRules(), disguiseRules(), outboundRules(), callbackRules(), takeoverRules(), decoyRules(), scanRules(), sensorRules(), tokenRules(), raceRules(), stolenRules(), rewriteRules(), markRules(), firewallRules(), trapRules(), intrusionRules(), windowsRules(), toolRules(), cloudRules(), dbRules(), deviceRules(), aiRules(), kubeRules(), adRules(), entraRules(), intelRules(), mcpRules(), gateRules(), chainRules(), healthRules())
}

// Builtins returns the rules that come with the program, as they came.
func Builtins() []Rule { return builtins() }

// Technique reports whether text is the form of an ATT&CK technique's number.
func Technique(text string) bool { return technique.MatchString(text) }

func builtin(id string) (Rule, bool) {
	all := builtins()
	i := slices.IndexFunc(all, func(r Rule) bool { return r.ID == id })
	if i < 0 {
		return Rule{}, false
	}
	return all[i], true
}

// PathGuessing is the built-in rule as it is before anyone tunes it.
func PathGuessing() Rule {
	return Rule{ID: pathGuessing, Name: "Path guessing", Kind: KindPaths, Enabled: true, Severity: "medium", Technique: "T1595.003",
		Next:  "Check that nothing on the Found list should be private, then block the source.",
		Match: Match{Log: "web"}, Per: "source", Count: "paths",
		Window: int(shortWindow / time.Second), Threshold: shortGuesses, LongThreshold: longGuesses}
}

func (r Rule) limits() limits {
	return limits{time.Duration(r.Window) * time.Second, r.Threshold, r.LongThreshold}
}

var technique = regexp.MustCompile(`^(T[0-9]{4}(\.[0-9]{3})?)?$`)

// Validate reports what is wrong with a rule, in words for the person writing it.
func (r Rule) Validate() error {
	short := func(s string, most int) bool { return utf8.RuneCountInString(s) <= most }
	built, isBuiltin := builtin(r.ID)
	_, custom := kinds[r.Kind]
	if r.isSigma() && !isBuiltin {
		return r.validateSigma()
	}
	switch {
	case r.Sigma != "":
		return errors.New("that kind of rule is not known")
	case strings.TrimSpace(r.Name) == "" || !short(r.Name, 80):
		return errors.New("give the rule a name of up to 80 characters")
	case r.Kind != KindCount && r.Kind != KindPaths && r.Kind != KindChain && !custom, isBuiltin && r.Kind != built.Kind, !isBuiltin && r.Kind != KindCount && r.Kind != KindChain:
		return errors.New("that kind of rule is not known")
	case !slices.Contains(Severities, r.Severity):
		return errors.New("severity must be low, medium, high or critical")
	case !technique.MatchString(r.Technique):
		return errors.New("an ATT&CK technique looks like T1110 or T1110.003")
	case strings.TrimSpace(r.Next) == "" || !short(r.Next, 200):
		return errors.New("suggest one next step, in up to 200 characters")
	case r.Cooldown < 0 || r.Cooldown > 30*86400:
		return errors.New("the cooldown must be from nothing to 30 days")
	case r.Cooldown > 0 && !r.cools():
		return errors.New("this rule has no cooldown")
	case r.Kind == KindChain:
		return r.validateChain()
	case r.Match.Log != string(event.KindWeb) && r.Match.Log != string(event.KindApp) && r.Match.Log != string(event.KindDevice) && !(custom && built.Match.Log == r.Match.Log):
		return errors.New("choose web, application or device events")
	case custom && (r.Per != built.Per || r.Match.Log != built.Match.Log):
		return errors.New("that cannot be changed for this rule")
	case !custom && r.Per != "source" && r.Per != "account":
		return errors.New("count per source or per account")
	case !slices.Contains([]string{"events", "paths", "accounts", "objects"}, r.Count):
		return errors.New("count events, paths, accounts or objects")
	case r.Kind == KindCount && (r.Window < 1 || r.Window > longestLong):
		return errors.New("the window must be from 1 second to 90 days")
	case r.Kind != KindCount && (r.Window < 1 || r.Window > 86400):
		return errors.New("the window must be from 1 second to 24 hours")
	case r.Threshold < 1 || r.Threshold > 10000:
		return errors.New("the limit must be from 1 to 10,000")
	case r.Kind == KindPaths && (r.LongThreshold < 1 || r.LongThreshold > 10000):
		return errors.New("the 24 hour limit must be from 1 to 10,000")
	case r.LearnDays < 0 || r.LearnDays > 30:
		return errors.New("the learning time must be from 0 to 30 days")
	case built.Sources > 0 && (r.Sources < 2 || r.Sources > 10000):
		return errors.New("the number of addresses must be from 2 to 10,000")
	case len(r.Match.Statuses) > 20 || !short(r.Match.Action, 80) || !short(r.Match.PathContains, 200) || !short(r.Match.Method, 20) || !short(r.Match.Result, 20) || !short(r.Match.Flag, 20):
		return errors.New("a filter is too long")
	case len(r.Exempt) > 100 || slices.ContainsFunc(r.Exempt, func(a string) bool { return !short(a, 200) }):
		return errors.New("name up to 100 exempt accounts")
	case len(r.Decoys) > 100 || slices.ContainsFunc(r.Decoys, func(a string) bool { return !short(a, 200) }):
		return errors.New("name up to 100 decoys")
	}
	return nil
}

func (m Match) matches(e store.Record) bool {
	return e.Kind == m.Log &&
		(m.Method == "" || strings.EqualFold(e.Method, m.Method)) &&
		(m.PathContains == "" || strings.Contains(e.Path, m.PathContains)) &&
		(len(m.Statuses) == 0 || slices.Contains(m.Statuses, e.Status)) &&
		(m.Action == "" || e.Action == m.Action) &&
		(m.Result == "" || e.Result == m.Result) &&
		(m.Flag == "" || e.Flag == m.Flag)
}

// fixed reports whether what a rule looks for is set by the code, or by names
// the person gives, so there is no traffic to try it on.
func (r Rule) fixed() bool {
	return r.onHost() || r.isDecoy() || r.isMark() || r.isFirewall() || r.isTrap() || r.isSensor() || r.Match.Flag != "" || queryRules[r.Kind] != nil || r.isSigma()
}

// Saved is a rule with its history.
type Saved struct {
	Rule
	Version  int                 `json:"version"` // 0 is a built-in rule nobody has changed
	Versions []store.RuleVersion `json:"versions"`
	tests    Tests
}

// Catalog returns the current version of every rule, with its history.
func Catalog(ctx context.Context, s *store.Store) ([]Saved, error) {
	versions, err := s.RuleVersions(ctx)
	if err != nil {
		return nil, err
	}
	all := []Saved{}
	place := map[string]int{}
	for _, rule := range builtins() {
		place[rule.ID] = len(all)
		all = append(all, Saved{Rule: rule, Versions: []store.RuleVersion{}})
	}
	for _, v := range versions {
		i, ok := place[v.Rule]
		if !ok {
			i = len(all)
			place[v.Rule] = i
			all = append(all, Saved{Versions: []store.RuleVersion{}})
		}
		var rule Rule
		var tests Tests
		if err := errors.Join(json.Unmarshal(v.Definition, &rule), json.Unmarshal(v.Tests, &tests)); err != nil {
			return nil, fmt.Errorf("saved rule %s: %w", v.Rule, err)
		}
		all[i].Rule, all[i].Version, all[i].tests = rule, v.Version, tests
		all[i].Versions = append(all[i].Versions, v)
	}
	return all, nil
}

// Rules returns the current version of every rule.
func Rules(ctx context.Context, s *store.Store) ([]Rule, error) {
	saved, err := Catalog(ctx, s)
	rules := make([]Rule, len(saved))
	for i, r := range saved {
		rules[i] = r.Rule
	}
	return rules, err
}
