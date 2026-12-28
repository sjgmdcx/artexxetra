package detect

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/replay/align"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Traffic says what to try a rule on.
type Traffic struct {
	// Practice uses made-up traffic. Otherwise it is our own logs, where the
	// attacks are what imported ARTEX runs sent and whatever Attackers sent.
	Practice  bool     `json:"practice"`
	Attackers []string `json:"attackers,omitempty"` // addresses or networks
}

const (
	workbenchDays   = 7
	workbenchEvents = 200_000
	testEvents      = 500
	// A rule about a whole site needs more, to show many addresses.
	hostTestEvents = 2000
)

// load returns the events to try a rule on, and which of them are attacks.
func (t Traffic) load(ctx context.Context, s *store.Store, r Rule) (events []store.Record, attack []bool, warnings []string, err error) {
	warnings = []string{}
	if t.Practice {
		events, attack = practiceFor(r.ID)
		slices.SortStableFunc(events, func(a, b store.Record) int { return a.Time.Compare(b.Time) })
		// Sorting moved the events, and ids say where each one was.
		ordered := make([]bool, len(attack))
		for i, e := range events {
			ordered[i] = attack[e.ID-1]
		}
		return events, ordered, warnings, nil
	}
	var networks []netip.Prefix
	for _, text := range t.Attackers {
		p, err := netip.ParsePrefix(text)
		if a, err2 := netip.ParseAddr(text); err2 == nil {
			p, err = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
		}
		if err != nil {
			return nil, nil, nil, InputError{fmt.Sprintf("%q is not an address or a network", text)}
		}
		networks = append(networks, p.Masked())
	}
	events, err = s.Records(ctx, store.Records{From: time.Now().Add(-workbenchDays * 24 * time.Hour), Limit: workbenchEvents, Exists: true})
	if err != nil {
		return nil, nil, nil, err
	}
	if len(events) == workbenchEvents {
		warnings = append(warnings, fmt.Sprintf("Only the newest %d events were used.", workbenchEvents))
	}
	runs, err := s.Runs(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	fromRuns := map[int64]bool{}
	for _, summary := range runs {
		run, err := s.RunSteps(ctx, summary.ID)
		if err != nil {
			return nil, nil, nil, err
		}
		aligned, err := align.Run(ctx, s, run, nil)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, m := range aligned.Matches {
			fromRuns[m.Logged.ID] = true
		}
	}
	// An application event is part of a run when its address is one the run used.
	artexSources := map[netip.Addr]bool{}
	for _, e := range events {
		if fromRuns[e.ID] {
			artexSources[e.Source] = true
		}
	}
	attack = make([]bool, len(events))
	for i, e := range events {
		attack[i] = fromRuns[e.ID] || e.Kind == "app" && artexSources[e.Source] ||
			slices.ContainsFunc(networks, func(p netip.Prefix) bool { return p.Contains(e.Source) })
	}
	return events, attack, warnings, nil
}

// InputError is a mistake by the person, which can be shown to them.
type InputError struct{ Message string }

func (e InputError) Error() string { return e.Message }

// judged is what a rule made of one group.
type judged struct {
	group    group
	hostile  bool
	events   []store.Record
	peak     int // the most a count rule saw in one window
	episodes []episode
}

// judgeAll runs a rule over every group that has events it looks at.
func judgeAll(r Rule, events []store.Record, attack []bool) []judged {
	exists := map[[2]string]bool{}
	for _, e := range events {
		if e.Kind == "web" && e.Status >= 200 && e.Status < 300 {
			exists[[2]string{e.Host, e.Path}] = true
		}
	}
	// Our own logs already say which paths have worked. Made-up and saved
	// traffic is worked out from itself.
	events = slices.Clone(events)
	for i, e := range events {
		events[i].Exists = e.Exists || exists[[2]string{e.Host, e.Path}]
	}
	var all []*judged
	groups := map[group]*judged{}
	for i, e := range events {
		g, ok := r.groupOf(e)
		if !ok || !r.Match.matches(e) || r.Kind == KindPaths && e.Path == "" {
			continue
		}
		j := groups[g]
		if j == nil {
			j = &judged{group: g}
			groups[g] = j
			all = append(all, j)
		}
		j.events = append(j.events, e)
		j.hostile = j.hostile || attack[i]
	}
	out := make([]judged, len(all))
	for i, j := range all {
		if r.Kind == KindPaths {
			requests := make([]store.Request, len(j.events))
			for k, e := range j.events {
				requests[k] = store.Request{Time: e.Time, Path: e.Path, Referer: e.Referer, Status: e.Status,
					Exists: e.Status >= 200 && e.Status < 300 || e.Status == 304 || e.Exists}
			}
			for _, found := range findPathGuessing(requests, r.limits()) {
				j.episodes = append(j.episodes, episode{first: found.first, last: found.last, triggered: found.triggered})
			}
		} else {
			j.episodes, j.peak = r.run(j.events)
		}
		out[i] = *j
	}
	if r.Per == "host" {
		return split(r, out, attack, events)
	}
	return out
}

// split judges a rule about a whole site by the addresses or accounts on it: an
// actor is caught when an episode holds any of its events.
func split(r Rule, hosts []judged, attack []bool, events []store.Record) []judged {
	by := Rule{Per: cmp.Or(kinds[r.Kind].actor, "source")}
	hostile := map[int64]bool{}
	for i, e := range events {
		hostile[e.ID] = attack[i]
	}
	var out []*judged
	for _, host := range hosts {
		actors := map[group]*judged{}
		for _, e := range host.events {
			g, ok := by.groupOf(e)
			if !ok {
				continue
			}
			if actors[g] == nil {
				actors[g] = &judged{group: g}
				out = append(out, actors[g])
			}
			actors[g].events = append(actors[g].events, e)
			actors[g].hostile = actors[g].hostile || hostile[e.ID]
		}
		for _, found := range host.episodes {
			counted := map[group]bool{}
			for _, e := range found.events {
				if g, ok := by.groupOf(e); ok && !counted[g] && actors[g] != nil {
					counted[g] = true
					actors[g].episodes = append(actors[g].episodes, found)
				}
			}
		}
	}
	all := make([]judged, len(out))
	for i, j := range out {
		all[i] = *j
	}
	return all
}

// Point is what the rule would do at one limit.
type Point struct {
	Threshold   int `json:"threshold"`
	Caught      int `json:"caught"`
	FalseAlarms int `json:"falseAlarms"`
}

// Result is how a rule does on some traffic.
type Result struct {
	Events      int      `json:"events"`
	Attacks     int      `json:"attacks"` // attacking actors that did anything the rule looks at
	Caught      int      `json:"caught"`
	Normal      int      `json:"normal"` // other actors
	FalseAlarms int      `json:"falseAlarms"`
	Missed      []string `json:"missed"`  // some attackers not caught
	Flagged     []string `json:"flagged"` // some others that were
	Points      []Point  `json:"points"`  // the same at other limits
	Warnings    []string `json:"warnings"`
}

func tally(all []judged) (p Point) {
	for _, j := range all {
		switch {
		case len(j.episodes) == 0:
		case j.hostile:
			p.Caught++
		default:
			p.FalseAlarms++
		}
	}
	return p
}

// at returns the rule with another limit. Path guessing's two limits move together.
func (r Rule) at(threshold int) Rule {
	if r.Kind == KindPaths {
		r.LongThreshold = max(1, threshold*r.LongThreshold/r.Threshold)
	}
	r.Threshold = threshold
	return r
}

// limitsToShow are spread around the rule's own limit, which is always among them.
func limitsToShow(limit int) []int {
	var out []int
	for _, tenths := range []int{2, 5, 8, 10, 15, 20, 30, 50} {
		out = append(out, max(1, min(10000, limit*tenths/10)))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Try shows what a rule would catch and falsely flag, without saving it.
func Try(ctx context.Context, s *store.Store, r Rule, t Traffic) (*Result, error) {
	if err := r.Validate(); err != nil {
		return nil, InputError{err.Error()}
	}
	if r.fixed() {
		return nil, InputError{"This rule can't be tried on traffic."}
	}
	events, attack, warnings, err := t.load(ctx, s, r)
	if err != nil {
		return nil, err
	}
	all := judgeAll(r, events, attack)
	now := tally(all)
	out := &Result{Events: len(events), Caught: now.Caught, FalseAlarms: now.FalseAlarms, Missed: []string{}, Flagged: []string{}, Warnings: warnings}
	for _, j := range all {
		name := j.group.name() + " on " + j.group.host
		if j.hostile {
			out.Attacks++
			if len(j.episodes) == 0 && len(out.Missed) < maxSamples {
				out.Missed = append(out.Missed, name)
			}
		} else {
			out.Normal++
			if len(j.episodes) > 0 && len(out.Flagged) < maxSamples {
				out.Flagged = append(out.Flagged, name)
			}
		}
	}
	for _, limit := range limitsToShow(r.Threshold) {
		p := tally(judgeAll(r.at(limit), events, attack))
		p.Threshold = limit
		out.Points = append(out.Points, p)
	}
	if out.Attacks == 0 {
		out.Warnings = append(out.Warnings, "No attack traffic here for this rule. Import a run, name an attacking address, or use the practice traffic.")
	}
	return out, nil
}

// Tests are the two cases saved with a rule.
type Tests struct {
	Attack []store.Record `json:"attack"` // the rule must fire
	Normal []store.Record `json:"normal"` // the rule must stay quiet
}

// Pass reports whether the rule still does both.
func (t Tests) Pass(r Rule) bool {
	fires := func(events []store.Record) bool {
		return slices.ContainsFunc(judgeAll(r, events, make([]bool, len(events))), func(j judged) bool { return len(j.episodes) > 0 })
	}
	return len(t.Attack) > 0 && len(t.Normal) > 0 && fires(t.Attack) && !fires(t.Normal)
}

// makeTests takes an attack the rule catches, and the normal actor who came
// closest to setting it off.
func makeTests(r Rule, all []judged) (Tests, error) {
	var t Tests
	closest := -1
	for _, j := range all {
		switch {
		case j.hostile && len(j.episodes) > 0 && t.Attack == nil:
			// The events up to and just after the rule fired.
			end, _ := slices.BinarySearchFunc(j.events, j.episodes[0].triggered.Add(time.Microsecond), func(e store.Record, at time.Time) int { return e.Time.Compare(at) })
			t.Attack = j.events[max(0, end-testEvents):end]
		case !j.hostile && len(j.episodes) == 0:
			if score := cmp.Or(j.peak, len(j.events)); score > closest {
				closest, t.Normal = score, j.events[max(0, len(j.events)-testEvents):]
			}
		}
	}
	return checked(r, t)
}

// testsFrom takes a rule's tests from traffic. A rule about a whole site needs
// everyone's events, not one actor's.
func testsFrom(r Rule, events []store.Record, attack []bool) (Tests, error) {
	all := judgeAll(r, events, attack)
	if r.Per != "host" {
		return makeTests(r, all)
	}
	var t Tests
	var caught judged
	for _, j := range all {
		if j.hostile && len(j.episodes) > 0 {
			caught = j
			break
		}
	}
	if len(caught.episodes) > 0 {
		var normal []store.Record
		for i, e := range events {
			if e.Host == caught.group.host && e.Kind == r.Match.Log {
				if !e.Time.After(caught.episodes[0].triggered) {
					t.Attack = append(t.Attack, e)
				}
				if !attack[i] {
					normal = append(normal, e)
				}
			}
		}
		t.Attack = t.Attack[max(0, len(t.Attack)-hostTestEvents):]
		t.Normal = normal[max(0, len(normal)-hostTestEvents):]
	}
	return checked(r, t)
}

// checked anonymises tests and makes sure the rule passes them.
func checked(r Rule, t Tests) (Tests, error) {
	switch {
	case t.Attack == nil:
		return t, InputError{"Not saved. The rule catches no attack in this traffic, so it cannot be given an attack test."}
	case t.Normal == nil:
		return t, InputError{"Not saved. There is no normal traffic that the rule leaves alone, so it cannot be given a normal test."}
	}
	t.Attack, t.Normal = anonymise(r, t.Attack), anonymise(r, t.Normal)
	if !t.Pass(r) {
		return t, InputError{"Not saved. The traffic is too large to keep as a test. Use a shorter window or the practice traffic."}
	}
	return t, nil
}

// anonymise replaces who and where, because tests are kept long after the logs
// they came from are deleted. Events that matched stay matched.
func anonymise(r Rule, events []store.Record) []store.Record {
	sources, users, hosts := map[netip.Addr]netip.Addr{}, map[string]string{}, map[string]string{}
	out := slices.Clone(events)
	places := map[string]string{}
	for i := range out {
		e := &out[i]
		if _, ok := sources[e.Source]; !ok && !r.leftOut(e.Source) {
			n := len(sources) + 1
			sources[e.Source] = netip.AddrFrom4([4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)})
		}
		// An address the rule is told to leave alone must still be left alone.
		if !r.leftOut(e.Source) {
			e.Source = sources[e.Source]
		} else {
			e.Source = events[i].Source
		}
		if e.Destination != "" {
			if places[e.Destination] == "" {
				places[e.Destination] = fmt.Sprintf("machine-%d", len(places)+1)
			}
			e.Destination = places[e.Destination]
		}
		user := e.User
		for _, field := range []struct {
			value  *string
			names  map[string]string
			prefix string
		}{{&e.User, users, "account"}, {&e.Host, hosts, "site"}} {
			if *field.value == "" {
				continue
			}
			if field.names[*field.value] == "" {
				field.names[*field.value] = fmt.Sprintf("%s-%d", field.prefix, len(field.names)+1)
			}
			*field.value = field.names[*field.value]
		}
		// The Kubernetes rules judge what kind of account it was.
		if serviceAccount(store.Record{User: user}) {
			e.User = "system:serviceaccount:site:" + e.User
		}
		if r.exempt(user) || r.Kind == defaultAccounts && isDefaultName(user) || user == anonymousUser {
			e.User = user
		}
		e.Referer = ""
		// The part of a prompt or reply that gave it away can be personal.
		if e.Flag != "" {
			e.Note = ""
		}
		if keep := kinds[r.Kind].keepQuery; keep != nil {
			e.Query = keep(e.Query)
		} else {
			e.Query = ""
		}
	}
	return out
}

// newID makes a rule's permanent name from the name it was first given.
func newID(name string, taken []Saved) string {
	id := strings.Trim(strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, strings.ToLower(name)), "-")
	if id == "" {
		id = "rule"
	}
	free := id
	for n := 2; slices.ContainsFunc(taken, func(r Saved) bool { return r.ID == free }); n++ {
		free = fmt.Sprintf("%s-%d", id, n)
	}
	return free
}

// Save stores a new version of a rule, with tests taken from the traffic. A rule
// with no id is new. Turning a rule on or off keeps the tests it had.
func Save(ctx context.Context, s *store.Store, r Rule, t Traffic, note string) (string, error) {
	saved, err := Catalog(ctx, s)
	if err != nil {
		return "", err
	}
	var old *Saved
	if r.ID == "" {
		r.ID = newID(r.Name, saved)
		if r.isSigma() {
			return "", InputError{"Import a Sigma rule to make one."}
		}
		if r.Kind != KindChain {
			r.Kind = KindCount
		}
	} else {
		i := slices.IndexFunc(saved, func(other Saved) bool { return other.ID == r.ID })
		if i < 0 {
			return "", InputError{"There is no such rule."}
		}
		old = &saved[i]
		if old.Kind != r.Kind {
			return "", InputError{"A rule's kind cannot be changed."}
		}
	}
	if err := r.Validate(); err != nil {
		return "", InputError{err.Error()}
	}
	var tests Tests
	switched := old != nil && old.Version > 0
	if switched {
		was := old.Rule
		was.Enabled = r.Enabled
		before, _ := json.Marshal(was)
		after, _ := json.Marshal(r)
		switched = string(before) == string(after)
	}
	switch {
	case r.Kind == KindChain:
		// It reads no events, so there is no traffic to try it on. Its steps
		// must be rules there are.
		for _, step := range r.Steps {
			i := slices.IndexFunc(saved, func(other Saved) bool { return other.ID == step })
			if i < 0 || saved[i].Kind == KindChain {
				return "", InputError{"A step must be a rule that is not a chain."}
			}
		}
		r.Match, r.Per, r.Count, r.Threshold = Match{Log: "web"}, "source", "events", len(r.Steps)
	case r.isSigma():
		// What it looks for comes from its source, which is changed by
		// importing the rule again.
		if r.Sigma != old.Sigma {
			return "", InputError{"Import the rule again to change what it looks for."}
		}
		made, _, err := fromSigma(r.Sigma)
		if err != nil {
			return "", InputError{err.Error()}
		}
		r.Match, r.Per, r.Count, r.Window, r.Threshold = made.Match, made.Per, made.Count, made.Window, made.Threshold
	case r.fixed():
		// What it looks for is fixed, and its tests are in the code.
		built, _ := builtin(r.ID)
		r.Match, r.Threshold = built.Match, built.Threshold
	case switched:
		tests = old.tests
	default:
		events, attack, _, err := t.load(ctx, s, r)
		if err != nil {
			return "", err
		}
		if tests, err = testsFrom(r, events, attack); err != nil {
			return "", err
		}
	}
	return r.ID, store1(ctx, s, r, tests, note)
}

func store1(ctx context.Context, s *store.Store, r Rule, tests Tests, note string) error {
	definition, err1 := json.Marshal(r)
	saved, err2 := json.Marshal(tests)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	return s.AddRuleVersion(ctx, store.RuleVersion{Rule: r.ID, Definition: definition, Tests: saved, Note: note})
}

// Restore saves an earlier version again, as the newest. Version 0 is a built-in
// rule as it came.
func Restore(ctx context.Context, s *store.Store, id string, version int) error {
	note := fmt.Sprintf("Restored version %d", version)
	if rule, ok := builtin(id); ok && version == 0 {
		var tests Tests
		var err error
		if !rule.fixed() {
			tests, err = defaultTests(rule)
		}
		if err != nil {
			return err
		}
		return store1(ctx, s, rule, tests, "Restored the built-in rule")
	}
	versions, err := s.RuleVersions(ctx)
	if err != nil {
		return err
	}
	for _, v := range versions {
		if v.Rule == id && v.Version == version {
			v.Note = note
			return s.AddRuleVersion(ctx, v)
		}
	}
	return InputError{"There is no such version."}
}

func defaultTests(r Rule) (Tests, error) {
	events, attack, _, err := Traffic{Practice: true}.load(context.Background(), nil, r)
	if err != nil {
		return Tests{}, err
	}
	return testsFrom(r, events, attack)
}
