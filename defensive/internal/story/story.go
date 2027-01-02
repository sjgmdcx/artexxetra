// Package story joins alerts that look like steps of one attack. ARTEX plans
// several steps ahead: what it finds in one decides the next, and the next may
// come from somewhere else.
//
// Nothing is merged or stored. Each link says why it was made, and a person can
// split an alert off.
package story

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

const (
	// Alerts further apart than this are not linked.
	within = 24 * time.Hour
	// An address that this many accounts sign in from is shared, such as an
	// office, and says nothing about who did what.
	shared = 4
)

// Step is one alert in a story, with why it is there.
type Step struct {
	Alert int64    `json:"alert"`
	Why   []string `json:"why"`
}

// Story is alerts that are linked, directly or through one another.
type Story struct {
	Steps []Step `json:"steps"`
}

// The rule IDs below are those in internal/detect. A step gives something to a
// host when its rule shows the attacker has it, and a later step needs it when
// its rule can only have happened with it. Such a pair is linked even when the
// source changes, because the attacker carried the thing over.
var gives = map[string][]string{
	"secret-read":         {"secret"},
	"server-wrote-script": {"written file"},
	"callback":            {"server request"},
	"new-destination":     {"server request"},
}

var needs = map[string][]string{
	"forged-token":      {"secret"},
	"stolen-credential": {"secret"},
	"server-shell":      {"written file"},
	"metadata-access":   {"server request"},
}

// unlock is something given to, or needed on, one host.
type unlock struct{ what, host string }

// clues are what an alert can be linked by.
type clues struct {
	address                      string // empty when it is shared, or not one address
	accounts, sessions, machines map[string]bool
	gives, needs                 map[unlock]bool
}

func cluesOf(ctx context.Context, s *store.Store, a store.Alert) (clues, error) {
	c := clues{accounts: map[string]bool{}, sessions: map[string]bool{}, machines: map[string]bool{},
		gives: map[unlock]bool{}, needs: map[unlock]bool{}}
	if name, ok := strings.CutPrefix(a.Source, "account "); ok {
		c.accounts[name] = true
	}
	if p, ok := address(a.Source); ok {
		use, err := s.UseOf(ctx, p)
		if err != nil {
			return c, err
		}
		if use.SignedIn < shared {
			c.address = a.Source
		}
	}
	for _, d := range a.Evidence {
		if d.Machine != "" {
			c.machines[d.Machine] = true
		}
		if d.Host != "" {
			for _, what := range gives[d.Rule] {
				c.gives[unlock{what, d.Host}] = true
			}
			for _, what := range needs[d.Rule] {
				c.needs[unlock{what, d.Host}] = true
			}
		}
		if d.FoundAs == "Signed in" {
			for _, account := range d.Found {
				c.accounts[account] = true
			}
		}
		// Only what the alert's own address did is its own. An office's other
		// users are not.
		p, ok := address(d.Source)
		if !ok || c.address == "" {
			continue
		}
		accounts, sessions, err := s.SignedInDuring(ctx, p, d.Host, d.First, d.Last)
		if err != nil {
			return c, err
		}
		for _, account := range accounts {
			c.accounts[account] = true
		}
		for _, session := range sessions {
			c.sessions[session] = true
		}
	}
	return c, nil
}

func address(source string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(source); err == nil {
		return store.ActorPrefix(a), true
	}
	p, err := netip.ParsePrefix(source)
	return p, err == nil
}

// reasons says why two alerts belong together, if they do.
func reasons(a, b clues) []string {
	var why []string
	if a.address != "" && a.address == b.address {
		why = append(why, "the same address, "+a.address)
	}
	for _, shared := range []struct {
		a, b  map[string]bool
		words string
		name  bool
	}{{a.accounts, b.accounts, "the account ", true}, {a.machines, b.machines, "the machine ", true}, {a.sessions, b.sessions, "the same session", false}} {
		var both []string
		for key := range shared.a {
			if shared.b[key] {
				both = append(both, key)
			}
		}
		slices.Sort(both)
		for _, key := range both {
			if !shared.name {
				why = append(why, shared.words)
				break
			}
			why = append(why, shared.words+key)
		}
	}
	// Only a step that comes first can give what a later one needs. Link passes
	// them in time order.
	var passed []unlock
	for u := range a.gives {
		if b.needs[u] {
			passed = append(passed, u)
		}
	}
	slices.SortFunc(passed, func(x, y unlock) int {
		return cmp.Or(strings.Compare(x.host, y.host), strings.Compare(x.what, y.what))
	})
	for _, u := range passed {
		why = append(why, fmt.Sprintf("%s on %s passed to the next step", u.what, u.host))
	}
	return why
}

func apartInTime(a, b store.Alert) bool {
	return a.First.Sub(b.Last) > within || b.First.Sub(a.Last) > within
}

// Link returns the stories among these alerts, each of two or more, latest
// first. Alerts a person split off are left alone.
func Link(ctx context.Context, s *store.Store, alerts []store.Alert) ([]Story, error) {
	apart, err := s.Apart(ctx)
	if err != nil {
		return nil, err
	}
	alerts = slices.DeleteFunc(slices.Clone(alerts), func(a store.Alert) bool { return apart[a.ID] })
	slices.SortFunc(alerts, func(a, b store.Alert) int { return a.First.Compare(b.First) })
	known := make([]clues, len(alerts))
	for i, a := range alerts {
		if known[i], err = cluesOf(ctx, s, a); err != nil {
			return nil, err
		}
	}
	parent := make([]int, len(alerts))
	for i := range parent {
		parent[i] = i
	}
	var root func(int) int
	root = func(i int) int {
		if parent[i] != i {
			parent[i] = root(parent[i])
		}
		return parent[i]
	}
	why := make([][]string, len(alerts))
	for i := range alerts {
		for j := range i {
			if apartInTime(alerts[i], alerts[j]) {
				continue
			}
			found := reasons(known[j], known[i])
			if len(found) == 0 {
				continue
			}
			parent[root(i)] = root(j)
			for _, reason := range found {
				for _, k := range []int{i, j} {
					if !slices.Contains(why[k], reason) {
						why[k] = append(why[k], reason)
					}
				}
			}
		}
	}
	groups := map[int][]Step{}
	var order []int
	for i, a := range alerts {
		r := root(i)
		if groups[r] == nil {
			order = append(order, r)
		}
		groups[r] = append(groups[r], Step{a.ID, why[i]})
	}
	stories := []Story{}
	for _, r := range slices.Backward(order) {
		if len(groups[r]) > 1 {
			stories = append(stories, Story{groups[r]})
		}
	}
	return stories, nil
}
