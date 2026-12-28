package detect

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/intel"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Matching logs against threat intelligence that others share. An event is
// judged once, when it is first seen, against the indicators that were in force
// at the time it happened.
const (
	listedSource      = "intel-source"
	listedDestination = "intel-destination"
	listedPast        = "intel-past"
)

func intelRules() []Rule {
	rule := func(id, name, severity, technique, next string) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: severity, Technique: technique, Next: next,
			Per: "source", Count: "events", Window: 3600, Threshold: 1}
	}
	return []Rule{
		// First, so that it runs before the others have judged the latest events.
		rule(listedPast, "New intelligence matches past activity", "high", "",
			"This happened before the feed listed it, or before we had the feed. See what it did then and what followed."),
		rule(listedSource, "Listed address reached you", "medium", "",
			"Read what the feed says about it, then see what the address did. Block it if it has no business here."),
		rule(listedDestination, "Machine reached a listed address or domain", "high", "T1071",
			"Treat the machine as possibly taken over. Find the program that connected, and check the feed's reason."),
	}
}

func init() {
	for _, id := range []string{listedSource, listedDestination} {
		kinds[id] = kind{}
		queryRules[id] = checkIntel
	}
	kinds[listedPast] = kind{}
	queryRules[listedPast] = checkPast
}

// listed holds the indicators in a form that is quick to look up.
type listed struct {
	addresses map[netip.Prefix][]store.Indicator
	bits      []int // the lengths of those prefixes
	domains   map[string][]store.Indicator
}

func loadIndicators(ctx context.Context, s *store.Store) (listed, error) {
	l := listed{addresses: map[netip.Prefix][]store.Indicator{}, domains: map[string][]store.Indicator{}}
	// Old events are judged against what was in force then.
	all, err := s.Indicators(ctx, time.Now().Add(-intel.Lifetime))
	for _, i := range all {
		if i.Kind == intel.Domain {
			l.domains[i.Value] = append(l.domains[i.Value], i)
		} else if p, err := netip.ParsePrefix(i.Value); err == nil {
			l.addresses[p] = append(l.addresses[p], i)
			if !slices.Contains(l.bits, p.Bits()) {
				l.bits = append(l.bits, p.Bits())
			}
		}
	}
	return l, err
}

func inForce(all []store.Indicator, at time.Time, port int) (store.Indicator, bool) {
	for _, i := range all {
		if !at.Before(i.From) && at.Before(i.Until) && (i.Port == 0 || i.Port == port) {
			return i, true
		}
	}
	return store.Indicator{}, false
}

func (l listed) address(a netip.Addr, at time.Time, port int) (store.Indicator, bool) {
	a = a.Unmap()
	for _, bits := range l.bits {
		if p, err := a.Prefix(bits); err == nil {
			if i, ok := inForce(l.addresses[p], at, port); ok {
				return i, true
			}
		}
	}
	return store.Indicator{}, false
}

// name looks for the name, or a domain that it is under.
func (l listed) name(name string, at time.Time, port int) (store.Indicator, bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for strings.Contains(name, ".") {
		if i, ok := inForce(l.domains[name], at, port); ok {
			return i, true
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return store.Indicator{}, false
}

// hit is one event that matched.
type hit struct {
	source, host, machine string
	at                    time.Time
	shown, listed         string // what the log showed, and the indicator
	address               string
}

func saveListed(ctx context.Context, s *store.Store, r Rule, i store.Indicator, h hit) error {
	// One address reads better without its prefix length.
	value := i.Value
	if p, err := netip.ParsePrefix(value); err == nil && p.IsSingleIP() {
		value = p.Addr().String()
	}
	why := value + ", listed by " + i.Feed
	if i.Name != "" {
		why += " as " + fmt.Sprintf("%q", i.Name)
	}
	d := store.Detection{Rule: r.ID, Source: h.source, Host: h.host, First: h.at, Last: h.at, Triggered: h.at}
	d.Technique, d.Machine, d.FoundAs, d.Counted = r.Technique, h.machine, "Listed", "listed addresses and domains"
	d.Requests, d.Found, d.Examples = 1, []string{why}, []string{h.shown}
	if h.address != "" {
		d.Addresses = []string{h.address}
	}
	known, err := s.Overlapping(ctx, d)
	if err != nil {
		return err
	}
	join := func(into, more []string) []string {
		for _, text := range more {
			if len(into) < maxSamples && !slices.Contains(into, text) {
				into = append(into, text)
			}
		}
		return into
	}
	for _, old := range known {
		d.First, d.Triggered = earliest(d.First, old.First), earliest(d.Triggered, old.Triggered)
		d.Last = latest(d.Last, old.Last)
		d.Requests += old.Requests
		d.Found, d.Examples = join(old.Found, d.Found), join(old.Examples, d.Examples)
		d.Addresses = join(old.Addresses, d.Addresses)
	}
	d.Count = len(d.Found)
	return s.SaveDetection(ctx, d, known)
}

func sourceName(a netip.Addr) string {
	p := store.ActorPrefix(a)
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

func checkIntel(ctx context.Context, s *store.Store, r Rule) error {
	var l listed
	var loaded bool
	load := func() (err error) {
		if !loaded {
			l, err = loadIndicators(ctx, s)
			loaded = err == nil
		}
		return err
	}
	// Until there is something to match, events are left unjudged, so that the
	// first feed also covers what was collected before it.
	some, err := s.HasIndicators(ctx, time.Now().Add(-intel.Lifetime))
	if err != nil || !some {
		return err
	}
	exempt := func(value string) bool {
		return slices.ContainsFunc(r.Exempt, func(domain string) bool { return value == domain || strings.HasSuffix(value, "."+domain) })
	}
	err = eachNew(ctx, s, r.ID, "", time.Time{}, func(e store.Record) error {
		if err := load(); err != nil {
			return err
		}
		if e.Kind == string(event.KindHost) || r.leftOut(e.Source) {
			return nil // host events are read below
		}
		network := e.Kind == string(event.KindNet) || e.Kind == string(event.KindSensor)
		if r.ID == listedSource {
			// A connection the firewall dropped reached nothing.
			if !e.Source.IsValid() || e.Action == "dropped" {
				return nil
			}
			i, ok := l.address(e.Source, e.Time, 0)
			if !ok {
				return nil
			}
			shown := e.Kind + " event on " + e.Host
			switch {
			case e.Method != "":
				shown = fmt.Sprintf("%s %s %d", e.Method, e.Path, e.Status)
			case network:
				shown = "connection to " + place(e)
			case e.Action != "":
				shown = e.Action + " " + e.Result
			}
			return saveListed(ctx, s, r, i, hit{source: sourceName(e.Source), host: e.Host, at: e.Time, shown: shown, address: e.Source.String()})
		}
		if !network {
			return nil
		}
		var i store.Indicator
		var ok bool
		var shown string
		if to, err := netip.ParseAddr(e.Destination); err == nil && !r.leftOut(to) {
			i, ok = l.address(to, e.Time, e.Port)
			shown = "connection to " + place(e)
		}
		if !ok && e.Object != "" && !exempt(e.Object) {
			i, ok = l.name(e.Object, e.Time, e.Port)
			shown = e.Action + " for " + e.Object
		}
		if !ok || !e.Source.IsValid() {
			return nil
		}
		return saveListed(ctx, s, r, i, hit{source: sourceName(e.Source), host: e.Host, at: e.Time, shown: shown, address: e.Source.String()})
	})
	if err != nil || r.ID != listedDestination {
		return err
	}
	// What programs on your own machines looked up and connected to.
	progress := r.ID + "/host"
	after, err := s.RuleProgress(ctx, progress)
	if err != nil {
		return err
	}
	for {
		events, err := s.HostEvents(ctx, after, hostBatch)
		if err != nil || len(events) == 0 {
			return err
		}
		if err := load(); err != nil {
			return err
		}
		for _, e := range events {
			after = e.ID
			if e.Type != event.DNS && e.Type != event.Connect {
				continue
			}
			var i store.Indicator
			var ok bool
			if to, err := netip.ParseAddr(e.Address); err == nil && !r.leftOut(to) {
				i, ok = l.address(to, e.Time, e.Port)
			}
			if !ok && e.Name != "" && !exempt(e.Name) {
				i, ok = l.name(e.Name, e.Time, e.Port)
			}
			if !ok {
				continue
			}
			shown := e.Program + " looked up " + e.Name
			if e.Type == event.Connect {
				shown = fmt.Sprintf("%s connected to %s port %d", e.Program, strings.TrimSpace(e.Name+" "+e.Address), e.Port)
			}
			if err := saveListed(ctx, s, r, i, hit{source: "machine " + e.Machine, host: e.Machine, machine: e.Machine, at: e.Time, shown: shown}); err != nil {
				return err
			}
		}
		if err := s.SetRuleProgress(ctx, progress, after); err != nil {
			return err
		}
	}
}
