// Package cases puts together what is known about one alert: where the work on
// it has got to, what happened in order, what it touches, and a copy of its
// evidence to take away.
package cases

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
	"github.com/sjgmdcx/artexxetra/defensive/internal/story"
)

const (
	maxEvents   = 5000             // in one export
	aroundHost  = time.Minute      // of what a machine did, either side of a detection
	mostSources = 20               // addresses followed from one detection
	longest     = 1000 * time.Hour // timeline entries from elsewhere are looked for this far after an alert
)

// Related is what an alert touches.
type Related struct {
	Sources    []string `json:"sources"`
	Hosts      []string `json:"hosts"`
	Machines   []string `json:"machines"`
	Rules      []string `json:"rules"`
	Techniques []string `json:"techniques"`
	Alerts     []Linked `json:"alerts"` // linked into the same attack
}

// Linked is another alert, and why it is thought to belong with this one.
type Linked struct {
	ID     int64    `json:"id"`
	Source string   `json:"source"`
	Why    []string `json:"why"`
}

// Case is one alert, to work on.
type Case struct {
	Alert    store.Alert       `json:"alert"`
	Severity string            `json:"severity"`
	Timeline []store.CaseEntry `json:"timeline"`
	Related  Related           `json:"related"`
}

// Get returns the case of an alert. It reports whether there is one.
func Get(ctx context.Context, s *store.Store, id int64) (Case, bool, error) {
	a, raised, entries, ok, err := s.Case(ctx, id)
	if err != nil || !ok {
		return Case{}, false, err
	}
	c := Case{Alert: a, Severity: detect.Severities[min(max(a.Severity, 0), len(detect.Severities)-1)], Timeline: entries}
	rules, err := detect.Catalog(ctx, s)
	if err != nil {
		return Case{}, false, err
	}
	names := map[string]string{}
	for _, r := range rules {
		names[r.ID] = r.Name
	}

	sources, hosts, machines, fired, techniques := map[string]bool{a.Source: true}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	add := func(at time.Time, kind, detail string) {
		c.Timeline = append(c.Timeline, store.CaseEntry{At: at, Kind: kind, Detail: detail})
	}
	for _, d := range a.Evidence {
		for _, address := range d.Addresses {
			sources[address] = true
		}
		hosts[d.Host] = true
		if d.Machine != "" {
			machines[d.Machine] = true
		}
		if d.Technique != "" {
			techniques[d.Technique] = true
		}
		name := cmp.Or(names[d.Rule], d.Rule)
		fired[name] = true
		add(d.Triggered, "detected", name+" on "+d.Host)
	}
	if !raised.IsZero() {
		add(raised, "raised", "The alert was raised")
	}

	evidence, err := s.EvidenceFor(ctx, id)
	if err != nil {
		return Case{}, false, err
	}
	for _, e := range evidence {
		add(e.Asked, "evidence", "Asked "+e.Machine+" for evidence")
		if e.Collected != nil {
			add(*e.Collected, "evidence", e.Machine+" sent evidence")
		}
	}
	// Blocks and automatic decisions are about a source, so those from the
	// alert's time on are shown.
	since, until := a.First, a.Last.Add(longest)
	during := func(at time.Time) bool { return !at.Before(since) && at.Before(until) }
	blocks, err := s.Blocks(ctx, store.MaxResults)
	if err != nil {
		return Case{}, false, err
	}
	for _, b := range blocks {
		if b.Source != a.Source || !during(b.Created) {
			continue
		}
		add(b.Created, "block", fmt.Sprintf("Blocked until %s: %s", b.Until.Format(time.RFC3339), b.Reason))
		if b.Lifted != nil {
			add(*b.Lifted, "block", "The block was lifted")
		}
	}
	decisions, err := s.Decisions(ctx, store.MaxResults)
	if err != nil {
		return Case{}, false, err
	}
	for _, d := range decisions {
		if d.Source == a.Source && during(d.At) {
			add(d.At, "automatic", strings.TrimSuffix(d.Outcome+": "+d.Detail, ": "))
		}
	}
	slices.SortStableFunc(c.Timeline, func(x, y store.CaseEntry) int { return x.At.Compare(y.At) })

	all, err := s.Alerts(ctx, store.MaxResults)
	if err != nil {
		return Case{}, false, err
	}
	stories, err := story.Link(ctx, s, all)
	if err != nil {
		return Case{}, false, err
	}
	linked := []Linked{}
	for _, st := range stories {
		if !slices.ContainsFunc(st.Steps, func(step story.Step) bool { return step.Alert == id }) {
			continue
		}
		for _, step := range st.Steps {
			i := slices.IndexFunc(all, func(other store.Alert) bool { return other.ID == step.Alert })
			if step.Alert != id && i >= 0 {
				linked = append(linked, Linked{ID: step.Alert, Source: all[i].Source, Why: step.Why})
			}
		}
	}
	sorted := func(set map[string]bool) []string { return append([]string{}, slices.Sorted(maps.Keys(set))...) }
	c.Related = Related{Sources: sorted(sources), Hosts: sorted(hosts), Machines: sorted(machines), Rules: sorted(fired),
		Techniques: sorted(techniques), Alerts: linked}
	return c, true, nil
}

// Export is a case with its evidence, to keep or to hand over.
type Export struct {
	Taken time.Time `json:"taken"`
	Case
	// Collected is what machines sent when asked about this alert.
	Collected []store.Evidence `json:"collected"`
	// Events are those the detections were about, as far as they are still kept.
	Events    []store.StoredEvent `json:"events"`
	Truncated bool                `json:"truncated"` // there were more events than one export holds
}

// Take returns the export of an alert. It reports whether there is one.
func Take(ctx context.Context, s *store.Store, id int64) (Export, bool, error) {
	c, ok, err := Get(ctx, s, id)
	if err != nil || !ok {
		return Export{}, false, err
	}
	out := Export{Taken: time.Now().UTC(), Case: c, Events: []store.StoredEvent{}}
	if out.Collected, err = s.EvidenceFor(ctx, id); err != nil {
		return Export{}, false, err
	}
	seen := map[int64]bool{}
	take := func(q store.EventsOf) error {
		found, err := s.StoredEvents(ctx, q, maxEvents+1)
		if err != nil {
			return err
		}
		out.Truncated = out.Truncated || len(found) > maxEvents
		for _, e := range found {
			switch {
			case seen[e.ID]:
			case len(out.Events) == maxEvents:
				out.Truncated = true
			default:
				seen[e.ID] = true
				out.Events = append(out.Events, e)
			}
		}
		return nil
	}
	for _, d := range c.Alert.Evidence {
		var wanted []store.EventsOf
		for _, from := range append([]string{d.Source}, d.Addresses[:min(len(d.Addresses), mostSources)]...) {
			if account, ok := strings.CutPrefix(from, "account "); ok {
				wanted = append(wanted, store.EventsOf{User: account, From: d.First, To: d.Last})
			} else if prefix, ok := prefixOf(from); ok {
				wanted = append(wanted, store.EventsOf{Source: prefix, From: d.First, To: d.Last})
			}
		}
		if d.Machine != "" {
			wanted = append(wanted, store.EventsOf{Machine: d.Machine, From: d.First.Add(-aroundHost), To: d.Last.Add(aroundHost)})
		}
		for _, q := range wanted {
			if err := take(q); err != nil {
				return Export{}, false, err
			}
		}
	}
	slices.SortFunc(out.Events, func(x, y store.StoredEvent) int { return cmp.Or(x.Time.Compare(y.Time), cmp.Compare(x.ID, y.ID)) })
	return out, true, nil
}

// prefixOf reads an address, or a network.
func prefixOf(text string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(text); err == nil {
		return p, true
	}
	a, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}
