// Package hunt searches the events already stored for signs of an attacker, and
// says what it found and what it could not see.
package hunt

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/intel"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Kinds of indicator.
const (
	Address = "address" // one address or a network
	Domain  = "domain"  // a domain, and the names under it
	Path    = "path"    // part of a web path
	Agent   = "agent"   // part of a User-Agent
	Mark    = "mark"    // the names known from ARTEX builds
)

// Verdicts, and the levels of a hit, which are the first two.
const (
	Impacted  = "impacted"        // something shows it got in, or one of your machines reached it
	Suspected = "suspected"       // it is in your logs, and nothing shows that it got anywhere
	NoSign    = "no evidence"     // not found, in logs that could have shown it
	TooLittle = "not enough data" // not found, but the logs could have missed it
)

// Indicator is one thing to look for. From and Until, when set, are the dates a
// feed says it was hostile. Outside them a match is at most suspected.
type Indicator struct {
	Kind  string    `json:"kind"`
	Value string    `json:"value"`
	Port  int       `json:"port,omitempty"`
	Feed  string    `json:"feed,omitempty"`
	From  time.Time `json:"-"`
	Until time.Time `json:"-"`
}

const (
	// MaxIndicators is the most one hunt takes.
	MaxIndicators = 2000
	maxListed     = 10
	batch         = 2000
)

// Parse reads indicators written one to a line: an address or network, a domain,
// a path starting with /, or "agent:" and part of a User-Agent. Lines it can't
// use are returned too.
func Parse(text string) (found []Indicator, refused []string) {
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i, ok := parse(line); ok {
			found = append(found, i)
		} else {
			refused = append(refused, line)
		}
	}
	return found, refused
}

func parse(line string) (Indicator, bool) {
	if agent, ok := strings.CutPrefix(line, "agent:"); ok {
		agent = strings.ToLower(strings.TrimSpace(agent))
		return Indicator{Kind: Agent, Value: agent}, len(agent) >= 4
	}
	if strings.HasPrefix(line, "/") {
		return Indicator{Kind: Path, Value: strings.ToLower(line)}, len(line) >= 4
	}
	if a, err := netip.ParseAddr(line); err == nil {
		a = a.Unmap()
		return Indicator{Kind: Address, Value: netip.PrefixFrom(a, a.BitLen()).String()}, !a.IsUnspecified()
	}
	if p, err := netip.ParsePrefix(line); err == nil {
		// A wider network would call half the internet hostile.
		wide := p.Addr().Is4() && p.Bits() < 16 || p.Addr().Is6() && p.Bits() < 32
		return Indicator{Kind: Address, Value: p.Masked().String()}, !wide
	}
	name := strings.ToLower(strings.TrimSuffix(line, "."))
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return Indicator{}, false
	}
	for _, label := range labels {
		if label == "" || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return Indicator{}, false
		}
	}
	return Indicator{Kind: Domain, Value: name}, true
}

// Hit is what was found for one indicator at one level.
type Hit struct {
	Kind  string    `json:"kind"`
	Value string    `json:"value"`
	Feed  string    `json:"feed,omitempty"`
	Level string    `json:"level"`
	Why   string    `json:"why"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	// Events is how many matched. The lists hold the first few of each.
	Events   int      `json:"events"`
	Sources  []string `json:"sources,omitempty"`
	Machines []string `json:"machines,omitempty"`
	Sites    []string `json:"sites,omitempty"`
	Accounts []string `json:"accounts,omitempty"`
	Examples []string `json:"examples"`
}

// Result is the answer to a hunt.
type Result struct {
	Verdict  string    `json:"verdict"`
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	Searched int       `json:"searched"` // events read
	Looked   int       `json:"looked"`   // indicators
	Hits     []Hit     `json:"hits"`
	Gaps     []string  `json:"gaps"` // what the logs could not have shown
}

// Match is one event that matched.
type Match struct {
	Event     event.Event
	Indicator Indicator
	Level     string
	Why       string
	Shown     string
}

// Run looks for the indicators in every event from from up to to. each, when
// set, is called with every match.
func Run(ctx context.Context, s *store.Store, indicators []Indicator, from, to time.Time, each func(Match) error) (Result, error) {
	result := Result{From: from.UTC(), To: to.UTC(), Looked: len(indicators), Hits: []Hit{}, Gaps: []string{}}
	l := index(indicators)
	seen := coverage{}
	hits := map[string]*Hit{}
	for after := int64(0); ; {
		events, err := s.EventsAfter(ctx, after, from, to, batch)
		if err != nil {
			return result, err
		}
		if len(events) == 0 {
			break
		}
		for _, e := range events {
			after = e.ID
			result.Searched++
			seen.add(e)
			for _, m := range l.match(e) {
				if each != nil {
					if err := each(m); err != nil {
						return result, err
					}
				}
				record(hits, m)
			}
		}
	}
	for _, h := range hits {
		result.Hits = append(result.Hits, *h)
	}
	slices.SortFunc(result.Hits, func(a, b Hit) int {
		if a.Level != b.Level {
			return strings.Compare(a.Level, b.Level) // impacted comes first
		}
		if c := b.Last.Compare(a.Last); c != 0 {
			return c
		}
		return strings.Compare(a.Value+a.Why, b.Value+b.Why)
	})
	result.Gaps = seen.gaps(indicators, result.From, result.To)
	switch {
	case len(result.Hits) > 0:
		result.Verdict = result.Hits[0].Level
	case len(result.Gaps) > 0:
		result.Verdict = TooLittle
	default:
		result.Verdict = NoSign
	}
	return result, nil
}

func record(hits map[string]*Hit, m Match) {
	key := m.Indicator.Kind + "\x00" + m.Indicator.Value + "\x00" + m.Level + "\x00" + m.Why
	h := hits[key]
	if h == nil {
		value := m.Indicator.Value
		if p, err := netip.ParsePrefix(value); err == nil && p.IsSingleIP() {
			value = p.Addr().String()
		}
		h = &Hit{Kind: m.Indicator.Kind, Value: value, Feed: m.Indicator.Feed, Level: m.Level, Why: m.Why, First: m.Event.Time, Last: m.Event.Time, Examples: []string{}}
		hits[key] = h
	}
	e := m.Event
	h.Events++
	if e.Time.Before(h.First) {
		h.First = e.Time
	}
	if e.Time.After(h.Last) {
		h.Last = e.Time
	}
	add := func(list *[]string, text string) {
		if text != "" && len(*list) < maxListed && !slices.Contains(*list, text) {
			*list = append(*list, text)
		}
	}
	if e.Source.IsValid() {
		add(&h.Sources, e.Source.String())
	}
	switch e.Kind {
	case event.KindHost:
		add(&h.Machines, e.Host)
	default:
		add(&h.Sites, e.Host)
	}
	add(&h.Accounts, e.User)
	add(&h.Examples, m.Shown)
}

// lookup holds the indicators in a form that is quick to search.
type lookup struct {
	addresses     map[netip.Prefix][]Indicator
	bits          []int // the lengths of those prefixes
	domains       map[string][]Indicator
	paths, agents []Indicator
	marks         []Indicator
}

func index(indicators []Indicator) lookup {
	l := lookup{addresses: map[netip.Prefix][]Indicator{}, domains: map[string][]Indicator{}}
	for _, i := range indicators {
		switch i.Kind {
		case Address:
			if p, err := netip.ParsePrefix(i.Value); err == nil {
				l.addresses[p] = append(l.addresses[p], i)
				if !slices.Contains(l.bits, p.Bits()) {
					l.bits = append(l.bits, p.Bits())
				}
			}
		case Domain:
			l.domains[i.Value] = append(l.domains[i.Value], i)
		case Path:
			l.paths = append(l.paths, i)
		case Agent:
			l.agents = append(l.agents, i)
		case Mark:
			l.marks = append(l.marks, i)
		}
	}
	return l
}

func (l lookup) address(text string, port int) []Indicator {
	a, err := netip.ParseAddr(text)
	if err != nil {
		return nil
	}
	a = a.Unmap()
	for _, bits := range l.bits {
		if p, err := a.Prefix(bits); err == nil {
			for _, i := range l.addresses[p] {
				if i.Port == 0 || port == 0 || i.Port == port {
					return []Indicator{i}
				}
			}
		}
	}
	return nil
}

func (l lookup) name(name string) []Indicator {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for strings.Contains(name, ".") {
		if found := l.domains[name]; len(found) > 0 {
			return found[:1]
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return nil
}

func (l lookup) match(e event.Event) (matches []Match) {
	add := func(found []Indicator, level, why, shown string) {
		for _, i := range found {
			m := Match{Event: e, Indicator: i, Level: level, Why: why, Shown: shown}
			if !i.From.IsZero() && (e.Time.Before(i.From) || !e.Time.Before(i.Until)) {
				m.Level, m.Why = Suspected, "seen outside the dates the feed gives"
			}
			matches = append(matches, m)
		}
	}
	var source []Indicator
	if e.Source.IsValid() {
		source = l.address(e.Source.String(), 0)
	}
	switch {
	case e.Web != nil:
		web := e.Web
		shown := fmt.Sprintf("%s %s %d on %s", web.Method, web.Path, web.Status, e.Host)
		answered := web.Status >= 200 && web.Status < 300 && web.Firewall != "refused"
		add(source, Suspected, "it sent requests to you", shown)
		path := web.Path
		if decoded, err := url.PathUnescape(path); err == nil {
			path = decoded
		}
		path = strings.ToLower(path)
		for _, i := range l.paths {
			if strings.Contains(path, i.Value) {
				why := "the path was asked for"
				if answered {
					why = "the path was asked for and your server answered"
				}
				add([]Indicator{i}, Suspected, why, shown)
			}
		}
		agent := strings.ToLower(web.UserAgent)
		for _, i := range l.agents {
			if strings.Contains(agent, i.Value) {
				add([]Indicator{i}, Suspected, "a client with this name sent requests", shown)
			}
		}
	case e.App != nil:
		in := e.App.Action == "sign-in" && e.App.Result == event.Success
		level, why := Suspected, "it used your application"
		if in {
			level, why = Impacted, "it signed in"
		}
		add(source, level, why, strings.TrimSpace(e.App.Action+" "+e.App.Result+" "+e.User+" on "+e.Host))
	case e.Activity != nil:
		a := e.Activity
		switch a.Type {
		case event.Connect:
			found := l.address(a.Address, a.Port)
			if len(found) == 0 {
				found = l.name(a.Name)
			}
			add(found, Impacted, "a machine of yours connected to it",
				fmt.Sprintf("%s connected to %s port %d on %s", a.Program, strings.TrimSpace(a.Name+" "+a.Address), a.Port, e.Host))
		case event.DNS:
			add(l.name(a.Name), Suspected, "a machine of yours looked it up", a.Program+" looked up "+a.Name+" on "+e.Host)
		}
	case e.Flow != nil:
		f := e.Flow
		shown := strings.TrimSpace(fmt.Sprintf("%s %s to %s port %d %s", f.Action, e.Source, f.Destination, f.Port, f.Object))
		dropped := f.Action == "dropped"
		if dropped {
			add(source, Suspected, "the firewall dropped it", shown)
		} else {
			add(source, Suspected, "it connected to you", shown)
		}
		found, looked := l.address(f.Destination, f.Port), f.Action == event.Lookup
		if len(found) == 0 {
			found = l.name(f.Object)
		}
		switch {
		case looked:
			add(found, Suspected, "a machine of yours looked it up", shown)
		case dropped:
			add(found, Suspected, "a connection to it was dropped", shown)
		default:
			add(found, Impacted, "a connection to it was let through", shown)
		}
	case e.Cloud != nil:
		level, why := Suspected, "it called your cloud account and was not let"
		if e.Cloud.Result == event.Success {
			level, why = Impacted, "a call from it to your cloud account worked"
		}
		add(source, level, why, e.Cloud.Action+" "+e.Cloud.Result+" on "+e.Host)
		agent := strings.ToLower(e.Cloud.UserAgent)
		for _, i := range l.agents {
			if strings.Contains(agent, i.Value) {
				add([]Indicator{i}, level, why, e.Cloud.Action+" "+e.Cloud.Result+" on "+e.Host)
			}
		}
	case e.DB != nil:
		add(source, Impacted, "it ran statements on your database", e.DB.Action+" "+e.DB.Object+" on "+e.Host)
	}
	if len(l.marks) > 0 {
		if mark, file, ok := detect.Marked(e); ok {
			i := l.marks[0]
			i.Value = mark
			level, why := Suspected, "a name known from ARTEX builds is in your logs"
			switch {
			case file && e.Web.Status >= 200 && e.Web.Status < 300 && e.Web.Firewall != "refused":
				level, why = Impacted, "a file reported from ARTEX attacks answered"
			case e.App != nil && e.App.Action == "sign-in" && e.App.Result == event.Success:
				level, why = Impacted, "an account name reported from ARTEX attacks signed in"
			}
			if e.Web != nil {
				add([]Indicator{i}, level, why, fmt.Sprintf("%s %s %d on %s", e.Web.Method, e.Web.Path, e.Web.Status, e.Host))
			} else {
				add([]Indicator{i}, level, why, "account "+e.User+" on "+e.Host)
			}
		}
	}
	return matches
}

// Gather reads typed indicators and adds, when asked, those from threat
// intelligence and the names known from ARTEX.
func Gather(ctx context.Context, s *store.Store, text string, feeds, marks bool) ([]Indicator, []string, error) {
	found, refused := Parse(text)
	if feeds {
		all, err := s.Indicators(ctx, time.Now().Add(-intel.Lifetime))
		if err != nil {
			return nil, nil, err
		}
		for _, i := range all {
			// Stored addresses are networks already, and domains names.
			kind := Address
			if i.Kind == intel.Domain {
				kind = Domain
			}
			found = append(found, Indicator{Kind: kind, Value: i.Value, Port: i.Port, Feed: i.Feed, From: i.From, Until: i.Until})
		}
	}
	if marks {
		found = append(found, Indicator{Kind: Mark, Value: "names known from ARTEX"})
	}
	return found, refused, nil
}
