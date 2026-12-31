package detect

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Host rules judge what programs on a machine did, one event at a time, and tie
// it to the web request made just before. They can't be tried on traffic as the
// other rules can, so only a few things about them can be changed.
const (
	hostBatch = 5000
	// An event waits this long before it is judged, so that the web log for the
	// same moment has time to arrive.
	settle = time.Minute
)

// Sites are the sites each machine serves. A machine with none listed is taken
// to serve the site with its own name.
type Sites map[string][]string

func (s Sites) of(machine string) []string {
	if sites, ok := s[machine]; ok {
		return sites
	}
	return []string{machine}
}

// hostRule says what one host rule looks for.
type hostRule struct {
	// match returns what the program did, in words, when the rule is concerned.
	match func(ctx context.Context, s *store.Store, r Rule, e store.HostEvent) (string, bool, error)
	// alone says an event counts with no web request near it. Nil means none does.
	alone func(store.HostEvent) bool
	// linked says which events a web request can have caused. Nil means any of them.
	linked func(store.HostEvent) bool
	// request finds the web request that may have caused the event. Nil means
	// the closest one within the rule's window is used.
	request func(ctx context.Context, s *store.Store, r Rule, sites []string, e store.HostEvent) (*store.NearRequest, error)
	// key names what to keep flagging once it has been flagged, when the rule
	// remembers what is usual.
	key     func(store.HostEvent) string
	counted string
}

var hostRules = map[string]hostRule{}

func (r Rule) onHost() bool { return r.Match.Log == string(event.KindHost) }

// allowed reports whether the person listed one of these as expected. An entry
// must be the whole text, or end in * to match the start of it.
func (r Rule) allowed(texts ...string) bool {
	return slices.ContainsFunc(r.Exempt, func(entry string) bool {
		start, wild := strings.CutSuffix(entry, "*")
		return slices.ContainsFunc(texts, func(text string) bool {
			return text != "" && (text == entry || wild && start != "" && strings.HasPrefix(text, start))
		})
	})
}

func checkHost(ctx context.Context, s *store.Store, rule Rule, sites Sites) error {
	look, ok := hostRules[rule.Kind]
	if !ok {
		return fmt.Errorf("no host rule of kind %q", rule.Kind)
	}
	after, err := s.RuleProgress(ctx, rule.ID)
	if err != nil {
		return err
	}
	ready := time.Now().Add(-settle)
	for {
		events, err := s.HostEvents(ctx, after, hostBatch)
		if err != nil {
			return err
		}
		done := len(events) < hostBatch
		last := after
		for _, e := range events {
			// A time far in the future is a wrong clock, and must not hold up the rest.
			if e.Time.After(ready) && e.Time.Before(time.Now().Add(5*time.Minute)) {
				done = true
				break
			}
			did, concerned, err := look.match(ctx, s, rule, e)
			if err != nil {
				return err
			}
			if concerned {
				var request *store.NearRequest
				if look.linked == nil || look.linked(e) {
					if look.request != nil {
						request, err = look.request(ctx, s, rule, sites.of(e.Machine), e)
					} else {
						request, err = s.RequestNear(ctx, sites.of(e.Machine), e.Time, time.Duration(rule.Window)*time.Second)
					}
					if err != nil {
						return err
					}
				}
				if request != nil && look.key != nil {
					if err := s.Flag(ctx, rule.ID, e.Machine, look.key(e)); err != nil {
						return err
					}
				}
				if request != nil || look.alone != nil && look.alone(e) {
					if err := saveHost(ctx, s, rule, look, e, did, request); err != nil {
						return err
					}
				}
			}
			last = e.ID
		}
		if last != after {
			if err := s.SetRuleProgress(ctx, rule.ID, last); err != nil {
				return err
			}
			after = last
		}
		if done {
			return nil
		}
	}
}

// saveHost records what a program did. With a web request before it, the
// detection is about that request's source and site, so that it joins the same
// alert and shows in a replay. Which request caused it is an inference.
func saveHost(ctx context.Context, s *store.Store, rule Rule, look hostRule, e store.HostEvent, did string, request *store.NearRequest) error {
	d := store.Detection{Rule: rule.ID, Source: "machine " + e.Machine, Host: e.Machine, First: e.Time, Last: e.Time, Triggered: e.Time}
	d.Technique, d.Counted, d.FoundAs, d.Machine = rule.Technique, look.counted, "Then", e.Machine
	d.Examples, d.Found = []string{}, []string{e.Machine + ": " + did}
	if request != nil {
		actor := store.ActorPrefix(request.Source)
		d.Source, d.Host = actor.String(), request.Host
		if actor.IsSingleIP() {
			d.Source = actor.Addr().String()
		}
		d.Examples = []string{fmt.Sprintf("%s %s %d", request.Method, request.Path, request.Status)}
		d.First, d.Last = earliest(request.Time, e.Time), latest(request.Time, e.Time)
	}
	d.Requests = 1
	known, err := s.Overlapping(ctx, d)
	if err != nil {
		return err
	}
	join := func(into *[]string, more []string) (added bool) {
		for _, text := range more {
			if len(*into) < maxSamples && !slices.Contains(*into, text) {
				*into, added = append(*into, text), true
			}
		}
		return added
	}
	for i, old := range known {
		d.First, d.Triggered = earliest(d.First, old.First), earliest(d.Triggered, old.Triggered)
		d.Last = latest(d.Last, old.Last)
		if i == 0 {
			found, examples := old.Found, old.Examples
			d.Requests = old.Requests
			if join(&found, d.Found) {
				d.Requests++
			}
			join(&examples, d.Examples)
			d.Found, d.Examples = found, examples
		} else {
			join(&d.Found, old.Found)
			join(&d.Examples, old.Examples)
			d.Requests += old.Requests
		}
	}
	d.Count = len(d.Found)
	return s.SaveDetection(ctx, d, known)
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
