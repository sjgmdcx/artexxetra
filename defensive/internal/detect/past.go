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

// An event is judged against intelligence once. When an indicator arrives that
// no search has covered, checkPast goes back over what the other intel rules
// will not look at again: events they have already judged, and events from
// before the dates the feed gives.
func checkPast(ctx context.Context, s *store.Store, r Rule) error {
	all, err := s.Indicators(ctx, time.Now().Add(-intel.Lifetime))
	if err != nil {
		return err
	}
	fresh := listed{addresses: map[netip.Prefix][]store.Indicator{}, domains: map[string][]store.Indicator{}}
	dates := map[string][]store.Indicator{} // as the feed gave them
	var searched [][2]string
	for _, i := range all {
		done, err := s.Hunted(ctx, i.Kind, i.Value)
		if err != nil {
			return err
		}
		if done {
			continue
		}
		searched = append(searched, [2]string{i.Kind, i.Value})
		dates[i.Value] = append(dates[i.Value], i)
		i.From, i.Until = time.Unix(0, 0), time.Now().AddDate(100, 0, 0)
		if i.Kind == intel.Domain {
			fresh.domains[i.Value] = append(fresh.domains[i.Value], i)
		} else if p, err := netip.ParsePrefix(i.Value); err == nil {
			fresh.addresses[p] = append(fresh.addresses[p], i)
			if !slices.Contains(fresh.bits, p.Bits()) {
				fresh.bits = append(fresh.bits, p.Bits())
			}
		}
	}
	if len(searched) == 0 {
		return nil
	}
	// How far the other rules have got.
	var judged [3]int64
	for n, progress := range []string{listedSource, listedDestination, listedDestination + "/host"} {
		if judged[n], err = s.RuleProgress(ctx, progress); err != nil {
			return err
		}
	}
	// found raises a match that the other rules will not. After an indicator's
	// end the feed no longer calls it hostile.
	found := func(i store.Indicator, e event.Event, port int, progress int64, h hit) error {
		ended := !slices.ContainsFunc(dates[i.Value], func(d store.Indicator) bool { return e.Time.Before(d.Until) })
		_, current := inForce(dates[i.Value], e.Time, port)
		if ended || current && e.ID > progress {
			return nil
		}
		return saveListed(ctx, s, r, i, h)
	}
	exempt := func(value string) bool {
		return slices.ContainsFunc(r.Exempt, func(domain string) bool { return value == domain || strings.HasSuffix(value, "."+domain) })
	}
	for after := int64(0); ; {
		events, err := s.EventsAfter(ctx, after, time.Unix(0, 0), time.Now().AddDate(1, 0, 0), hostBatch)
		if err != nil {
			return err
		}
		if len(events) == 0 {
			break
		}
		for _, e := range events {
			after = e.ID
			if a := e.Activity; a != nil {
				if a.Type != event.DNS && a.Type != event.Connect {
					continue
				}
				var i store.Indicator
				var ok bool
				if to, err := netip.ParseAddr(a.Address); err == nil && !r.leftOut(to) {
					i, ok = fresh.address(to, e.Time, a.Port)
				}
				if !ok && a.Name != "" && !exempt(a.Name) {
					i, ok = fresh.name(a.Name, e.Time, a.Port)
				}
				if !ok {
					continue
				}
				shown := a.Program + " looked up " + a.Name
				if a.Type == event.Connect {
					shown = fmt.Sprintf("%s connected to %s port %d", a.Program, strings.TrimSpace(a.Name+" "+a.Address), a.Port)
				}
				if err := found(i, e, a.Port, judged[2], hit{source: "machine " + e.Host, host: e.Host, machine: e.Host, at: e.Time, shown: shown}); err != nil {
					return err
				}
				continue
			}
			if !e.Source.IsValid() || r.leftOut(e.Source) || e.Flow != nil && e.Flow.Action == "dropped" {
				continue
			}
			from := hit{source: sourceName(e.Source), host: e.Host, at: e.Time, address: e.Source.String(), shown: string(e.Kind) + " event on " + e.Host}
			if e.Web != nil {
				from.shown = fmt.Sprintf("%s %s %d", e.Web.Method, e.Web.Path, e.Web.Status)
			}
			if i, ok := fresh.address(e.Source, e.Time, 0); ok {
				if err := found(i, e, 0, judged[0], from); err != nil {
					return err
				}
			}
			f := e.Flow
			if f == nil {
				continue
			}
			var i store.Indicator
			var ok bool
			if to, err := netip.ParseAddr(f.Destination); err == nil && !r.leftOut(to) {
				i, ok = fresh.address(to, e.Time, f.Port)
				from.shown = fmt.Sprintf("connection to %s port %d", f.Destination, f.Port)
			}
			if !ok && f.Object != "" && !exempt(f.Object) {
				i, ok = fresh.name(f.Object, e.Time, f.Port)
				from.shown = f.Action + " for " + f.Object
			}
			if ok {
				if err := found(i, e, f.Port, judged[1], from); err != nil {
					return err
				}
			}
		}
	}
	return s.SetHunted(ctx, searched)
}
