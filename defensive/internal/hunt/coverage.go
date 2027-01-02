package hunt

import (
	"fmt"
	"slices"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// What a log can show, which decides what a hunt that finds nothing is worth.
const (
	inbound  = "who sent you requests or connections"
	outbound = "what your machines connected to"
	names    = "which names your machines looked up"
	web      = "what was asked of your web sites"
)

// shows lists what one event's log can show.
func shows(e event.Event) []string {
	switch e.Kind {
	case event.KindWeb:
		return []string{inbound, web}
	case event.KindApp, event.KindCloud, event.KindDB, event.KindDevice:
		return []string{inbound}
	case event.KindNet:
		return []string{inbound, outbound}
	case event.KindSensor:
		if e.Flow != nil && e.Flow.Action == event.Lookup {
			return []string{names}
		}
		return []string{inbound, outbound}
	case event.KindHost:
		switch {
		case e.Activity != nil && e.Activity.Type == event.Connect:
			return []string{outbound}
		case e.Activity != nil && e.Activity.Type == event.DNS:
			return []string{names}
		}
	}
	return nil
}

type days struct {
	first, last time.Time
	days        map[int64]bool
}

type coverage map[string]*days

const day = 24 * time.Hour

func (c coverage) add(e event.Event) {
	for _, what := range shows(e) {
		d := c[what]
		if d == nil {
			d = &days{first: e.Time, last: e.Time, days: map[int64]bool{}}
			c[what] = d
		}
		if e.Time.Before(d.first) {
			d.first = e.Time
		}
		if e.Time.After(d.last) {
			d.last = e.Time
		}
		d.days[e.Time.Unix()/int64(day/time.Second)] = true
	}
}

// gaps says, for each thing the indicators need, where the logs fall short.
// It can't tell that one machine of many sends nothing.
func (c coverage) gaps(indicators []Indicator, from, to time.Time) []string {
	var need []string
	for _, i := range indicators {
		var these []string
		switch i.Kind {
		case Address:
			these = []string{inbound, outbound}
		case Domain:
			these = []string{names}
		default:
			these = []string{web}
		}
		for _, what := range these {
			if !slices.Contains(need, what) {
				need = append(need, what)
			}
		}
	}
	gaps := []string{}
	const date = "2 January 2006"
	for _, what := range need {
		d := c[what]
		if d == nil {
			gaps = append(gaps, "No log shows "+what+".")
			continue
		}
		if d.first.Sub(from) > day {
			gaps = append(gaps, fmt.Sprintf("Logs of %s only start on %s.", what, d.first.Format(date)))
		}
		if to.Sub(d.last) > day {
			gaps = append(gaps, fmt.Sprintf("Logs of %s stop on %s.", what, d.last.Format(date)))
		}
		// Whole days between the first and last with nothing at all.
		span := d.last.Unix()/86400 - d.first.Unix()/86400 + 1
		if missing := span - int64(len(d.days)); missing > 0 {
			gaps = append(gaps, fmt.Sprintf("Logs of %s have nothing on %d of %d days.", what, missing, span))
		}
	}
	return gaps
}
