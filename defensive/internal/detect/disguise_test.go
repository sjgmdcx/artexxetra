package detect

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// All traffic here is constructed. None of it was recorded from ARTEX, a lab run or a real site.

// visit adds one request from an address, with its own User-Agent.
func (tr *traffic) visit(at time.Duration, source, method, path, agent string) {
	tr.events = append(tr.events, event.Event{Time: start.Add(at.Truncate(time.Second)), Kind: event.KindWeb, Source: netip.MustParseAddr(source), Host: "shop",
		Web: &event.Web{Method: method, Path: path, Status: 200, UserAgent: agent}})
}

// bursty is a person's gaps between pages, in seconds: uneven, with long pauses.
var bursty = []time.Duration{3, 40, 7, 120, 2, 15, 60, 4, 90, 11, 30, 6}

func TestScriptsPosingAsBrowsersAreDetected(t *testing.T) {
	tests := map[string]func(*traffic){
		"pages under four browsers, with no page files": func(tr *traffic) {
			agents := []string{chrome, firefox, safari, edge}
			for i := range 20 {
				tr.visit(time.Duration(i)*time.Second, "192.0.2.1", "GET", fmt.Sprintf("/shop/%d", i), agents[i%4])
			}
		},
		"several browsers at even pace, with page files": func(tr *traffic) {
			agents := []string{chrome, firefox, safari}
			for i := range 12 {
				at := time.Duration(i*2) * time.Second
				tr.visit(at, "192.0.2.1", "GET", fmt.Sprintf("/item/%d", i), agents[i%3])
				tr.visit(at, "192.0.2.1", "GET", "/static/app.js", agents[i%3])
			}
		},
	}
	for name, build := range tests {
		t.Run(name, func(t *testing.T) {
			var tr traffic
			build(&tr)
			got := tr.by(t, disguised)
			if len(got) != 1 || got[0].Source != "192.0.2.1" || got[0].Technique != "T1595" || len(got[0].Examples) == 0 {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestBrowsersAndAPIClientsStayQuiet(t *testing.T) {
	tests := map[string]func(*traffic){
		"a person with page files, several browsers and long pauses": func(tr *traffic) {
			agents := []string{chrome, firefox, chrome}
			var at time.Duration
			for i := range 15 {
				tr.visit(at, "192.0.2.2", "GET", fmt.Sprintf("/shop/%d", i), agents[i%3])
				tr.visit(at, "192.0.2.2", "GET", "/static/site.css", agents[i%3])
				tr.visit(at, "192.0.2.2", "GET", "/static/app.js", agents[i%3])
				at += bursty[i%len(bursty)] * time.Second
			}
		},
		"a health check of one path every five seconds": func(tr *traffic) {
			for i := range 60 {
				tr.visit(time.Duration(i*5)*time.Second, "192.0.2.2", "GET", "/health", chrome)
			}
		},
		"an API client polling under several agents": func(tr *traffic) {
			agents := []string{"monitor/1", "monitor/2", "monitor/3"}
			for i := range 30 {
				tr.visit(time.Duration(i*2)*time.Second, "192.0.2.2", "GET", fmt.Sprintf("/api/orders/%d", i), agents[i%3])
			}
		},
		"one User-Agent, no page files and even pacing, which is left to other rules": func(tr *traffic) {
			for i := range 12 {
				tr.visit(time.Duration(i*2)*time.Second, "192.0.2.2", "GET", fmt.Sprintf("/item/%d", i), chrome)
			}
		},
		"one browser with page files, and no gaps that are even": func(tr *traffic) {
			var at time.Duration
			for i := range 15 {
				tr.visit(at, "192.0.2.2", "GET", fmt.Sprintf("/shop/%d", i), chrome)
				tr.visit(at, "192.0.2.2", "GET", "/static/app.js", chrome)
				at += bursty[i%len(bursty)] * time.Second
			}
		},
	}
	for name, build := range tests {
		t.Run(name, func(t *testing.T) {
			var tr traffic
			build(&tr)
			if got := tr.by(t, disguised); len(got) != 0 {
				t.Errorf("got %+v", got)
			}
		})
	}
}
