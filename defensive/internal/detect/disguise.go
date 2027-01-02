package detect

import (
	"fmt"
	"math"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A person's browser asks for a page and then for the files it names: styles,
// scripts, images, fonts and the site icon. A program that asks for pages
// alone, under several User-Agents and at an even pace, is posing as a browser
// (ATT&CK T1595). Changing User-Agent is the main sign, and the rule needs one
// more: no page files, or even pacing. A script that keeps one User-Agent is
// not judged here.
// Requests to /api/ paths are not pages, so an API client that polls stays
// quiet. TLS fingerprints are not checked, because the logs do not carry them.
//
// The limits come from reasoning about browsers and scripts. They have not been
// tuned on real traffic or a lab run.
// The browsers a script can pose as, as User-Agents.
const chrome, firefox, safari, edge = "Mozilla/5.0 (X11) Chrome/120", "Mozilla/5.0 (X11) Firefox/121", "Mozilla/5.0 (Mac) Safari/17", "Mozilla/5.0 (Win) Edg/120"

const (
	disguised = "disguised-automation"

	disguiseWindow = time.Hour
	// Judged only when an address asked for this many pages at this many
	// different paths, so that a health check of one path stays quiet.
	disguisePages = 10
	disguisePaths = 5
	// Two User-Agents are ordinary, since a browser updates. This many from one
	// address is not.
	disguiseAgents = 3
	// The gaps between pages are even when their spread is at most one fifth of
	// their average.
	disguiseSteady = 5
	// Signs that must show together, the User-Agent sign included.
	disguiseSigns = 2
)

// assetTypes are the files a browser asks for after a page.
var assetTypes = []string{".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".ico",
	".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm"}

func disguiseRules() []Rule {
	return []Rule{{ID: disguised, Name: "Automation posing as a browser", Kind: disguised, Enabled: true, Severity: "medium", Technique: "T1595",
		Next:  "Check whether that address belongs to a crawler or monitor you allow. If not, put a challenge in front of the pages it asked for, and check what it reached.",
		Match: Match{Log: "web"}, Per: "source", Count: "events", Window: int(disguiseWindow / time.Second), Threshold: disguiseSigns}}
}

func init() {
	kinds[disguised] = kind{episodes: disguiseEpisodes, counted: "pages asked for with signs of a script: several browsers, no page files, even pacing"}
}

func isAsset(p string) bool { return slices.Contains(assetTypes, strings.ToLower(path.Ext(p))) }

// isPage reports whether a request asks for a page a person would read.
func isPage(e store.Record) bool {
	return e.Method == "GET" && e.Path != "" && !isAsset(e.Path) && !strings.HasPrefix(e.Path, "/api/")
}

// disguiseEpisodes finds the stretches in which one address asked for pages
// with at least disguiseSigns of the signs of a script.
func disguiseEpisodes(r Rule, events []store.Record) (episodes []episode, peak int) {
	var recent []store.Record
	for _, e := range events {
		if e.Path == "" {
			continue
		}
		recent = append(recent, e)
		for e.Time.Sub(recent[0].Time) > disguiseWindow {
			recent = recent[1:]
		}
		if !isPage(e) {
			continue
		}
		signs, why := disguiseJudge(recent)
		peak = max(peak, signs)
		if signs < r.Threshold {
			continue
		}
		if n := len(episodes); n > 0 && !recent[0].Time.After(episodes[n-1].last) {
			episodes[n-1].last = e.Time
			episodes[n-1].events = append(episodes[n-1].events, e)
			continue
		}
		episodes = append(episodes, episode{first: recent[0].Time, last: e.Time, triggered: e.Time, count: signs,
			events: slices.Clone(recent), examples: []string{why}})
	}
	return episodes, peak
}

// disguiseJudge counts the signs of a script among one address's requests, in
// time order, and describes them.
func disguiseJudge(recent []store.Record) (int, string) {
	agents := map[string]bool{}
	paths := map[string]bool{}
	var gaps []float64
	var last time.Time
	pages, assets := 0, 0
	for _, e := range recent {
		if e.UserAgent != "" {
			agents[e.UserAgent] = true
		}
		if isAsset(e.Path) {
			assets++
			continue
		}
		if !isPage(e) {
			continue
		}
		if pages > 0 {
			gaps = append(gaps, e.Time.Sub(last).Seconds())
		}
		pages++
		paths[e.Path] = true
		last = e.Time
	}
	// Rotating browsers is required. Without it, a site whose files are served
	// from another host, or a client that never loads them, would look like a
	// script to every visitor.
	if pages < disguisePages || len(paths) < disguisePaths || len(agents) < disguiseAgents {
		return 0, ""
	}
	signs := []string{fmt.Sprintf("%d browsers", len(agents))}
	if assets == 0 {
		signs = append(signs, "no page files")
	}
	if evenly(gaps) {
		signs = append(signs, "even pacing")
	}
	return len(signs), fmt.Sprintf("%d pages at %d paths: %s", pages, len(paths), strings.Join(signs, ", "))
}

// evenly reports whether the gaps are at least disguisePages-1 in number and
// vary by no more than one fifth of their average. Whole seconds are what the
// logs hold, so a run of equal gaps, including none, counts as even.
func evenly(gaps []float64) bool {
	if len(gaps) < disguisePages-1 {
		return false
	}
	var sum float64
	for _, g := range gaps {
		sum += g
	}
	mean := sum / float64(len(gaps))
	var spread float64
	for _, g := range gaps {
		spread += (g - mean) * (g - mean)
	}
	return math.Sqrt(spread/float64(len(gaps)))*disguiseSteady <= mean
}

// Practice traffic for the rule: a scraper that changes its User-Agent and asks
// for pages only, against shoppers who load their files, a health check, an API
// poller and an office behind one address.
func init() {
	practices[disguised] = func(p *practiceSet) {
		agents := []string{chrome, firefox, safari, edge}
		for i := range 20 {
			p.add(true, time.Duration(i)*2*time.Second, "203.0.113.40", store.Record{Kind: "web", Method: "GET", Path: fmt.Sprintf("/shop/%d", i), Status: 200, UserAgent: agents[i%4]})
		}
		gaps := []time.Duration{3, 40, 7, 120, 2, 15, 60, 4, 90, 11, 30, 6}
		for v := range 6 {
			var at time.Duration
			for i := range 12 {
				source, agent := fmt.Sprintf("198.51.100.%d", v+1), []string{chrome, firefox}[v%2]
				p.add(false, at, source, store.Record{Kind: "web", Method: "GET", Path: fmt.Sprintf("/shop/%d", i), Status: 200, UserAgent: agent})
				p.add(false, at, source, store.Record{Kind: "web", Method: "GET", Path: "/static/app.js", Status: 200, UserAgent: agent})
				at += gaps[(v+i)%len(gaps)] * time.Second
			}
		}
		var at time.Duration
		for i := range 12 {
			agent := []string{chrome, firefox, safari}[i%3]
			p.add(false, at, "198.51.100.90", store.Record{Kind: "web", Method: "GET", Path: fmt.Sprintf("/office/%d", i), Status: 200, UserAgent: agent})
			p.add(false, at, "198.51.100.90", store.Record{Kind: "web", Method: "GET", Path: "/static/site.css", Status: 200, UserAgent: agent})
			at += gaps[i%len(gaps)] * time.Second
		}
		for i := range 60 {
			p.add(false, time.Duration(i)*5*time.Second, "198.51.100.91", store.Record{Kind: "web", Method: "GET", Path: "/health", Status: 200, UserAgent: chrome})
		}
		for i := range 30 {
			agent := []string{"monitor/1", "monitor/2", "monitor/3"}[i%3]
			p.add(false, time.Duration(i)*2*time.Second, "198.51.100.92", store.Record{Kind: "web", Method: "GET", Path: fmt.Sprintf("/api/orders/%d", i), Status: 200, UserAgent: agent})
		}
	}
}
