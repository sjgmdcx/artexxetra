package detect

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A race is one action sent many times at once, so that it succeeds more often
// than it should, such as a coupon applied five times. Request smuggling is a
// request whose two length headers disagree, so that two servers read it
// differently (ATT&CK T1190). Both need the JSON web log, which has times in
// milliseconds and the length headers.
//
// A double click sends two, and a client's retries send three or so, mostly
// after a failure. Only successes are counted. The limits come from reasoning
// about that. They have not been tuned on a lab run.
const (
	raceBurst = "race"
	smuggling = "request-smuggling"
)

func raceRules() []Rule {
	web := Match{Log: "web"}
	return []Rule{
		{ID: raceBurst, Name: "One action succeeded many times at once", Kind: raceBurst, Enabled: true, Severity: "medium", Technique: "T1190",
			Next:  "Check what the action gave each time. If it should work once, make the check and the change one step.",
			Match: web, Per: "source", Count: "events", Window: 1, Threshold: 5},
		{ID: smuggling, Name: "Request with conflicting lengths", Kind: smuggling, Enabled: true, Severity: "high", Technique: "T1190",
			Next:  "Make the front server refuse such requests, and check that it and the server behind it are up to date.",
			Match: web, Per: "source", Count: "events", Window: 3600, Threshold: 1},
	}
}

// acted reports whether a request changed something and was told it worked.
func acted(e store.Record) bool {
	switch e.Method {
	case "POST", "PUT", "PATCH", "DELETE":
		return e.Status >= 200 && e.Status < 300 && e.Path != ""
	}
	return false
}

// conflicting reports whether a request's length headers could be read two ways.
func conflicting(e store.Record) bool {
	encoding := strings.ToLower(strings.TrimSpace(e.TransferEncoding))
	if e.ContentLength != "" {
		if _, err := strconv.ParseUint(e.ContentLength, 10, 63); err != nil {
			return true // several values, or not a number
		}
		if encoding != "" {
			return true
		}
	}
	// Anything but a plain list of the known encodings, ending in chunked, is
	// the kind of thing one server honours and another does not.
	if encoding == "" {
		return false
	}
	parts := strings.Split(encoding, ",")
	for i, part := range parts {
		switch strings.TrimSpace(part) {
		case "chunked":
			if i != len(parts)-1 {
				return true
			}
		case "gzip", "compress", "deflate":
		default:
			return true
		}
	}
	return false
}

func action(e store.Record) string { return e.Method + " " + e.Path }

// raceEpisodes counts successes of one action at a time, never of several together.
func raceEpisodes(r Rule, events []store.Record) (episodes []episode, peak int) {
	actions := map[string][]store.Record{}
	var order []string
	for _, e := range events {
		if !acted(e) || r.leftOut(e.Source) || r.allowed(e.Path) {
			continue
		}
		if actions[action(e)] == nil {
			order = append(order, action(e))
		}
		actions[action(e)] = append(actions[action(e)], e)
	}
	for _, name := range order {
		found, most := slide(actions[name], time.Duration(r.Window)*time.Second, r.Threshold, func(i int, _ store.Record) []any {
			return []any{i}
		})
		for i := range found {
			found[i].examples = []string{name}
		}
		episodes, peak = append(episodes, found...), max(peak, most)
	}
	return episodes, peak
}

func smugglingEpisodes(r Rule, events []store.Record) ([]episode, int) {
	episodes, peak := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(i int, e store.Record) []any {
		if !conflicting(e) || r.leftOut(e.Source) {
			return nil
		}
		return []any{i}
	})
	for i := range episodes {
		for _, e := range episodes[i].events {
			text := action(e) + " (Content-Length " + strconv.Quote(e.ContentLength) + ", Transfer-Encoding " + strconv.Quote(e.TransferEncoding) + ")"
			if conflicting(e) && len(episodes[i].examples) < maxSamples && !slices.Contains(episodes[i].examples, text) {
				episodes[i].examples = append(episodes[i].examples, text)
			}
		}
	}
	return episodes, peak
}

func init() {
	kinds[raceBurst] = kind{episodes: raceEpisodes, relevant: acted, counted: "successes of one action within the window"}
	kinds[smuggling] = kind{episodes: smugglingEpisodes, relevant: conflicting, counted: "requests with conflicting lengths"}
	practices[raceBurst] = func(p *practiceSet) {
		for i := range 20 {
			p.web(true, time.Duration(i)*20*time.Millisecond, "203.0.113.92", "POST", "/coupon/apply", "", 200)
		}
		normalActions(p)
	}
	practices[smuggling] = func(p *practiceSet) {
		p.add(true, 0, "203.0.113.93", store.Record{Kind: "web", Method: "POST", Path: "/", Status: 200, ContentLength: "6", TransferEncoding: "chunked"})
		p.add(true, time.Second, "203.0.113.93", store.Record{Kind: "web", Method: "POST", Path: "/", Status: 400, TransferEncoding: "xchunked"})
		normalActions(p)
		p.add(false, time.Minute, "198.51.100.1", store.Record{Kind: "web", Method: "POST", Path: "/upload", Status: 200, TransferEncoding: "gzip, chunked"})
	}
}

// normalActions is double clicks, retries and a busy shop.
func normalActions(p *practiceSet) {
	for v := range 12 {
		source, at := "198.51.100."+strconv.Itoa(v+1), time.Duration(v)*time.Minute
		for i := range 2 {
			p.web(false, at+time.Duration(i)*150*time.Millisecond, source, "POST", "/coupon/apply", "", 200)
		}
		for i := range 4 {
			p.web(false, at+time.Duration(i)*100*time.Millisecond, source, "POST", "/pay", "", 503)
		}
		for i := range 8 {
			p.add(false, at+time.Duration(i)*5*time.Second, source, store.Record{Kind: "web", Method: "POST", Path: "/basket", Status: 200, ContentLength: "12"})
		}
	}
}
