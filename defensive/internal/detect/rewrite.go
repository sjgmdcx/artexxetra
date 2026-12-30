package detect

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A web application firewall that refuses a request can sometimes be passed by
// writing the same request another way (ATT&CK T1190). ARTEX tries form bodies
// in unusual character sets, JSON escapes, chunked bodies, altered multipart
// headers and repeated parameters.
//
// A log shows the headers and not the body. So one rule looks for a refused
// request that comes back in many forms, packaged in more than one way, and the
// other for a character set that browsers don't send. Our web firewall also
// writes the body's shape (bodyShape): JSON escapes for ASCII characters and
// odd multipart part headers. Chunk extensions are never seen, because Go's
// server removes them before the body is read.
//
// The limits come from reasoning about ordinary use. They have not been tuned on
// a lab run.
const (
	rewrittenRequest = "rewritten-request"
	unusualCharset   = "unusual-charset"
)

func rewriteRules() []Rule {
	web := Match{Log: string(event.KindWeb)}
	return []Rule{
		{ID: rewrittenRequest, Name: "Refused request rewritten", Kind: rewrittenRequest, Enabled: true, Severity: "high", Technique: "T1190",
			Next:  "Check whether any form got through and what it did. Then make the firewall decode or refuse that form.",
			Match: web, Per: "source", Count: "events", Window: 600, Threshold: 6},
		{ID: unusualCharset, Name: "Unusual character set in a request", Kind: unusualCharset, Enabled: true, Severity: "medium", Technique: "T1190",
			Next:  "Check what the application did with it. Refuse character sets you don't use.",
			Match: web, Per: "source", Count: "events", Window: 600, Threshold: 1},
	}
}

var (
	charset = regexp.MustCompile(`(?i)charset\s*=\s*"?\s*([a-z0-9_.:-]+)`)
	// EBCDIC, UTF-7 and UTF-32 have no ordinary use on the web. UTF-16 has some,
	// so it counts only as a way of rewriting.
	oddCharset = regexp.MustCompile(`(?i)^(?:(?:ibm|cp|x-ibm)[-_]?0?(?:37|500|875|1026|1047|1140)|ebcdic.*|(?:unicode-1-1-)?utf-?7|utf-?32(?:le|be)?)$`)
)

func oddlyEncoded(e store.Record) bool {
	return slices.ContainsFunc(charset.FindAllStringSubmatch(e.ContentType, -1), func(m []string) bool { return oddCharset.MatchString(m[1]) })
}

func wafRefused(e store.Record) bool { return e.Status == 403 || e.Status == 406 }

// repeats reports whether a parameter is given more than once.
func repeats(query string) bool {
	seen := map[string]bool{}
	for _, param := range strings.Split(query, "&") {
		name, _, ok := strings.Cut(param, "=")
		if ok && seen[name] {
			return true
		}
		seen[name] = seen[name] || ok
	}
	return false
}

// packaging is how a request was put together, whatever it carried.
func packaging(e store.Record) string {
	return fmt.Sprintf("%q %q %t %q", e.ContentType, e.TransferEncoding, repeats(e.Query), e.BodyShape)
}

func describeForm(e store.Record) string {
	parts := []string{"answered " + strconv.Itoa(e.Status)}
	if e.ContentType != "" {
		parts = append(parts, "type "+strconv.Quote(e.ContentType))
	}
	if e.TransferEncoding != "" {
		parts = append(parts, "encoding "+strconv.Quote(e.TransferEncoding))
	}
	if e.ContentLength != "" {
		parts = append(parts, "length "+strconv.Quote(e.ContentLength))
	}
	if repeats(e.Query) {
		parts = append(parts, "repeated parameter")
	}
	if e.BodyShape != "" {
		parts = append(parts, "body "+strconv.Quote(e.BodyShape))
	}
	return action(e) + " " + strings.Join(parts, ", ")
}

// rewriteEpisodes looks at each method and path on its own. Requests count from
// a refusal until a window has passed without another.
func rewriteEpisodes(r Rule, events []store.Record) (episodes []episode, peak int) {
	window := time.Duration(r.Window) * time.Second
	after := map[string][]store.Record{}
	last := map[string]time.Time{} // the latest refusal
	var order []string
	for _, e := range events {
		if r.leftOut(e.Source) || e.Path == "" || r.allowed(e.Path) {
			continue
		}
		name := action(e)
		if wafRefused(e) {
			last[name] = e.Time
		}
		if at, ok := last[name]; !ok || e.Time.Sub(at) > window {
			continue
		}
		if after[name] == nil {
			order = append(order, name)
		}
		after[name] = append(after[name], e)
	}
	for _, name := range order {
		found, most := slide(after[name], window, r.Threshold, func(_ int, e store.Record) []any {
			return []any{[3]string{packaging(e), e.ContentLength, e.Query}}
		})
		peak = max(peak, most)
		for _, ep := range found {
			// The same packaging every time is someone correcting what they typed.
			if !slices.ContainsFunc(ep.events, func(e store.Record) bool { return packaging(e) != packaging(ep.events[0]) }) {
				continue
			}
			ep.examples, ep.found = []string{}, []string{}
			for _, e := range ep.events {
				text := describeForm(e)
				if len(ep.examples) < maxSamples && !slices.Contains(ep.examples, text) {
					ep.examples = append(ep.examples, text)
				}
				if e.Status >= 200 && e.Status < 300 && len(ep.found) < maxSamples && !slices.Contains(ep.found, text) {
					ep.found = append(ep.found, text)
				}
			}
			episodes = append(episodes, ep)
		}
	}
	return merge(episodes), peak
}

func charsetEpisodes(r Rule, events []store.Record) ([]episode, int) {
	episodes, peak := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(i int, e store.Record) []any {
		if !oddlyEncoded(e) || r.leftOut(e.Source) || r.allowed(e.Path) {
			return nil
		}
		return []any{i}
	})
	for i := range episodes {
		found := &episodes[i]
		found.examples, found.found = []string{}, []string{}
		for _, e := range found.events {
			if !oddlyEncoded(e) {
				continue
			}
			text := describeForm(e)
			if len(found.examples) < maxSamples && !slices.Contains(found.examples, text) {
				found.examples = append(found.examples, text)
			}
			if e.Status >= 200 && e.Status < 300 && len(found.found) < maxSamples && !slices.Contains(found.found, text) {
				found.found = append(found.found, text)
			}
		}
	}
	return episodes, peak
}

func init() {
	kinds[rewrittenRequest] = kind{
		episodes: rewriteEpisodes,
		relevant: func(e store.Record) bool {
			return wafRefused(e) || e.ContentType != "" || e.TransferEncoding != "" || e.BodyShape != "" || repeats(e.Query)
		},
		counted: "forms of one refused request",
		foundAs: "Got through",
		// A saved test needs which names repeat and which requests differ, not the values.
		keepQuery: func(q string) string {
			var keep []string
			for i, param := range strings.Split(q, "&") {
				if name, _, ok := strings.Cut(param, "="); ok {
					keep = append(keep, fmt.Sprintf("%s=%d", name, i))
				}
			}
			return strings.Join(keep, "&")
		},
	}
	kinds[unusualCharset] = kind{episodes: charsetEpisodes, relevant: oddlyEncoded, counted: "requests in a character set browsers don't send", foundAs: "Accepted"}

	const form = "application/x-www-form-urlencoded"
	post := func(p *practiceSet, hostile bool, at time.Duration, source, path, contentType, length string, status int) {
		p.add(hostile, at, source, store.Record{Kind: "web", Method: "POST", Path: path, Status: status, ContentType: contentType, ContentLength: length})
	}
	// ordinary is a form corrected after refusals, uploads, and an old client that sends UTF-16.
	ordinary := func(p *practiceSet) {
		for v := range 12 {
			source, at := "198.51.100."+strconv.Itoa(v+1), time.Duration(v)*time.Minute
			for i := range 8 {
				post(p, false, at+time.Duration(i)*5*time.Second, source, "/comment", form, strconv.Itoa(40+i), 403)
				post(p, false, at+time.Duration(i)*5*time.Second, source, "/upload", "multipart/form-data; boundary=*", strconv.Itoa(900+i), 200)
			}
			post(p, false, at, source, "/soap", "text/xml; charset=utf-16", "300", 200)
		}
	}
	practices[rewrittenRequest] = func(p *practiceSet) {
		post(p, true, 0, "203.0.113.94", "/search", form, "30", 403)
		for i, contentType := range []string{form + "; charset=ibm037", form + "; charset=ibm500", form + "; charset=utf-16", "multipart/form-data ; boundary=*", "application/json", form} {
			post(p, true, time.Duration(i+1)*time.Second, "203.0.113.94", "/search", contentType, strconv.Itoa(31+i), []int{403, 200}[i/5])
		}
		ordinary(p)
	}
	practices[unusualCharset] = func(p *practiceSet) {
		post(p, true, 0, "203.0.113.95", "/search", form+"; charset=ibm037", "30", 200)
		ordinary(p)
	}
}
