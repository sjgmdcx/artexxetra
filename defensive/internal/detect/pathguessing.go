package detect

import (
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Path guessing is one source asking one host for many different paths that
// don't exist. It is MITRE ATT&CK T1595.003, Wordlist Scanning.
//
// The rule looks only at behaviour, because an attacker chooses their tool, their
// User-Agent and their speed. The limits below come from reasoning about ARTEX
// v0.7.2's code and ordinary websites. They have not been tuned on a lab run.
const (
	pathGuessing = "path-guessing"

	// The short window notices a fast attack early. The long one adds up a slow attack.
	shortWindow  = 5 * time.Minute
	shortGuesses = 20
	longWindow   = 24 * time.Hour
	longGuesses  = 40

	// Guesses must also be at least half of the different paths asked for. A
	// visitor, a search engine or a shared office address mostly gets real pages.
	guessShare = 2

	// A missing path that a real page pointed to is a broken link, not a guess.
	// But the client says which page that was, and may lie. So this many missing
	// paths count wherever they came from, at one in five of the paths asked for.
	anyMissing = 100
	anyShare   = 5
)

// limits are the parts of the rule that can be tuned.
type limits struct {
	shortWindow               time.Duration
	shortGuesses, longGuesses int
}

// span is one stretch of path guessing.
type span struct {
	first, last, triggered time.Time
	slow                   bool
}

// request is a store.Request with what the rule makes of it.
type request struct {
	store.Request
	key    string // the path, with ids replaced, so that a list of ids is one path
	absent bool   // the path does not exist and never did
	linked bool   // a page that this source was given pointed to it
}

func judge(requests []store.Request) []request {
	judged := make([]request, 0, len(requests))
	given := map[string]bool{}
	for _, r := range requests {
		if r.Status == 429 { // the host refused to say whether the path exists
			continue
		}
		absent := (r.Status == 404 || r.Status == 410) && !r.Exists
		linked := false
		if absent && r.Referer != "" {
			if page, err := url.Parse(r.Referer); err == nil {
				linked = given[page.EscapedPath()]
			}
		}
		if r.Status >= 200 && r.Status < 300 {
			given[r.Path] = true
		}
		judged = append(judged, request{r, pathKey(r.Path), absent, linked})
	}
	return judged
}

// findPathGuessing returns every stretch of path guessing in one actor's
// requests to one host, which must be in time order.
func findPathGuessing(requests []store.Request, l limits) []span {
	short, long := newWindow(l.shortWindow), newWindow(longWindow)
	var spans []span
	for _, r := range judge(requests) {
		short.add(r)
		long.add(r)
		if !r.absent {
			continue
		}
		fast := short.guesses.many(l.shortGuesses, guessShare, short.asked)
		slow := long.guesses.many(l.longGuesses, guessShare, long.asked) || long.missing.many(anyMissing, anyShare, long.asked)
		if !fast && !slow {
			continue
		}
		// When both windows agree, the short one gives the better start: the long
		// one may open with an unrelated broken link from hours before.
		from := long
		if fast {
			from = short
		}
		first := from.firstMissing()
		if n := len(spans); n > 0 && !first.After(spans[n-1].last) {
			spans[n-1].last = r.Time
			spans[n-1].slow = spans[n-1].slow && !fast
			continue
		}
		spans = append(spans, span{first: first, last: r.Time, triggered: r.Time, slow: !fast})
	}
	return spans
}

// window counts the different paths asked for in the last while.
type window struct {
	length  time.Duration
	recent  []request
	asked   counts
	guesses counts // absent, and no page pointed to it
	missing counts // absent, whether or not a page pointed to it
}

func newWindow(length time.Duration) *window {
	return &window{length: length, asked: counts{}, guesses: counts{}, missing: counts{}}
}

func (w *window) add(r request) {
	w.recent = append(w.recent, r)
	w.count(r, 1)
	for r.Time.Sub(w.recent[0].Time) > w.length {
		w.count(w.recent[0], -1)
		w.recent = w.recent[1:]
	}
}

func (w *window) count(r request, by int) {
	w.asked.add(r.key, by)
	if r.absent {
		w.missing.add(r.key, by)
		if !r.linked {
			w.guesses.add(r.key, by)
		}
	}
}

func (w *window) firstMissing() time.Time {
	for _, r := range w.recent {
		if r.absent {
			return r.Time
		}
	}
	return time.Time{}
}

// counts holds how often each path was seen. Its length is the number of different paths.
type counts map[string]int

func (c counts) add(key string, by int) {
	if c[key] += by; c[key] == 0 {
		delete(c, key)
	}
}

func (c counts) many(least, share int, asked counts) bool {
	return len(c) >= least && len(c)*share >= len(asked)
}

var (
	number = regexp.MustCompile(`^[0-9]+$`)
	longID = regexp.MustCompile(`^(?:[0-9a-fA-F]{16,}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$`)
)

// pathKey makes /orders/17 and /orders/18/ the same path. An app that asks for
// many deleted records is not guessing paths.
func pathKey(path string) string {
	parts := strings.Split(strings.TrimRight(path, "/"), "/")
	for i, part := range parts {
		if number.MatchString(part) || longID.MatchString(part) {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}
