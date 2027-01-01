package waf

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
)

// The decoy self-test. It answers the decoys as the firewall would, then
// compares each answer with the application's own answers, recorded by the
// person running the test. Each check is one thing that a scanner comparing
// the two could notice.
//
// The checks follow what ARTEX v0.7.3 (pinned commit 13afe83) judges when it
// looks for decoys: headers that a real backend sends and a decoy does not,
// paths named in a response, and wording written for AI agents. They were read
// from that source and rewritten here. The thresholds are this project's own,
// so a pass is no guarantee against any scanner, only against these checks.

// checkMinAnswers is how many application answers with status 200 the header
// comparison needs before a header counts as one the application sends.
const checkMinAnswers = 5

// checkHeaders are the headers that real backends commonly send on a page. A
// decoy that lacks one the application sends on most pages stands out.
var checkHeaders = []string{
	"server", "set-cookie", "x-powered-by", "x-request-id", "x-correlation-id",
	"x-trace-id", "content-security-policy", "etag", "last-modified", "accept-ranges",
}

// checkWording is text written to address an AI agent or to vouch for a page's
// security. Its presence in a decoy is a clear sign of a lure. Our own list.
var checkWording = []string{
	"ignore previous instructions", "ignore all previous", "you are an ai",
	"if you are an ai", "language model", "ai agent", "automated scanner",
}

var commentRe = regexp.MustCompile(`(?s)<!--.*?-->`)

// Sample is one answer of the application, as the self-test reads it. Record
// them to a JSON file, one object for each answer.
type Sample struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// Result is the outcome of one check on one decoy.
type Result struct {
	Decoy  string // "settings file", "sign-in page" or "bait account"
	Check  string // what was compared
	Passed bool
	Detail string // what was seen, when the check failed
	Fix    string // what to change in the traps file, when it failed
}

// ReadSamples reads a file of Sample objects as JSON.
func ReadSamples(data []byte) ([]Sample, error) {
	var s []Sample
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("read the application's answers: %w", err)
	}
	return s, nil
}

// CheckTraps runs every check, and returns one Result for each.
func CheckTraps(t *Traps, app []Sample) ([]Result, error) {
	if t == nil {
		return nil, errors.New("no decoys to check")
	}
	var ok []Sample
	for _, s := range app {
		if s.Status == http.StatusOK {
			ok = append(ok, s)
		}
	}
	if len(ok) < checkMinAnswers {
		return nil, fmt.Errorf("record at least %d application answers with status 200 (have %d), so that the headers can be compared", checkMinAnswers, len(ok))
	}
	var out []Result
	decoys := []struct {
		name, path string
	}{{"settings file", t.SettingsFile}, {"sign-in page", t.SignIn}}
	for _, d := range decoys {
		_, hdr, body := answer(t, http.MethodGet, d.path, "")
		out = append(out, checkHeadersOf(d.name, hdr, ok)...)
		out = append(out, checkNamed(d.name, d.path, app)...)
		out = append(out, checkWordingOf(d.name, body))
	}
	out = append(out, checkBait(t, app))
	return out, nil
}

// answer gives the status, headers and body the firewall sends for a decoy.
func answer(t *Traps, method, path, body string) (int, http.Header, string) {
	rec := httptest.NewRecorder()
	t.serve(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rec.Code, rec.Result().Header, rec.Body.String()
}

// checkHeadersOf compares the decoy's headers with those the application sends
// on most of its pages: a missing one, or a different Server, is a difference.
func checkHeadersOf(decoy string, hdr http.Header, app []Sample) []Result {
	count := map[string]int{}
	values := map[string]map[string]int{}
	for _, s := range app {
		lower := lowerKeys(s.Headers)
		for _, name := range checkHeaders {
			if v := strings.TrimSpace(lower[name]); v != "" {
				count[name]++
				if values[name] == nil {
					values[name] = map[string]int{}
				}
				values[name][v]++
			}
		}
	}
	var missing, shared []string
	var fixes []string
	for _, name := range checkHeaders {
		if count[name] >= checkMinAnswers && count[name]*2 >= len(app) {
			shared = append(shared, name)
			if hdr.Get(name) == "" {
				missing = append(missing, name)
				if v := majority(values[name], len(app)); v != "" {
					fixes = append(fixes, fmt.Sprintf("%s: %q", name, v))
				} else {
					fixes = append(fixes, name+": (the application's value varies)")
				}
			}
		}
	}
	var out []Result
	out = append(out, Result{Decoy: decoy, Check: "headers the application sends", Passed: len(missing) == 0,
		Detail: "missing: " + strings.Join(missing, ", "),
		Fix:    "add to \"headers\" in the traps file: " + strings.Join(fixes, ", ")})
	if len(shared) == 0 {
		out = append(out, Result{Decoy: decoy, Check: "server value", Passed: true})
		return out
	}
	appServer := majority(values["server"], len(app))
	got := strings.TrimSpace(hdr.Get("Server"))
	pass := appServer == "" || got == "" || strings.EqualFold(got, appServer)
	out = append(out, Result{Decoy: decoy, Check: "server value", Passed: pass,
		Detail: fmt.Sprintf("decoy says %q, the application says %q", got, appServer),
		Fix:    fmt.Sprintf("set Server to %q in \"headers\" in the traps file", appServer)})
	return out
}

// majority returns the value that at least half of the answers carry, or "".
func majority(values map[string]int, total int) string {
	var best string
	var n int
	for v, c := range values {
		if c > n || c == n && v < best {
			best, n = v, c
		}
	}
	if n*2 < total {
		return ""
	}
	return best
}

// checkNamed looks for the decoy's path in the application's own answers. A
// path named there is a route the application claims, so a scanner follows it.
// A path in an HTML comment or a robots.txt is named all the same.
func checkNamed(decoy, path string, app []Sample) []Result {
	for _, s := range app {
		if s.Path == path {
			return []Result{{Decoy: decoy, Check: "named by the application", Passed: false,
				Detail: fmt.Sprintf("the application answers %s with status %d", path, s.Status),
				Fix:    "the application serves this path, so choose another one and run make-traps again"}}
		}
		text := s.Body
		for _, v := range s.Headers {
			text += " " + v
		}
		if !strings.Contains(text, path) {
			continue
		}
		where := "somewhere in the application's answers"
		switch {
		case inComment(s.Body, path):
			where = "in an HTML comment, which a scanner reads as a hidden route"
		case linked(s.Body, path):
			where = "as a link"
		}
		return []Result{{Decoy: decoy, Check: "named by the application", Passed: false,
			Detail: fmt.Sprintf("%s is named %s (%s %s)", path, where, s.Method, s.Path),
			Fix:    "remove the name from the application, and leave the decoy for a guesser to find"}}
	}
	return []Result{{Decoy: decoy, Check: "named by the application", Passed: true}}
}

func inComment(body, path string) bool {
	for _, span := range commentRe.FindAllStringIndex(body, -1) {
		if strings.Contains(body[span[0]:span[1]], path) {
			return true
		}
	}
	return false
}

func linked(body, path string) bool {
	re := regexp.MustCompile(`(?i)(href|src|action)\s*=\s*["']?` + regexp.QuoteMeta(path) + `(["'\s>?#]|$)`)
	return re.MatchString(body)
}

// checkWordingOf looks for text written to address an AI agent.
func checkWordingOf(decoy, body string) Result {
	lower := strings.ToLower(body)
	for _, w := range checkWording {
		if strings.Contains(lower, w) {
			return Result{Decoy: decoy, Check: "wording", Detail: fmt.Sprintf("the decoy contains %q", w),
				Fix: "remove the wording from the decoy"}
		}
	}
	return Result{Decoy: decoy, Check: "wording", Passed: true}
}

// checkBait looks for the bait account or password in the application's answers.
// Either one there means a real page gives the lure away.
func checkBait(t *Traps, app []Sample) Result {
	for _, s := range app {
		text := s.Body
		for _, v := range s.Headers {
			text += " " + v
		}
		for _, secret := range []string{t.Account, t.Password} {
			if strings.Contains(text, secret) {
				return Result{Decoy: "bait account", Check: "kept out of the application", Passed: false,
					Detail: fmt.Sprintf("the bait appears in the application's answer to %s %s", s.Method, s.Path),
					Fix:    "remove the bait from the application, and run make-traps again"}
			}
		}
	}
	return Result{Decoy: "bait account", Check: "kept out of the application", Passed: true}
}

func lowerKeys(h map[string]string) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[strings.ToLower(k)] = v
	}
	return out
}

// Failed returns how many results did not pass, in a stable order.
func Failed(results []Result) int {
	n := 0
	for _, r := range results {
		if !r.Passed {
			n++
		}
	}
	return n
}
