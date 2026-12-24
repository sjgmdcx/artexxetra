package artex

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testToken = "test-access-token"

// The samples follow the field names in ARTEX v0.7.2's source. They were written
// by hand, not recorded from a real run.
func sample() map[string]http.HandlerFunc {
	send := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(body)) }
	}
	return map[string]http.HandlerFunc{
		"/api/tasks/12": send(`{"id":"12","name":"","description":"Test the shop, password=hunter2","status":"done","created_at":"2026-12-24T19:00:00+01:00","completed_at":"2026-12-24T18:30:00Z","tokens":{}}`),
		"/api/exploration/activity": send(`{"cursor":4,"items":[
			{"seq":1,"worker":"planner","ts":"2026-12-24T18:00:01Z","kind":"text","summary":"Plan"},
			{"seq":2,"intent_id":"7","worker":"w1","ts":"2026-12-24T18:01:00Z","kind":"tool_use","tool":"Bash","tool_use_id":"a","is_error":false,"summary":"Bash {\"command\":\"ffuf -H \\\"Cookie: s=hunter2\\\" -u http://shop.example/FUZZ\"}"},
			{"seq":3,"intent_id":"7","worker":"w1","ts":"2026-12-24T18:02:00Z","kind":"tool_result","tool":"Bash","tool_use_id":"a","is_error":true,"summary":"<script>alert(1)</script>"},
			{"seq":4,"intent_id":"7","worker":"w1","ts":"2026-12-24T18:03:00Z","kind":"tool_use","tool":"Bash","tool_use_id":"b","summary":"Bash {}"}]}`),
		"/api/traffic": send(`{"enabled":true,"count":9,"total":3,"exchanges":[
			{"id":"x1","ts":"2026-12-24T18:01:10Z","host":"shop.example","method":"GET","url":"http://u:hunter2@Shop.example:8080/admin%20a?id=1%27&token=hunter2#hunter2","status":404,"content_type":"text/html","resp_len":12,"task_id":"12"},
			{"id":"x2","ts":"2026-12-24T18:01:11Z","host":"shop.example","method":"GET","url":"http://other.example/","status":200,"resp_len":1,"task_id":"13"},
			{"id":"x3","ts":"never","host":"shop.example","method":"GET","url":"http://shop.example/","status":200,"resp_len":1,"task_id":"12"}]}`),
		"/api/exploration/findings": send(`[
			{"id":"5","vulnclass":"sqli","name":"SQL injection","severity":"high","status":"confirmed","summary":"<img src=x> in id","evidence":"hunter2","ts":"2026-12-24T18:20:00Z"},
			{"id":"6","vulnclass":"old","severity":"low","status":"pending","summary":"","inherited":true,"ts":"2026-12-23T18:20:00Z"}]`),
	}
}

func fakeARTEX(t *testing.T, routes map[string]http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("the client sent %s %s, but it must only read", r.Method, r.URL)
		}
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if h := routes[r.URL.Path]; h != nil {
			h(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetToken(testToken + "\n"); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRun(t *testing.T) {
	c := fakeARTEX(t, sample())
	run, err := c.Run(t.Context(), "12")
	if err != nil {
		t.Fatal(err)
	}
	at := func(minute, second int) time.Time { return time.Date(2026, 12, 24, 18, minute, second, 0, time.UTC) }
	if run.TaskID != "12" || run.Status != "done" || !run.Started.Equal(at(0, 0)) || !run.Finished.Equal(at(30, 0)) {
		t.Errorf("got run %+v", run)
	}
	if len(run.Actions) != 2 || run.Actions[0].Intent != "7" || !run.Actions[0].Failed || !run.Actions[0].Finished.Equal(at(2, 0)) || !run.Actions[1].Finished.IsZero() {
		t.Errorf("got actions %+v", run.Actions)
	}
	want := Request{ID: "x1", Time: at(1, 10), Method: "GET", Host: "shop.example", Path: "/admin%20a", Query: "id=1%27&token=[masked]", Status: 404, Bytes: 12}
	if len(run.Requests) != 1 || run.Requests[0] != want {
		t.Errorf("got requests %+v, want %+v", run.Requests, want)
	}
	if len(run.Findings) != 1 || run.Findings[0].Class != "sqli" {
		t.Errorf("got findings %+v", run.Findings)
	}
	if len(run.Warnings) != 1 || !strings.Contains(run.Warnings[0], "could not be read: 1") {
		t.Errorf("got warnings %q", run.Warnings)
	}
	stored, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), "hunter2") || strings.Contains(string(stored), testToken) {
		t.Errorf("the run still holds a secret: %s", stored)
	}
}

func TestRunReadsEveryPage(t *testing.T) {
	routes := sample()
	const total = 1201
	routes["/api/exploration/activity"] = func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.Atoi(r.FormValue("since"))
		limit, _ := strconv.Atoi(r.FormValue("limit"))
		items := []map[string]any{}
		for i := since + 1; i <= min(since+limit, total); i++ {
			items = append(items, map[string]any{"seq": i, "ts": "2026-12-24T18:01:00Z", "kind": "tool_use", "tool_use_id": fmt.Sprint(i)})
		}
		json.NewEncoder(w).Encode(map[string]any{"items": items, "cursor": since + len(items)})
	}
	routes["/api/traffic"] = func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.FormValue("page"))
		size, _ := strconv.Atoi(r.FormValue("size"))
		exchanges := []map[string]any{}
		for i := page * size; i < min((page+1)*size, total); i++ {
			exchanges = append(exchanges, map[string]any{"id": fmt.Sprint(i), "ts": "2026-12-24T18:01:00Z", "url": fmt.Sprintf("http://shop/%d", i), "task_id": "12"})
		}
		json.NewEncoder(w).Encode(map[string]any{"total": total, "exchanges": exchanges})
	}
	c := fakeARTEX(t, routes)
	run, err := c.Run(t.Context(), "12")
	if err != nil || len(run.Actions) != total || len(run.Requests) != total || len(run.Warnings) != 0 {
		t.Fatalf("got %d actions, %d requests, %v, %v, want %d of each", len(run.Actions), len(run.Requests), run.Warnings, err, total)
	}

	defer func(a, r int) { maxActions, maxRequests = a, r }(maxActions, maxRequests)
	maxActions, maxRequests = 400, 600
	run, err = c.Run(t.Context(), "12")
	if err != nil || len(run.Actions) != 400 || len(run.Requests) != 600 || len(run.Warnings) != 2 {
		t.Errorf("got %d actions, %d requests, %v, %v, want the limits and two warnings", len(run.Actions), len(run.Requests), run.Warnings, err)
	}
}

func TestRunWithoutLinkedRequestsSaysSo(t *testing.T) {
	routes := sample()
	routes["/api/traffic"] = func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`{"enabled":false,"exchanges":[]}`)) }
	run, err := fakeARTEX(t, routes).Run(t.Context(), "12")
	if err != nil || !slices.ContainsFunc(run.Warnings, func(w string) bool { return strings.Contains(w, "no requests") }) {
		t.Errorf("got %+v, %v, want a warning", run, err)
	}
}

func TestRunErrors(t *testing.T) {
	broken := map[string]http.HandlerFunc{
		"too large": func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(`"`))
			w.Write(make([]byte, maxResponseBytes))
		},
		"not JSON":     func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("<html>hunter2 " + testToken)) },
		"server error": func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "hunter2 "+testToken, 500) },
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		},
		"same page forever": func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(`{"cursor":0,"items":[` + strings.Repeat(`{},`, activityPage-1) + `{}]}`))
		},
	}
	for name, handler := range broken {
		t.Run(name, func(t *testing.T) {
			routes := sample()
			routes["/api/exploration/activity"] = handler
			routes["/elsewhere"] = func(http.ResponseWriter, *http.Request) { t.Error("the client followed a redirect") }
			_, err := fakeARTEX(t, routes).Run(t.Context(), "12")
			if err == nil {
				t.Fatal("got no error")
			}
			if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), testToken) {
				t.Errorf("the error repeats what ARTEX sent: %v", err)
			}
		})
	}
	running := sample()
	running["/api/tasks/12"] = func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"id":"12","status":"running","created_at":"2026-12-24T18:00:00Z"}`))
	}
	if _, err := fakeARTEX(t, running).Run(t.Context(), "12"); err == nil {
		t.Error("a running task was imported")
	}
	c := fakeARTEX(t, sample())
	for _, id := range []string{"", "active", "0", "-1", "12/../13", "99"} {
		if _, err := c.Run(t.Context(), id); err == nil {
			t.Errorf("task %q was imported", id)
		}
	}
	c.token = "wrong"
	if _, err := c.Run(t.Context(), "12"); err == nil || strings.Contains(err.Error(), "wrong") {
		t.Errorf("got %v for a wrong token", err)
	}
	for _, token := range []string{"", " ", "a\nb"} {
		if err := c.SetToken(token); err == nil {
			t.Errorf("SetToken(%q) succeeded", token)
		}
	}
}
