package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Made-up forks and commit IDs. Nothing here is a real repository.
const (
	oldA = "1111111111111111111111111111111111111111"
	newA = "2222222222222222222222222222222222222222"
	newB = "3333333333333333333333333333333333333333"
)

var now = time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)

func recent(days int) string { return now.AddDate(0, 0, -days).Format(time.RFC3339) }

// fakeAPI serves a small fork network. fork-a has moved, fork-b is new, fork-c is
// unchanged, and the rest are left out for one reason or another.
func fakeAPI(t *testing.T) *httptest.Server {
	t.Helper()
	forks := []map[string]any{
		{"full_name": "example-org/fork-a", "default_branch": "main", "pushed_at": recent(2)},
		{"full_name": "example-org/fork-b", "default_branch": "main", "pushed_at": recent(10)},
		{"full_name": "example-org/fork-c", "default_branch": "main", "pushed_at": recent(3)},
		{"full_name": "example-org/old", "default_branch": "main", "pushed_at": recent(400)},
		{"full_name": "example-org/archived", "default_branch": "main", "pushed_at": recent(1), "archived": true},
		{"full_name": "sjgmdcx/artex", "default_branch": "main", "pushed_at": recent(1)},
		{"full_name": "example-org/bad/name", "default_branch": "main", "pushed_at": recent(1)},
		{"full_name": "example-org/no-branch", "default_branch": "", "pushed_at": recent(1)},
		{"full_name": "example-org/fails", "default_branch": "main", "pushed_at": recent(1)},
	}
	heads := map[string]string{
		"example-org/fork-a": newA,
		"example-org/fork-b": newB,
		"example-org/fork-c": oldA,
		"example-org/fails":  "",
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case path == "/repos/BaaRai/ARTEX/forks":
			if r.URL.Query().Get("page") != "1" {
				_ = json.NewEncoder(w).Encode([]any{})
				return
			}
			_ = json.NewEncoder(w).Encode(forks)
		case strings.HasSuffix(path, "/commits/main"):
			repo := strings.TrimSuffix(strings.TrimPrefix(path, "/repos/"), "/commits/main")
			sha, ok := heads[repo]
			if !ok || sha == "" {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": sha})
		case path == "/repos/example-org/fork-a/compare/"+oldA+"..."+newA:
			_ = json.NewEncoder(w).Encode(map[string]any{"ahead_by": 2, "files": []map[string]string{
				{"filename": "agent/ua.go", "status": "modified"},
				{"filename": "tools/`new`.py", "status": "added"},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
}

func testClient(server *httptest.Server) client {
	return client{base: server.URL, http: server.Client()}
}

func TestFindsNewAndChangedForksOnly(t *testing.T) {
	server := fakeAPI(t)
	defer server.Close()
	baseline := map[string]string{"example-org/fork-a": oldA, "example-org/fork-c": oldA, "example-org/gone": oldA}
	res, err := scan(testClient(server), now, 90, baseline)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.added) != 1 || res.added[0].name != "example-org/fork-b" {
		t.Fatalf("added = %+v", res.added)
	}
	if len(res.changed) != 1 || res.changed[0].name != "example-org/fork-a" {
		t.Fatalf("changed = %+v", res.changed)
	}
	if res.changed[0].ahead != 2 || res.changed[0].total != 2 {
		t.Errorf("ahead %d total %d", res.changed[0].ahead, res.changed[0].total)
	}
	if len(res.state) != 3 || res.state["example-org/fork-c"] != oldA || res.state["example-org/fork-b"] != newB {
		t.Errorf("state = %v", res.state)
	}
	if _, ok := res.state["example-org/gone"]; ok {
		t.Error("a fork that is not in the list kept its place")
	}
}

func TestFileNamesAreKeptPlain(t *testing.T) {
	server := fakeAPI(t)
	defer server.Close()
	res, err := scan(testClient(server), now, 90, map[string]string{"example-org/fork-a": oldA})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(res.changed[0].files, "\n")
	if strings.Contains(got, "`") || !strings.Contains(got, "agent/ua.go (modified)") {
		t.Errorf("files = %q", got)
	}
}

func TestFailedForkKeepsItsOldCommit(t *testing.T) {
	server := fakeAPI(t)
	defer server.Close()
	baseline := map[string]string{"example-org/fails": oldA, "example-org/fork-c": oldA}
	res, err := scan(testClient(server), now, 90, baseline)
	if err != nil {
		t.Fatal(err)
	}
	if res.failed != 1 || res.state["example-org/fails"] != oldA {
		t.Errorf("failed %d, state %v", res.failed, res.state)
	}
}

func TestTooManyFailuresStopTheRun(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/BaaRai/ARTEX/forks" {
			_ = json.NewEncoder(w).Encode([]map[string]any{{"full_name": "example-org/x", "default_branch": "main", "pushed_at": recent(1)}})
			return
		}
		http.Error(w, "blocked", http.StatusForbidden)
	}))
	defer server.Close()
	if _, err := scan(testClient(server), now, 90, map[string]string{}); err == nil {
		t.Fatal("want an error when every fork fails")
	}
}

func TestCapsTheListAndLeavesTheRestForNextTime(t *testing.T) {
	var forks []map[string]any
	for i := 0; i < maxListed+3; i++ {
		forks = append(forks, map[string]any{"full_name": "example-org/f" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26)), "default_branch": "main", "pushed_at": recent(1)})
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/BaaRai/ARTEX/forks" {
			if r.URL.Query().Get("page") == "1" {
				_ = json.NewEncoder(w).Encode(forks)
				return
			}
			_ = json.NewEncoder(w).Encode([]any{})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"sha": newA})
	}))
	defer server.Close()
	res, err := scan(testClient(server), now, 90, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.added) != maxListed || len(res.state) != maxListed {
		t.Fatalf("listed %d, recorded %d", len(res.added), len(res.state))
	}
}

func TestStateRoundTrip(t *testing.T) {
	report, err := render(result{
		added: []change{{name: "example-org/fork-b", head: newB}},
		state: map[string]string{"example-org/fork-b": newB},
	})
	if err != nil || report == "" {
		t.Fatal(report, err)
	}
	got := readState(strings.NewReader(report))
	if got["example-org/fork-b"] != newB || len(got) != 1 {
		t.Errorf("read back %v", got)
	}
}

func TestBadStateIsIgnored(t *testing.T) {
	for _, in := range []string{"", "no comment here", "<!-- fork-watch-state: {not json -->", `<!-- fork-watch-state: {"example-org/x":"not a commit"} -->`} {
		if got := readState(strings.NewReader(in)); len(got) != 0 {
			t.Errorf("%q gave %v", in, got)
		}
	}
}

func TestNothingNewGivesNoReport(t *testing.T) {
	report, err := render(result{state: map[string]string{"example-org/fork-c": oldA}})
	if err != nil || report != "" {
		t.Errorf("report %q, err %v", report, err)
	}
}

func TestReportSaysWhatWasNotDone(t *testing.T) {
	report, err := render(result{changed: []change{{name: "example-org/fork-a", old: oldA, head: newA, unread: true}}, state: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Nothing was cloned, downloaded, built or run", "could not be read", "Never run a fork"} {
		if !strings.Contains(report, want) {
			t.Errorf("missing %q", want)
		}
	}
}
