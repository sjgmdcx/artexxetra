package replay

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All of this is made up.

func TestInconclusiveIsNeverFixed(t *testing.T) {
	for _, c := range [][3]string{
		{"completed", "fixed", Fixed}, {"completed", "reproduced", StillThere}, {"completed", "inconclusive", NotConfirmed},
		{"failed", "fixed", NotConfirmed}, {"stopped", "fixed", NotConfirmed}, {"running", "fixed", NotConfirmed}, {"completed", "", NotConfirmed},
	} {
		if got := outcome(c[0], c[1]); got != c[2] {
			t.Errorf("%s %s: %s", c[0], c[1], got)
		}
	}
}

func TestRuleIsCheckedApartFromTheFix(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	start := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	later := start.Add(24 * time.Hour)
	run := &artex.Run{Source: "http://artex", TaskID: "1", Name: "lab", Started: start, Findings: []artex.Finding{{ID: "7", Name: "Injection"}, {ID: "8", Name: "Open file"}}}
	var events []event.Event
	log := func(at time.Time, path string) {
		events = append(events, event.Event{Time: at, Kind: event.KindWeb, Source: netip.MustParseAddr("192.0.2.66"), Host: "shop",
			Web: &event.Web{Method: "GET", Path: path, Status: 200}})
	}
	for i, path := range []string{"/a", "/b", "/c", "/d"} {
		at := start.Add(time.Duration(i) * time.Second)
		run.Requests = append(run.Requests, artex.Request{ID: path, Time: at, Method: "GET", Host: "shop", Path: path, Status: 200})
		log(at, path)
	}
	log(later, "/a")
	if err := s.SaveRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	if err := s.Receive(ctx, events, "test", "shop", 0); err != nil {
		t.Fatal(err)
	}
	id, findings, err := s.RunFindings(ctx, "http://artex", "1")
	if err != nil || len(findings) != 2 {
		t.Fatal(findings, err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/exploration/findings/7/retests" {
			t.Errorf("asked %s %s", r.Method, r.URL.Path)
		}
		stamp := func(t time.Time) string { return t.Format(time.RFC3339) }
		w.Write([]byte(`{"retests":[{"id":2,"status":"completed","verdict":"fixed","started_at":"` + stamp(later.Add(-time.Second)) + `","finished_at":"` + stamp(later.Add(time.Minute)) + `"},{"id":1,"status":"completed","verdict":"reproduced"}]}`))
	}))
	defer server.Close()
	client, err := artex.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SetToken("made-up"); err != nil {
		t.Fatal(err)
	}
	retest, err := client.Retest(ctx, "7")
	if err != nil || retest.ID != 2 {
		t.Fatal(retest, err)
	}
	if err := s.SaveRetest(ctx, id, "7", *retest); err != nil {
		t.Fatal(err)
	}

	check := func(rule string) {
		t.Helper()
		fixes, err := Fixes(ctx, s)
		if err != nil || len(fixes) != 1 || fixes[0].Fix != Fixed || fixes[0].Rule != rule {
			t.Fatalf("got %+v %v, want rule %s", fixes, err, rule)
		}
	}
	check(RuleMissed)
	if err := s.SaveDetection(ctx, store.Detection{Rule: "injection", Source: "192.0.2.66", Host: "shop", First: later, Last: later, Triggered: later}, nil); err != nil {
		t.Fatal(err)
	}
	check(RuleCaught)
}
