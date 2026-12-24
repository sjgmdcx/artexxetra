package store

import (
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
)

func TestSaveRunReplacesTheSameRun(t *testing.T) {
	s := open(t, t.TempDir())
	run := &artex.Run{Source: "http://artex", TaskID: "12", Name: "Shop", Status: "paused", Started: start,
		Actions:  []artex.Action{{Seq: 1, Tool: "Bash", Started: start}, {Seq: 2, Tool: "Bash", Started: start, Finished: start}},
		Requests: []artex.Request{{ID: "x", Time: start, Host: "shop", Path: "/"}},
		Findings: []artex.Finding{{ID: "5", Class: "sqli"}}}
	if err := s.SaveRun(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	run.Status, run.Finished, run.Actions, run.Warnings = "done", start.Add(time.Hour), run.Actions[:1], []string{"careful"}
	if err := s.SaveRun(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	other := *run
	other.Started = start.Add(-time.Hour) // the same task number in a reinstalled ARTEX
	if err := s.SaveRun(t.Context(), &other); err != nil {
		t.Fatal(err)
	}
	runs, err := s.Runs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 {
		t.Fatalf("got %d runs, want 2: %+v", len(runs), runs)
	}
	r := runs[0]
	if r.Status != "done" || r.Finished == nil || !r.Started.Equal(start) || r.Actions != 1 || r.Requests != 1 || r.Findings != 1 || len(r.Warnings) != 1 {
		t.Errorf("got %+v", r)
	}
	var orphans int
	if err := s.db.QueryRow("SELECT count(*) FROM run_actions WHERE run NOT IN (SELECT id FROM runs)").Scan(&orphans); err != nil || orphans != 0 {
		t.Errorf("%d actions were left behind, %v", orphans, err)
	}
}
