package scorecard

import (
	"context"
	"flag"
	"os"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the committed scorecard")

// The committed scorecard must match what the rules do now, so that a change in
// what is caught or wrongly flagged shows up in review.
func TestScorecardIsCurrent(t *testing.T) {
	results, err := Run(context.Background(), os.DirFS("testdata"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if r.Unreadable > 0 {
			t.Errorf("%s: %d lines could not be read", r.Case.Name, r.Unreadable)
		}
		if r.Verdict() == "false alarm" {
			t.Errorf("%s: ordinary traffic was flagged: %v", r.Case.Name, r.Found)
		}
	}
	var got strings.Builder
	if err := Write(&got, results); err != nil {
		t.Fatal(err)
	}
	const file = "../../intel/scorecard.md"
	if *update {
		if err := os.WriteFile(file, []byte(got.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != string(want) {
		t.Errorf("the scorecard changed. Run: go test ./internal/scorecard -update\n%s", got.String())
	}
}

func TestVerdicts(t *testing.T) {
	for want, r := range map[string]Result{
		"caught":      {Found: []Found{{Rule: "a"}}},
		"partly":      {Found: []Found{{Rule: "a"}}, Missed: []string{"b"}},
		"missed":      {},
		"quiet":       {Case: Case{Benign: true}},
		"false alarm": {Case: Case{Benign: true}, Found: []Found{{Rule: "a"}}},
	} {
		if got := r.Verdict(); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}
