package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func trailOf(t *testing.T, s *Store) Trail {
	t.Helper()
	got, err := s.CheckTrail(t.Context(), 100, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestTrailShowsWhatWasAltered(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	person := By(context.Background(), "console")
	for _, source := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		if done, err := s.AddBlock(person, source, "scanning", time.Hour); err != nil || !done {
			t.Fatal(done, err)
		}
	}
	if done, _ := s.AddBlock(person, "203.0.113.1", "again", time.Hour); done {
		t.Fatal("blocked twice")
	}
	if done, err := s.LiftBlock(person, 2); err != nil || !done {
		t.Fatal(done, err)
	}
	report := []BlockReport{{Block: 1, State: "applied"}}
	for range 2 {
		if err := s.ReportBlocks(t.Context(), "web1", report); err != nil {
			t.Fatal(err)
		}
	}
	good := trailOf(t, s)
	if good.Problem != "" || good.Count != 5 || good.Latest[0].Action != "block applied" || good.Latest[0].Actor != "machine web1" ||
		good.Latest[1].Action != "lifted block" || good.Latest[1].Subject != "203.0.113.2" || good.Latest[1].Actor != "console" {
		t.Fatalf("%+v", good)
	}

	change := func(query string, undo bool, want string) {
		t.Helper()
		if _, err := s.db.Exec("CREATE TABLE kept AS SELECT * FROM actions"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(query); err != nil {
			t.Fatal(err)
		}
		if got := trailOf(t, s).Problem; !strings.Contains(got, want) {
			t.Errorf("%s: %q", query, got)
		}
		for _, q := range []string{"DELETE FROM actions", "INSERT INTO actions SELECT * FROM kept", "DROP TABLE kept"} {
			if _, err := s.db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		if got := trailOf(t, s).Problem; got != "" {
			t.Fatalf("after putting it back: %s", got)
		}
	}
	change("UPDATE actions SET actor = 'someone else' WHERE id = 4", true, "Entry 4 is not as it was recorded")
	change("UPDATE actions SET subject = 'x', detail = '' WHERE id = 1", true, "Entry 1 is not")
	change("DELETE FROM actions WHERE id = 3", true, "Entry 3 is missing")
	change("DELETE FROM actions WHERE id = 5", true, "after 4 have been removed")

	// A hash noted elsewhere catches an end cut off and the count reset.
	if _, err := s.db.Exec("DELETE FROM actions WHERE id = 5; UPDATE sqlite_sequence SET seq = 4 WHERE name = 'actions'"); err != nil {
		t.Fatal(err)
	}
	got, err := s.CheckTrail(t.Context(), 0, 5, good.Head)
	if err != nil || !strings.Contains(got.Problem, "noted earlier") {
		t.Fatalf("%+v %v", got, err)
	}

	// Without the key the hashes can't be redone.
	if err := os.WriteFile(filepath.Join(dir, "trail.key"), []byte(strings.Repeat("x", 52)), 0o600); err != nil {
		t.Fatal(err)
	}
	other, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if p := trailOf(t, other).Problem; !strings.Contains(p, "Entry 1") {
		t.Errorf("another key: %q", p)
	}
}
