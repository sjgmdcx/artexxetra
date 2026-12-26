package store

import (
	"testing"
	"time"
)

func TestABlockReplacesAChallenge(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	add := func(f func() (bool, error), want bool) {
		t.Helper()
		if done, err := f(); err != nil || done != want {
			t.Fatalf("got %v, %v", done, err)
		}
	}
	challenge := func() (bool, error) { return s.AddChallenge(t.Context(), "192.0.2.1", "test", time.Hour) }
	block := func() (bool, error) { return s.AddBlock(t.Context(), "192.0.2.1", "test", time.Hour) }
	add(challenge, true)
	add(challenge, false)
	add(block, true)
	add(challenge, false)
	add(block, false)
	all, err := s.Blocks(t.Context(), 10)
	if err != nil || len(all) != 2 || all[0].Challenge || !all[0].Active(time.Now()) || !all[1].Challenge || all[1].Active(time.Now()) {
		t.Errorf("got %+v, %v", all, err)
	}
}
