package httpapi

import (
	"context"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/block"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func TestApprovalCoversOneActionOnceAndExpires(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	propose := func() store.Proposal {
		p := store.Proposal{Kind: store.ProposeBlock, Source: "203.0.113.9", Seconds: 3600, Reason: "probing", Proposer: "soar"}
		if why, err := block.Check(ctx, s, nil, func(string) bool { return false }, &p); why != "" || err != nil {
			t.Fatal(why, err)
		}
		id, taken, err := s.Propose(ctx, p)
		if err != nil || !taken {
			t.Fatal(taken, err)
		}
		p, _, err = s.Proposal(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	first := propose()
	if again := propose(); again.ID != first.ID {
		t.Errorf("the same waiting proposal was noted twice")
	}
	if done, err := s.DecideProposal(ctx, first, true); !done || err != nil {
		t.Fatal(done, err)
	}
	if done, _ := s.DecideProposal(ctx, first, true); done {
		t.Error("an approval was used twice")
	}
	second := propose()
	if second.ID == first.ID {
		t.Fatal("an answered proposal was reused")
	}
	// A block proposed before a stop can't be approved during it.
	if _, err := s.StartStop(ctx, "cutting off customers"); err != nil {
		t.Fatal(err)
	}
	exact := second
	if why, err := block.Check(ctx, s, nil, nil, &exact); why != block.StoppedReason || err != nil {
		t.Errorf("during a stop: %q, %v", why, err)
	}
	if second.Expires.Sub(second.Asked) != store.ProposalLife {
		t.Errorf("expires %v after it was asked", second.Expires.Sub(second.Asked))
	}
}

func TestEmergencyStopEmptiesEveryList(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.AddBlock(ctx, "203.0.113.9", "test", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Contain(ctx, store.Containment{Kind: store.IsolateMachine, Machine: "web1", Reason: "test"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	lists := func() (string, string) {
		blocks, err := block.List(ctx, s, nil)
		if err != nil {
			t.Fatal(err)
		}
		contained, err := block.Containments(ctx, s, "web1", nil)
		if err != nil {
			t.Fatal(err)
		}
		return blocks, contained
	}
	before := time.Now()
	if b, c := lists(); b == "" || c == "" {
		t.Fatalf("nothing in force: %q, %q", b, c)
	}
	if done, err := s.StartStop(ctx, "test"); !done || err != nil {
		t.Fatal(done, err)
	}
	if b, c := lists(); b != "" || c != "" {
		t.Errorf("during a stop: %q, %q", b, c)
	}
	if done, err := s.EndStop(ctx); !done || err != nil {
		t.Fatal(done, err)
	}
	if b, c := lists(); b == "" || c == "" {
		t.Errorf("after a stop: %q, %q", b, c)
	}
	if released, err := s.Released(ctx, before); !released || err != nil {
		t.Errorf("released = %v, %v", released, err)
	}
	if released, err := s.Released(ctx, time.Now()); released || err != nil {
		t.Errorf("released since now = %v, %v", released, err)
	}
}
