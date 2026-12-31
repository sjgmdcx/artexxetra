package store

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func openForAccess(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestANewPersonCanDoNothingUntilGivenARole(t *testing.T) {
	s := openForAccess(t)
	ctx := context.Background()
	id, err := s.Touch(ctx, "https://issuer.example", "sub-1", "Ann", "ann@example.com")
	if err != nil {
		t.Fatal(err)
	}
	roles, policies, err := s.EffectivePolicies(ctx, id.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(roles) != 0 || len(policies) != 0 {
		t.Fatalf("a new person has roles %v and policies %v", roles, policies)
	}
	again, _ := s.Touch(ctx, "https://issuer.example", "sub-1", "Ann B", "ann@example.com")
	if again.ID != id.ID || again.Name != "Ann B" {
		t.Fatalf("second sign-in made %+v, want the same identity renamed", again)
	}
}

func TestARoleReachesAPersonThroughAGroupAndStopsWhenDisabled(t *testing.T) {
	s := openForAccess(t)
	ctx := context.Background()
	if err := s.SaveRole(ctx, "Analysts", []string{"analyst"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveGroup(ctx, "SOC", []string{"Analysts"}); err != nil {
		t.Fatal(err)
	}
	// An admin keeps the console usable whatever happens to Ann.
	admin, _ := s.Touch(ctx, "https://issuer.example", "admin", "Root", "")
	if err := s.SetRoles(ctx, admin.ID, []string{"administrator"}); err != nil {
		t.Fatal(err)
	}
	ann, _ := s.Touch(ctx, "https://issuer.example", "ann", "Ann", "")
	if err := s.SetGroups(ctx, ann.ID, []string{"SOC"}); err != nil {
		t.Fatal(err)
	}
	roles, policies, _ := s.EffectivePolicies(ctx, ann.ID)
	if !slices.Equal(roles, []string{"Analysts"}) || !slices.Contains(policies, "analyst") {
		t.Fatalf("group gave roles %v and policies %v", roles, policies)
	}
	if err := s.SetDisabled(ctx, ann.ID, true); err != nil {
		t.Fatal(err)
	}
	roles, policies, _ = s.EffectivePolicies(ctx, ann.ID)
	if len(roles) != 0 || len(policies) != 0 {
		t.Fatalf("a disabled person still has %v and %v", roles, policies)
	}
}

func TestTheLastAdministratorCannotBeRemovedOrDisabled(t *testing.T) {
	s := openForAccess(t)
	ctx := context.Background()
	admin, _ := s.Touch(ctx, "https://issuer.example", "admin", "Root", "")
	if err := s.SetRoles(ctx, admin.ID, []string{"administrator"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDisabled(ctx, admin.ID, true); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("disabling the last administrator returned %v", err)
	}
	if err := s.RemoveIdentity(ctx, admin.ID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("removing the last administrator returned %v", err)
	}
	if err := s.SaveRole(ctx, "administrator", []string{"viewer"}); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("taking the administrator policy from the only administrator returned %v", err)
	}
	if err := s.RemoveRole(ctx, "administrator"); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("removing the only administrator role returned %v", err)
	}
}

func TestUnknownRolesAndPoliciesAreRefused(t *testing.T) {
	s := openForAccess(t)
	ctx := context.Background()
	ann, _ := s.Touch(ctx, "https://issuer.example", "ann", "Ann", "")
	if err := s.SetRoles(ctx, ann.ID, []string{"ghost"}); !errors.Is(err, ErrUnknown) {
		t.Fatalf("an unknown role returned %v", err)
	}
	if err := s.SaveRole(ctx, "Custom", []string{"do:everything"}); err == nil {
		t.Fatal("an unknown policy was saved")
	}
}

func TestMachineTokensAreNotShownAgainAndNameOneMachine(t *testing.T) {
	s := openForAccess(t)
	ctx := context.Background()
	token, err := s.AddMachineToken(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	name, err := s.MachineToken(ctx, token)
	if err != nil || name != "web1" {
		t.Fatalf("token gave %q, %v", name, err)
	}
	if name, _ := s.MachineToken(ctx, "not a token"); name != "" {
		t.Fatalf("a wrong token named %q", name)
	}
}
