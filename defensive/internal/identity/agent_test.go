package identity

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// directory answers samba-tool with one account's state.
type directory struct {
	disabled, broken bool
	calls            []string
}

func (d *directory) run(_ context.Context, name string, args ...string) ([]byte, error) {
	d.calls = append(d.calls, name+" "+strings.Join(args, " "))
	switch args[1] {
	case "disable":
		if d.broken {
			return nil, errors.New("no rights")
		}
		d.disabled = true
	case "enable":
		d.disabled = false
	case "show":
		if d.disabled {
			return []byte("userAccountControl: 514\n"), nil
		}
		return []byte("userAccountControl: 512\n"), nil
	}
	return nil, nil
}

func (d *directory) changes() (n int) {
	for _, c := range d.calls {
		if !strings.Contains(c, " show ") {
			n++
		}
	}
	return n
}

func TestOnlyWhatWasChangedIsUndone(t *testing.T) {
	ctx := context.Background()
	for _, already := range []bool{false, true} {
		d := &directory{disabled: already}
		a := Agent{Run: d.run, Kinds: []string{ADUser}, State: t.TempDir()}
		e := Entry{ID: 1, Kind: ADUser, Target: "alice"}
		for range 2 {
			if got := a.Apply(ctx, List{Apply: []Entry{e}}); len(got) != 1 || got[0].State != "applied" {
				t.Fatalf("already %v: %+v", already, got)
			}
		}
		// Said again, it is only read back. Disabling a disabled account is harmless.
		if d.changes() != 1 {
			t.Errorf("already %v: %d changes, want 1", already, d.changes())
		}
		if got := a.Apply(ctx, List{Gone: []Entry{e}}); len(got) != 1 || got[0].State != "removed" {
			t.Fatalf("already %v: %+v", already, got)
		}
		if d.disabled != already {
			t.Errorf("already %v: left disabled %v", already, d.disabled)
		}
	}
}

func TestFailuresAreReported(t *testing.T) {
	ctx := context.Background()
	d := &directory{broken: true}
	a := Agent{Run: d.run, Kinds: []string{ADUser}, Keep: []string{"Breakglass"}, State: t.TempDir()}
	for _, e := range []Entry{
		{ID: 1, Kind: ADUser, Target: "alice"},
		{ID: 2, Kind: ADUser, Target: "breakglass"},
		{ID: 3, Kind: ADUser, Target: "Administrator"},
		{ID: 4, Kind: ADUser, Target: "-H=ldap://elsewhere"},
	} {
		if got := a.Apply(ctx, List{Apply: []Entry{e}}); len(got) != 1 || got[0].State != "failed" {
			t.Errorf("%s: %+v", e.Target, got)
		}
	}
	// Nothing about the refused ones reached a command.
	if slices.ContainsFunc(d.calls, func(c string) bool { return strings.Contains(c, "eakglass") || strings.Contains(c, "elsewhere") }) {
		t.Errorf("calls: %v", d.calls)
	}
	// A change with no record is left alone.
	if got := a.Apply(ctx, List{Gone: []Entry{{ID: 9, Kind: ADUser, Target: "alice"}}}); got[0].State != "failed" {
		t.Errorf("%+v", got)
	}
	// Kinds it was not set to handle are left to others.
	if got := a.Apply(ctx, List{Apply: []Entry{{ID: 5, Kind: AWSRole, Target: "admin"}}}); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestEveryKindRefusesOptions(t *testing.T) {
	for name := range kinds {
		for _, target := range []string{"", "-rf", "--all/x", "a b", "a;b", "a\nb"} {
			if Refusal(name, target) == "" {
				t.Errorf("%s took %q", name, target)
			}
		}
	}
}

func TestEntraDisablesRevokesAndReadsBack(t *testing.T) {
	ctx := context.Background()
	for _, revokes := range []bool{true, false} {
		enabled, valid := false, "2020-01-01T00:00:00Z" // disabled before we came
		var calls []string
		run := func(_ context.Context, name string, args ...string) ([]byte, error) {
			call := name + " " + strings.Join(args, " ")
			calls = append(calls, call)
			switch {
			case strings.Contains(call, "revokeSignInSessions"):
				if revokes {
					valid = time.Now().UTC().Format(time.RFC3339)
				}
			case strings.Contains(call, "--method patch"):
				enabled = strings.Contains(call, "true")
			default:
				return fmt.Appendf(nil, `{"accountEnabled":%v,"signInSessionsValidFromDateTime":%q}`, enabled, valid), nil
			}
			return nil, nil
		}
		a := Agent{Run: run, Kinds: []string{EntraUser}, State: t.TempDir()}
		e := Entry{ID: 1, Kind: EntraUser, Target: "alice@lab.example"}
		got := a.Apply(ctx, List{Apply: []Entry{e}})
		if want := map[bool]string{true: "applied", false: "failed"}[revokes]; got[0].State != want {
			t.Errorf("revokes %v: %+v, calls %v", revokes, got, calls)
		}
		// Disabled before, so it is not enabled at the end.
		if got := a.Apply(ctx, List{Gone: []Entry{e}}); got[0].State != "removed" || enabled {
			t.Errorf("revokes %v: %+v, enabled %v", revokes, got, enabled)
		}
	}
}

func TestARevocationThatCannotBeUndoneIsNotRepeated(t *testing.T) {
	ctx := context.Background()
	there, deletes := true, 0
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if args[0] == "delete" {
			there, deletes = false, deletes+1
		}
		if args[0] == "get" && there {
			return []byte("kubernetes.io/service-account-token"), nil
		}
		return nil, nil
	}
	a := Agent{Run: run, Kinds: []string{K8sToken}, State: t.TempDir()}
	e := Entry{ID: 1, Kind: K8sToken, Target: "default/ci-token"}
	// Contained, a stop, then the stop ends.
	for _, list := range []List{{Apply: []Entry{e}}, {Gone: []Entry{e}}, {Apply: []Entry{e}}} {
		if got := a.Apply(ctx, list); got[0].State == "failed" {
			t.Fatalf("%+v", got)
		}
	}
	if deletes != 1 {
		t.Errorf("deleted %d times", deletes)
	}
}
