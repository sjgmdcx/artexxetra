package access

import (
	"slices"
	"testing"
)

func TestARoleCannotDoWhatItsPoliciesDoNotAllow(t *testing.T) {
	if Allows(AlertsWrite, "viewer") {
		t.Fatal("a viewer may change alerts")
	}
	if !Allows(AlertsWrite, "viewer", "analyst") {
		t.Fatal("an analyst may not change alerts")
	}
	if Allows(UsersManage, "analyst", "responder", "operator") {
		t.Fatal("no policy but the administrator's may manage users")
	}
	if Allows(AlertsRead, "no such policy") {
		t.Fatal("an unknown policy granted a permission")
	}
	if Allows(AlertsRead) {
		t.Fatal("no policies granted a permission")
	}
}

func TestMachinesCanOnlyReadTheBlockList(t *testing.T) {
	got := Grants("machine")
	if len(got) != 1 || !got[BlockList] {
		t.Fatalf("machine policy grants %v, want only %s", got, BlockList)
	}
}

func TestEveryPolicyGrantsKnownPermissionsOnly(t *testing.T) {
	for _, name := range PolicyNames() {
		perms, _ := PolicyPermissions(name)
		for _, perm := range perms {
			if !Known(perm) {
				t.Errorf("policy %s grants %s, which is not a permission", name, perm)
			}
		}
	}
}

func TestPermissionsAreListedOnce(t *testing.T) {
	seen := map[string]bool{}
	for _, perm := range Permissions {
		if seen[perm] {
			t.Errorf("%s is listed twice", perm)
		}
		seen[perm] = true
	}
	if !slices.Contains(Permissions, Admin) {
		t.Fatal("the administrator permission is not listed")
	}
}

func TestNamesForRolesAndGroups(t *testing.T) {
	for name, want := range map[string]bool{"Analysts 1": true, "x": true, "": false, "a/b": false, "a.b": false, "averyveryveryveryveryveryveryverylongname1234567": false} {
		if got := Valid(name); got != want {
			t.Errorf("Valid(%q) = %v, want %v", name, got, want)
		}
	}
}
