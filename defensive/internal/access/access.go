// Package access says what a signed-in person may do. A permission is one thing
// the service can be asked to do. A policy is a named set of permissions, fixed
// in this file. A role is a named set of policies and a group gives its roles to
// its members, both kept in the database and managed in the console. Anything not
// granted is refused.
package access

import (
	"slices"
	"strings"
)

// Permissions. Each API route needs exactly one of them.
const (
	HealthRead        = "health:read"
	EventsRead        = "events:read"
	TrailRead         = "trail:read"
	NotificationsRead = "notifications:read"
	RunsRead          = "runs:read"
	HuntRun           = "hunt:run"
	ReportsRead       = "reports:read"
	ReportsWrite      = "reports:write"
	AlertsRead        = "alerts:read"
	AlertsWrite       = "alerts:write"
	ApprovalsRead     = "approvals:read"
	ApprovalsDecide   = "approvals:decide"
	RulesRead         = "rules:read"
	RulesWrite        = "rules:write"
	CoverageRead      = "coverage:read"
	CoverageWrite     = "coverage:write"
	ContainRead       = "contain:read"
	ContainWrite      = "contain:write"
	BlockRead         = "block:read"
	BlockCreate       = "block:create"
	BlockLift         = "block:lift"
	BlockList         = "block:list" // read by the firewall's machine token, and nothing else
	KnownRead         = "known:read"
	KnownWrite        = "known:write"
	StopRead          = "stop:read"
	StopWrite         = "stop:write"
	PolicyRead        = "policy:read"
	PolicyWrite       = "policy:write"
	RunsStart         = "runs:start"   // start an ARTEX task from the console
	RunsStop          = "runs:stop"    // pause an ARTEX task started from the console
	UsersManage       = "users:manage" // users, groups, roles and their policies
)

// Permissions lists every permission, in the order the console shows them.
var Permissions = []string{
	HealthRead, EventsRead, TrailRead, NotificationsRead, RunsRead, HuntRun,
	ReportsRead, ReportsWrite, AlertsRead, AlertsWrite, ApprovalsRead, ApprovalsDecide,
	RulesRead, RulesWrite, CoverageRead, CoverageWrite, ContainRead, ContainWrite,
	BlockRead, BlockCreate, BlockLift, BlockList, KnownRead, KnownWrite,
	StopRead, StopWrite, PolicyRead, PolicyWrite, RunsStart, RunsStop, UsersManage,
}

// Policies are the named sets of permissions a role can hold. They are fixed.
var policies = map[string][]string{
	"viewer": {
		HealthRead, EventsRead, TrailRead, NotificationsRead, RunsRead, ReportsRead,
		AlertsRead, ApprovalsRead, RulesRead, CoverageRead, ContainRead, BlockRead,
		KnownRead, StopRead, PolicyRead,
	},
	"analyst": {AlertsWrite, RulesWrite, ReportsWrite, KnownWrite},
	"responder": {
		BlockCreate, BlockLift, ContainWrite, StopWrite, ApprovalsDecide, RunsStop,
	},
	"operator":      {HuntRun, CoverageWrite, RunsStart, RunsStop},
	"administrator": {UsersManage, PolicyWrite},
	"machine":       {BlockList},
}

// PolicyNames lists the policies a role may hold, sorted.
func PolicyNames() []string {
	names := make([]string, 0, len(policies))
	for name := range policies {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// PolicyPermissions returns the permissions a policy grants, and whether it exists.
func PolicyPermissions(name string) ([]string, bool) {
	perms, ok := policies[name]
	return perms, ok
}

// Grants returns the permissions held by the given policies. Unknown names grant nothing.
func Grants(policyNames ...string) map[string]bool {
	granted := map[string]bool{}
	for _, name := range policyNames {
		for _, perm := range policies[name] {
			granted[perm] = true
		}
	}
	return granted
}

// Allows reports whether the given policies grant a permission.
func Allows(permission string, policyNames ...string) bool {
	return Grants(policyNames...)[permission]
}

// Known reports whether a permission exists.
func Known(permission string) bool {
	return slices.Contains(Permissions, permission)
}

// Open marks a route anyone may call, signed in or not.
const Open = "open"

// Admin is the permission that lets someone change who may do what.
const Admin = UsersManage

// Valid reports whether a name can be used for a role or group: letters, digits,
// spaces, dashes and underscores, from 1 to 40 characters.
func Valid(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 40 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == ' ' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
