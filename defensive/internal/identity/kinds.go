// Package identity revokes and disables identities with each provider's own
// command line tool, and reads back that it happened.
package identity

import (
	"regexp"
	"strings"
)

// The kinds of identity that can be contained.
const (
	AppUser   = "app-user"   // an application's own account: its sessions are ended
	EntraUser = "entra-user" // disabled, and its sessions revoked
	ADUser    = "ad-user"    // disabled
	AWSKey    = "aws-key"    // an access key, made inactive
	AWSRole   = "aws-role"   // sessions of a role issued until now, refused
	K8sToken  = "k8s-token"  // a service account's token, deleted
)

type kind struct {
	what    string
	written *regexp.Regexp
	example string
	// effect says what it does, in words for the person approving it.
	effect []string
}

var kinds = map[string]kind{
	AppUser: {"An application account", regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@+-]{0,62}$`), "a name such as alice",
		[]string{"The application is told to end this account's sessions. Only one written to read the list will."}},
	EntraUser: {"A Microsoft Entra user", regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9_.-]{0,63}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$`),
		"a user principal name or object id",
		[]string{"The account is disabled and its sign-in sessions are revoked. Access tokens already issued can work until they expire, often up to an hour.",
			"At the end it is enabled again. Revoked sessions stay revoked."}},
	ADUser: {"An Active Directory user", regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,19}$`), "a sAMAccountName",
		[]string{"The account is disabled. Kerberos tickets already issued keep working until they expire, often up to 10 hours.",
			"At the end it is enabled again."}},
	AWSKey: {"An AWS access key", regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_+=,.@-]{0,63}/AKIA[A-Z0-9]{12,124}$`), "USER/AKIA...",
		[]string{"The access key is made inactive. Temporary credentials already made with it can work until they expire.",
			"At the end it is made active again."}},
	AWSRole: {"An AWS role's sessions", regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_+=,.@-]{0,63}$`), "a role name",
		[]string{"Every session of the role issued until now is refused, by an inline policy. Sessions taken afterwards work.",
			"It is not undone."}},
	K8sToken: {"A Kubernetes service account token", regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`), "NAMESPACE/SECRET",
		[]string{"The token Secret is deleted. Anything using it stops working. Tokens the API server issued to pods are not touched.",
			"It is not undone."}},
}

// Is reports whether a kind of containment is one of identity.
func Is(name string) bool { _, ok := kinds[name]; return ok }

// builtInAccounts are never touched: losing them locks everyone out.
var builtInAccounts = map[string][]string{ADUser: {"administrator", "krbtgt"}, AppUser: {"root"}}

// Refusal says why an identity may not be contained, or returns "".
func Refusal(name, target string) string {
	k, ok := kinds[name]
	switch {
	case !ok:
		return "Choose what kind of identity it is."
	case !k.written.MatchString(target):
		return "Give " + k.example + "."
	}
	for _, never := range builtInAccounts[name] {
		if strings.EqualFold(target, never) {
			return target + " is never touched."
		}
	}
	return ""
}

// Effect says what containing it would do.
func Effect(name, target string) []string {
	return append([]string{kinds[name].what + ": " + target + "."}, kinds[name].effect...)
}
