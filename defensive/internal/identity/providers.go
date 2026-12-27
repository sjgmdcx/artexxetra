package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// provider is how one kind is changed, read and put back. undo is nil where it
// can't be. do must be harmless when the change is already in place. proof, when
// there is one, reads back the part of a change that held does not.
type provider struct {
	do, undo func(context.Context, memory) error
	held     func(context.Context, memory) (bool, error)
	proof    func(context.Context, memory) error
}

const (
	graph      = "https://graph.microsoft.com/v1.0/users/"
	policyName = "artexxetra-revoke-sessions"
)

func (a Agent) provider(e Entry) provider {
	call := func(ctx context.Context, into any, name string, args ...string) error {
		out, err := a.Run(ctx, name, args...)
		if err != nil || into == nil {
			return err
		}
		if err := json.Unmarshal(out, into); err != nil {
			return fmt.Errorf("%s did not answer with JSON: %w", name, err)
		}
		return nil
	}
	switch e.Kind {
	case EntraUser:
		user := graph + e.Target
		enabled := func(ctx context.Context, value bool) error {
			return call(ctx, nil, "az", "rest", "--method", "patch", "--url", user,
				"--headers", "Content-Type=application/json", "--body", `{"accountEnabled":`+strconv.FormatBool(value)+`}`)
		}
		return provider{
			do: func(ctx context.Context, _ memory) error {
				if err := enabled(ctx, false); err != nil {
					return err
				}
				return call(ctx, nil, "az", "rest", "--method", "post", "--url", user+"/revokeSignInSessions")
			},
			undo: func(ctx context.Context, _ memory) error { return enabled(ctx, true) },
			held: func(ctx context.Context, _ memory) (bool, error) {
				var u struct {
					AccountEnabled *bool `json:"accountEnabled"`
				}
				if err := call(ctx, &u, "az", "rest", "--method", "get", "--url", user+"?$select=accountEnabled"); err != nil {
					return false, err
				}
				if u.AccountEnabled == nil {
					return false, errors.New("the answer does not say whether the account is enabled")
				}
				return !*u.AccountEnabled, nil
			},
			// Sessions must have been cut since we started, give or take clocks.
			proof: func(ctx context.Context, m memory) error {
				var u struct {
					Valid time.Time `json:"signInSessionsValidFromDateTime"`
				}
				if err := call(ctx, &u, "az", "rest", "--method", "get", "--url", user+"?$select=signInSessionsValidFromDateTime"); err != nil {
					return fmt.Errorf("could not read the sessions back: %w", err)
				}
				if u.Valid.Before(m.Since.Add(-5 * time.Minute)) {
					return errors.New("read back, the sessions were not revoked")
				}
				return nil
			},
		}
	case ADUser:
		ad := func(ctx context.Context, verb ...string) ([]byte, error) {
			return a.Run(ctx, "samba-tool", append(append([]string{"user"}, verb...), a.ADArgs...)...)
		}
		return provider{
			do:   func(ctx context.Context, _ memory) error { _, err := ad(ctx, "disable", e.Target); return err },
			undo: func(ctx context.Context, _ memory) error { _, err := ad(ctx, "enable", e.Target); return err },
			held: func(ctx context.Context, _ memory) (bool, error) {
				out, err := ad(ctx, "show", e.Target, "--attributes=userAccountControl")
				if err != nil {
					return false, err
				}
				for _, line := range strings.Split(string(out), "\n") {
					if value, ok := strings.CutPrefix(strings.TrimSpace(line), "userAccountControl: "); ok {
						flags, err := strconv.ParseInt(value, 10, 64)
						return flags&2 != 0, err // ACCOUNTDISABLE
					}
				}
				return false, errors.New("the answer does not say whether the account is disabled")
			},
		}
	case AWSKey:
		user, key, _ := strings.Cut(e.Target, "/")
		set := func(ctx context.Context, status string) error {
			return call(ctx, nil, "aws", "iam", "update-access-key", "--user-name", user, "--access-key-id", key, "--status", status)
		}
		return provider{
			do:   func(ctx context.Context, _ memory) error { return set(ctx, "Inactive") },
			undo: func(ctx context.Context, _ memory) error { return set(ctx, "Active") },
			held: func(ctx context.Context, _ memory) (bool, error) {
				var out struct {
					AccessKeyMetadata []struct{ AccessKeyId, Status string }
				}
				if err := call(ctx, &out, "aws", "iam", "list-access-keys", "--user-name", user, "--output", "json"); err != nil {
					return false, err
				}
				for _, k := range out.AccessKeyMetadata {
					if k.AccessKeyId == key {
						return k.Status == "Inactive", nil
					}
				}
				return false, errors.New("the user has no such access key")
			},
		}
	case AWSRole:
		return provider{
			// Refuses every action to a session issued before now, as the "Revoke
			// sessions" button in the AWS console does.
			do: func(ctx context.Context, m memory) error {
				document := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["*"],"Resource":["*"],` +
					`"Condition":{"DateLessThan":{"aws:TokenIssueTime":"` + m.Since.Format(time.RFC3339) + `"}}}]}`
				return call(ctx, nil, "aws", "iam", "put-role-policy", "--role-name", e.Target, "--policy-name", policyName, "--policy-document", document)
			},
			held: func(ctx context.Context, m memory) (bool, error) {
				var out struct{ PolicyDocument json.RawMessage }
				err := call(ctx, &out, "aws", "iam", "get-role-policy", "--role-name", e.Target, "--policy-name", policyName, "--output", "json")
				if err != nil {
					return false, err
				}
				// A later revocation of the same role covers this one.
				_, after, found := strings.Cut(string(out.PolicyDocument), `"aws:TokenIssueTime"`)
				parts := strings.SplitN(after, `"`, 3)
				if !found || len(parts) < 3 {
					return false, nil
				}
				until, err := time.Parse(time.RFC3339, parts[1])
				return err == nil && !until.Before(m.Since.Truncate(time.Second)), nil
			},
		}
	case K8sToken:
		namespace, secret, _ := strings.Cut(e.Target, "/")
		read := func(ctx context.Context) (kind string, err error) {
			out, err := a.Run(ctx, "kubectl", "get", "secret", secret, "--namespace", namespace, "--ignore-not-found",
				"--output", "jsonpath={.type}")
			return strings.TrimSpace(string(out)), err
		}
		return provider{
			do: func(ctx context.Context, _ memory) error {
				kind, err := read(ctx)
				switch {
				case err != nil:
					return err
				case kind == "":
					return errors.New("there is no such Secret, so no token was revoked")
				case kind != "kubernetes.io/service-account-token":
					return fmt.Errorf("that Secret is of type %q, not a service account token, so it is left", kind)
				}
				_, err = a.Run(ctx, "kubectl", "delete", "secret", secret, "--namespace", namespace, "--wait=true")
				return err
			},
			held: func(ctx context.Context, _ memory) (bool, error) {
				kind, err := read(ctx)
				return kind == "", err
			},
		}
	}
	// An application ends its own sessions and reports, so no agent does.
	none := func(context.Context, memory) error { return errors.New("an application handles this kind itself") }
	return provider{do: none, held: func(context.Context, memory) (bool, error) { return false, nil }}
}
