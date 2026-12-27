package block

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/identity"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// MaxContain is the longest a machine or account stays cut off.
const MaxContain = 7 * 24 * time.Hour

// AccountName is what a locked account's name may look like. A machine reads
// these as words in a list, so nothing that could be an option or a second line.
var AccountName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@+-]{0,62}$`)

// Containments writes what one sender should apply: "isolate SECONDS" when its
// machine is to be cut off, and "lock NAME SECONDS" for each account of the
// machine or of a site it serves.
func Containments(ctx context.Context, s *store.Store, sender string, sites []string) (string, error) {
	stop, err := s.Stopped(ctx)
	if err != nil || stop != nil {
		return "", err // an empty list releases what a machine holds
	}
	all, err := s.Containments(ctx, -1)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	now := time.Now()
	for _, c := range all {
		if !c.Active(now) {
			continue
		}
		left := int(math.Ceil(c.Until.Sub(now).Seconds()))
		switch {
		case c.Kind == store.IsolateMachine && c.Machine == sender:
			fmt.Fprintf(&out, "isolate %d\n", left)
		case c.Kind == store.LockAccount && (c.Machine == sender || slices.Contains(sites, c.Machine)) && AccountName.MatchString(c.Account):
			fmt.Fprintf(&out, "lock %s %d\n", c.Account, left)
		}
	}
	return out.String(), nil
}

// Refusal says why a machine or account may not be cut off, or returns "".
// known says the machine sends us logs, and serves that it is a site one serves.
func Refusal(kind, machine, account string, known, serves bool) string {
	if identity.Is(kind) {
		if !known {
			return "Choose the machine that sends us logs and runs the connector, or the application."
		}
		return identity.Refusal(kind, account)
	}
	switch {
	case kind != store.IsolateMachine && kind != store.LockAccount:
		return "Choose a machine or an account."
	case kind == store.IsolateMachine && !known:
		return "Choose a machine that sends us logs. Only those can be told to cut themselves off."
	case kind == store.IsolateMachine && account != "":
		return "Isolating a machine takes no account."
	case kind == store.LockAccount && !AccountName.MatchString(account):
		return "Give the account's name, without spaces."
	case kind == store.LockAccount && account == "root":
		return "root is never locked. Isolate the machine instead."
	case kind == store.LockAccount && !known && !serves:
		return "Choose a machine that sends us logs, or a site one serves."
	}
	return ""
}
