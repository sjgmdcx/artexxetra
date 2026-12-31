package detect

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A web request can make a server call out to a name the attacker chose, and
// the callback is then visible as a lookup or connection to that same name
// (ATT&CK T1190). Unlike the new destination rule, this one needs the name to
// appear in the request's path or query, so it does not depend on what else the
// server did around that time. The name is read from the request, never from a
// list of callback domains.
//
// Names a machine already used while learning are not judged, as a payment
// provider or feed the server always calls is usual. The limits come from
// reasoning about ordinary servers, not from a lab run.
const callback = "callback"

func callbackRules() []Rule {
	return []Rule{
		{ID: callback, Name: "Server looked up a name its web request carried", Kind: callback, Enabled: true, Severity: "high", Technique: "T1190",
			Next:  "Check the request and the name it carried. If the request made the server call out, block the name and restrict what the server may connect to.",
			Match: Match{Log: string(event.KindHost)}, Per: "host", Count: "events", Window: 60, Threshold: 1, LearnDays: 7},
	}
}

// callbackName is the lower case name, or address, an outbound event went to.
// It is empty for the metadata service, which the metadata rule covers.
func callbackName(e store.HostEvent) string {
	to, metadata := destination(e)
	if to == "" || metadata {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(to, "."))
}

func callbackMatch(ctx context.Context, s *store.Store, r Rule, e store.HostEvent) (string, bool, error) {
	if callbackName(e) == "" || r.allowed(e.Program, e.Name, e.Address) {
		return "", false, nil
	}
	yes, err := unusual(ctx, s, r, e, usualKey(e))
	if !yes || err != nil {
		return "", false, err
	}
	return went(e), true, nil
}

// callbackRequest finds the request whose path or query names the event's
// destination. A server's own sites are never a callback.
func callbackRequest(ctx context.Context, s *store.Store, r Rule, sites []string, e store.HostEvent) (*store.NearRequest, error) {
	name := callbackName(e)
	if name == "" || slices.Contains(sites, name) {
		return nil, nil
	}
	return s.RequestNaming(ctx, sites, name, e.Time, time.Duration(r.Window)*time.Second)
}

func init() {
	hostRules[callback] = hostRule{
		match:   callbackMatch,
		request: callbackRequest,
		key:     usualKey,
		counted: "names looked up or connected to after a web request named them",
	}
	kinds[callback] = kind{}
}
