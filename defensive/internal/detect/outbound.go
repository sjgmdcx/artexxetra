package detect

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A server that can be made to fetch an address is proved by where it then goes
// (ATT&CK T1190), and on a cloud machine by it asking the metadata service for
// credentials (T1552.005). No list of attackers' domains is used: each machine's
// usual destinations are learned, and anything else after a web request counts.
//
// The limits come from reasoning about ordinary servers. They have not been
// tuned on a lab run.
const (
	newDestination = "new-destination"
	metadataAccess = "metadata-access"
)

var (
	metadataAddresses = []string{"169.254.169.254", "fd00:ec2::254", "100.100.100.200"}
	metadataNames     = []string{"metadata.google.internal", "metadata.goog"}
)

func outboundRules() []Rule {
	host := Match{Log: string(event.KindHost)}
	return []Rule{
		{ID: newDestination, Name: "Server contacted a new address", Kind: newDestination, Enabled: true, Severity: "medium", Technique: "T1190",
			Next:  "Check what that address is. If the request made the server fetch it, restrict what the server may connect to.",
			Match: host, Per: "host", Count: "events", Window: 30, Threshold: 1, LearnDays: 7},
		{ID: metadataAccess, Name: "New program asked the cloud metadata service", Kind: metadataAccess, Enabled: true, Severity: "high", Technique: "T1552.005",
			Next:  "Assume the machine's cloud credentials were read: revoke them, check their use, and require session tokens for metadata.",
			Match: host, Per: "host", Count: "events", Window: 30, Threshold: 1, LearnDays: 7},
	}
}

// destination returns where an outbound event went, and whether that is the
// metadata service. It is empty when the event went nowhere else.
func destination(e store.HostEvent) (to string, metadata bool) {
	if e.Type != event.Connect && e.Type != event.DNS {
		return "", false
	}
	if slices.Contains(metadataAddresses, e.Address) || slices.Contains(metadataNames, e.Name) {
		return "metadata", true
	}
	if a, err := netip.ParseAddr(e.Address); err == nil && (a.IsLoopback() || a.IsUnspecified()) || e.Name == "localhost" {
		return "", false
	}
	if e.Name != "" {
		return e.Name, false
	}
	return e.Address, false
}

// unusual remembers key for this rule and machine, and reports whether it is new
// after the learning time, or was flagged before. Something flagged stays
// unusual until a person allows it.
func unusual(ctx context.Context, s *store.Store, r Rule, e store.HostEvent, key string) (bool, error) {
	since, _, err := s.Remember(ctx, r.ID, e.Machine, "", e.Time)
	if err != nil {
		return false, err
	}
	first, flagged, err := s.Remember(ctx, r.ID, e.Machine, key, e.Time)
	if err != nil || flagged {
		return flagged, err
	}
	learning := e.Time.Before(since.Add(time.Duration(r.LearnDays) * 24 * time.Hour))
	return !learning && first.Equal(e.Time), nil
}

func went(e store.HostEvent) string {
	if e.Type == event.DNS {
		return fmt.Sprintf("%s looked up %s", e.Program, e.Name)
	}
	to := e.Address
	if e.Name != "" {
		to = e.Name + " (" + e.Address + ")"
	}
	return fmt.Sprintf("%s connected to %s port %d", e.Program, to, e.Port)
}

// usualKey is what is learned: where a machine goes, but for the metadata
// service which programs ask, as that tells theft from the usual use.
func usualKey(e store.HostEvent) string {
	to, metadata := destination(e)
	if metadata {
		return e.Program
	}
	return to
}

func init() {
	outbound := func(metadata bool) func(context.Context, *store.Store, Rule, store.HostEvent) (string, bool, error) {
		return func(ctx context.Context, s *store.Store, r Rule, e store.HostEvent) (string, bool, error) {
			to, isMetadata := destination(e)
			if to == "" || isMetadata != metadata || r.allowed(e.Program, e.Name, e.Address) {
				return "", false, nil
			}
			yes, err := unusual(ctx, s, r, e, usualKey(e))
			if !yes || err != nil {
				return "", false, err
			}
			return went(e), true, nil
		}
	}
	for id, rule := range map[string]hostRule{
		newDestination: {match: outbound(false), needsRequest: true, counted: "connections or lookups to somewhere new"},
		metadataAccess: {match: outbound(true), needsRequest: true, counted: "requests for cloud metadata"},
	} {
		rule.key = usualKey
		hostRules[id] = rule
		kinds[id] = kind{}
	}
}
