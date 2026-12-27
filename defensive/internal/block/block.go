// Package block decides what may be blocked, and writes the list that a
// firewall reads. We refuse nothing ourselves: the machines apply the list.
package block

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// MaxLength is the longest a block lasts.
const MaxLength = 30 * 24 * time.Hour

// Addresses that are never blocked, because they are our own networks or
// blocking them would cut a machine off. Others are added with -never-block.
var builtIn = prefixes("0.0.0.0/8", "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
	"169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/64", "fc00::/7", "fe80::/10", "ff00::/8")

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, text := range list {
		out[i] = netip.MustParsePrefix(text)
	}
	return out
}

// Source reads what a person asked to block: one IPv4 address, or an IPv6
// address or network, which stands for its /64.
func Source(text string) (netip.Prefix, error) {
	a, err := netip.ParseAddr(text)
	if p, err2 := netip.ParsePrefix(text); err2 == nil && p.Addr().Is6() && !p.Addr().Is4In6() && p.Bits() == 64 {
		a, err = p.Addr(), nil
	}
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("give one address, or an IPv6 /64 network")
	}
	return store.ActorPrefix(a.Unmap().WithZone("")), nil
}

// Name is how a source is written, which is as alerts write it.
func Name(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// Never says why a source may not be blocked, or returns "". keep are the
// addresses the person added.
func Never(p netip.Prefix, keep []netip.Prefix) string {
	for _, own := range builtIn {
		if p.Overlaps(own) {
			return "It is a local or private address (" + own.String() + "), which is never blocked."
		}
	}
	for _, own := range keep {
		if p.Overlaps(own) {
			return "It is on your never-block list (" + own.String() + ")."
		}
	}
	return ""
}

// List returns the sources to refuse now (not those only challenged), one to a line, each followed by the
// seconds left. Those that are protected are left out, even if they were
// blocked before they were.
func List(ctx context.Context, s *store.Store, keep []netip.Prefix) (string, error) {
	blocks, err := s.Blocks(ctx, -1)
	if err != nil {
		return "", err
	}
	guard, err := NewGuard(ctx, s, keep)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	now := time.Now()
	for _, b := range blocks {
		p, err := Source(b.Source)
		if err != nil || b.Challenge || !b.Active(now) {
			continue
		}
		why, err := guard.Never(p)
		if err != nil {
			return "", err
		}
		if why == "" {
			fmt.Fprintf(&out, "%s %d\n", b.Source, int(math.Ceil(b.Until.Sub(now).Seconds())))
		}
	}
	return out.String(), nil
}
