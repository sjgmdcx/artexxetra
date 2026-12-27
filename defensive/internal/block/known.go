package block

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// StoppedReason is why nothing is blocked while the emergency stop is on.
const StoppedReason = "The emergency stop is on, so nothing is blocked or cut off."

// Guard is everything that must not be blocked, at one moment.
type Guard struct {
	ctx     context.Context
	store   *store.Store
	keep    []netip.Prefix
	known   []protected
	stopped bool
}

type protected struct {
	store.Known
	prefix netip.Prefix
}

// NewGuard reads what is protected now. keep are the addresses given with
// -never-block. If it can't be read, nothing should be blocked on a guess.
func NewGuard(ctx context.Context, s *store.Store, keep []netip.Prefix) (Guard, error) {
	g := Guard{ctx: ctx, store: s, keep: keep}
	stop, err := s.Stopped(ctx)
	if err != nil {
		return g, err
	}
	g.stopped = stop != nil
	known, err := s.Known(ctx)
	if err != nil {
		return g, err
	}
	now := time.Now()
	for _, k := range known {
		if !k.Active(now) {
			continue
		}
		p, err := netip.ParsePrefix(k.Prefix)
		if err != nil {
			return g, fmt.Errorf("protected entry %d is not a network: %w", k.ID, err)
		}
		g.known = append(g.known, protected{k, p})
	}
	return g, nil
}

// Never says why a source may not be blocked, or returns "". An error means
// it can't be told.
func (g Guard) Never(p netip.Prefix) (string, error) {
	if g.stopped {
		return StoppedReason, nil
	}
	if why := Never(p, g.keep); why != "" {
		return why, nil
	}
	for _, k := range g.known {
		if !p.Overlaps(k.prefix) {
			continue
		}
		if k.Kind == store.KnownTest {
			return "It is in the register of authorised tests: " + k.Name + ".", nil
		}
		return "It is one of your own ranges: " + k.Name + ".", nil
	}
	name, err := g.store.SharedName(g.ctx, p)
	if err != nil || name == "" {
		return "", err
	}
	return "It belongs to a shared service that many people come through: " + name + ".", nil
}

// Test returns the name of the authorised test a source belongs to, or "".
func (g Guard) Test(source string) string {
	p, err := Source(source)
	if err != nil {
		return ""
	}
	for _, k := range g.known {
		if k.Kind == store.KnownTest && p.Overlaps(k.prefix) {
			return k.Name
		}
	}
	return ""
}

// Network reads one address or network to protect. One so wide that it would
// all but switch blocking off is refused.
func Network(text string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(text)
	if a, err2 := netip.ParseAddr(text); err2 == nil {
		a = a.Unmap().WithZone("")
		p, err = netip.PrefixFrom(a, a.BitLen()), nil
	}
	switch {
	case err != nil || p.Addr().Is4In6():
		return netip.Prefix{}, errors.New("give an address, or a network such as 203.0.113.0/24")
	case p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 19:
		return netip.Prefix{}, fmt.Errorf("%s is too wide to protect", p)
	}
	return p.Masked(), nil
}

// MaxShared is the most entries one list of shared services may hold.
const MaxShared = 100_000

// ReadWarninglist reads a MISP warninglist of addresses, list.json as MISP
// publishes it. Lists of host names and other things are refused.
func ReadWarninglist(r io.Reader) (name string, prefixes []netip.Prefix, err error) {
	var in struct {
		Name string   `json:"name"`
		Type string   `json:"type"`
		List []string `json:"list"`
	}
	if err := json.NewDecoder(io.LimitReader(r, 8<<20)).Decode(&in); err != nil {
		return "", nil, fmt.Errorf("it is not a warninglist: %w", err)
	}
	in.Name = strings.TrimSpace(in.Name)
	switch {
	case in.Name == "" || len(in.Name) > 200:
		return "", nil, errors.New("it has no name")
	case in.Type != "cidr":
		return "", nil, fmt.Errorf("%q is a list of type %q, not of addresses", in.Name, in.Type)
	case len(in.List) == 0 || len(in.List) > MaxShared:
		return "", nil, fmt.Errorf("%q has %d entries. A list of 1 to %d is taken", in.Name, len(in.List), MaxShared)
	}
	for _, text := range in.List {
		p, err := Network(strings.TrimSpace(text))
		if err != nil {
			return "", nil, fmt.Errorf("%q: %w", in.Name, err)
		}
		prefixes = append(prefixes, p)
	}
	return in.Name, prefixes, nil
}
