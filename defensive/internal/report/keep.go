package report

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/intel"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Picked is an indicator a person chose to keep.
type Picked struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// Keep adds the picked addresses and domains to the threat intelligence, under
// the report's name, for intel.Lifetime. They match what is stored already too.
func Keep(ctx context.Context, s *store.Store, name string, picked []Picked) error {
	name = tidy(name, 100)
	if name == "" {
		return errors.New("give the report a name")
	}
	if len(picked) == 0 || len(picked) > maxFound {
		return fmt.Errorf("pick between 1 and %d addresses and domains", maxFound)
	}
	now := time.Now()
	indicators := make([]intel.Indicator, 0, len(picked))
	for _, p := range picked {
		i := intel.Indicator{ID: "report--" + name, Name: "named in " + name, Modified: now, From: now.Add(-intel.Lifetime), Until: now.Add(intel.Lifetime)}
		switch p.Kind {
		case Address:
			a, err := netip.ParseAddr(p.Value)
			if err != nil || !Public(a) {
				return fmt.Errorf("%q is not a public address", p.Value)
			}
			a = a.Unmap()
			i.Kind, i.Value = intel.Address, netip.PrefixFrom(a, a.BitLen()).String()
		case Domain:
			value := strings.ToLower(p.Value)
			if domains.FindString(value) != value || value == "" {
				return fmt.Errorf("%q is not a domain", p.Value)
			}
			i.Kind, i.Value = intel.Domain, value
		default:
			return errors.New("only addresses and domains can be kept, so hunt for paths instead")
		}
		indicators = append(indicators, i)
	}
	return s.KeepReport(ctx, name, indicators, now.Add(-intel.Lifetime))
}
