package enforce

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// machine stands in for nft and ss.
type machine struct {
	rules    string
	peers    []string // the far ends of the open connections
	refuse   bool     // nft refuses changes
	unclosed bool     // ss can't close connections
	ran      []string
}

func (m *machine) run(_ context.Context, input, name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	m.ran = append(m.ran, line)
	switch {
	case line == "nft -f -":
		if m.refuse {
			return "", errors.New("nft: Operation not permitted")
		}
		m.rules = input
	case strings.HasPrefix(line, "nft list chain"):
		return "type filter hook prerouting priority mangle; ip saddr @blocked4 drop ip6 saddr @blocked6 drop", nil
	case strings.HasPrefix(line, "nft get element"):
		if !strings.Contains(m.rules, "element inet artexxetra "+args[4]+" "+strings.TrimSuffix(args[5], " }")) {
			return "", errors.New("nft: No such file or directory")
		}
	case strings.HasPrefix(line, "ss -H"):
		out := ""
		for _, p := range m.peers {
			out += "tcp ESTAB 0 0 [::ffff:198.51.100.1]:443 " + p + "\n"
		}
		return out, nil
	case strings.HasPrefix(line, "ss -K"):
		if !m.unclosed {
			prefix, err := netip.ParsePrefix(args[len(args)-1])
			if err != nil {
				a := netip.MustParseAddr(args[len(args)-1])
				prefix = netip.PrefixFrom(a, a.BitLen())
			}
			m.peers = slices.DeleteFunc(m.peers, func(p string) bool { return prefix.Contains(netip.MustParseAddrPort(p).Addr().Unmap()) })
		}
	}
	return "", nil
}

func TestApply(t *testing.T) {
	m := &machine{peers: []string{"[::ffff:203.0.113.9]:5000", "203.0.113.9:5001", "[2001:db8:5:9::1]:80", "203.0.113.10:1"}}
	a := Agent{Run: m.run, Keep: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}
	got := a.Apply(t.Context(), List{Blocks: []Block{
		{ID: 1, Source: "203.0.113.9", Seconds: 60},
		{ID: 2, Source: "2001:db8:5:9::/64", Seconds: 60},
		{ID: 3, Source: "10.0.0.1", Seconds: 60},
		{ID: 4, Source: "198.51.100.7", Seconds: 60},
		{ID: 5, Source: "1.2.3.4 }; flush ruleset", Seconds: 60},
	}, Gone: []Block{{ID: 6, Source: "203.0.113.50"}}})
	states := map[int64]string{}
	ended := map[int64]int{}
	for _, r := range got {
		states[r.ID], ended[r.ID] = r.State, r.Ended
	}
	for id, want := range map[int64]string{1: "applied", 2: "applied", 3: "failed", 4: "failed", 5: "failed", 6: "removed"} {
		if states[id] != want {
			t.Errorf("block %d: %q, want %q in %+v", id, states[id], want, got)
		}
	}
	if ended[1] != 2 || ended[2] != 1 || len(m.peers) != 1 {
		t.Errorf("closed %v, left %v", ended, m.peers)
	}
	if strings.Contains(m.rules, "ruleset") || strings.Contains(m.rules, "10.0.0.1") || strings.Contains(m.rules, "198.51.100.7") {
		t.Errorf("rules hold what they must not:\n%s", m.rules)
	}
}

func TestNothingIsAppliedUntilTheFirewallSaysSo(t *testing.T) {
	m := &machine{refuse: true}
	got := Agent{Run: m.run}.Apply(t.Context(), List{Blocks: []Block{{ID: 1, Source: "203.0.113.9", Seconds: 60}}})
	if len(got) != 1 || got[0].State != "failed" || !strings.Contains(got[0].Detail, "not permitted") {
		t.Errorf("%+v", got)
	}
}

func TestConnectionsThatStayOpenAreSaid(t *testing.T) {
	m := &machine{unclosed: true, peers: []string{"203.0.113.9:5001"}}
	got := Agent{Run: m.run}.Apply(t.Context(), List{Blocks: []Block{{ID: 1, Source: "203.0.113.9", Seconds: 60}}})
	if len(got) != 1 || got[0].State != "applied" || got[0].Ended != 0 || !strings.Contains(got[0].Detail, "still open: 1") {
		t.Errorf("%+v", got)
	}
}
