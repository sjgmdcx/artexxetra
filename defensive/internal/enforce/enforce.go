// Package enforce makes this machine's nftables firewall drop the sources that
// ARTEXXETRA has blocked, checks that it does, closes the connections they had
// open, and says what happened. The design follows how CrowdSec's blockers take
// a list and Velociraptor confirms an action; none of their code is used.
package enforce

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"

	"github.com/sjgmdcx/artexxetra/defensive/internal/block"
)

// Block is one source to drop, for a number of seconds.
type Block struct {
	ID      int64  `json:"id"`
	Source  string `json:"source"`
	Seconds int    `json:"seconds,omitempty"`
}

// List is what the service asks of a machine.
type List struct {
	Blocks []Block `json:"blocks"`
	// Gone are blocks the machine said it held that have since ended.
	Gone []Block `json:"gone"`
}

// Report is what the machine did about one block: applied, failed or removed.
type Report struct {
	ID     int64  `json:"id"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
	Ended  int    `json:"ended,omitempty"` // connections closed this time
}

// Run runs a program with some input, and returns what it printed.
type Run func(ctx context.Context, input, name string, args ...string) (string, error)

// Command is Run for real programs.
func Command(ctx context.Context, input, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	var failed *exec.ExitError
	if errors.As(err, &failed) && len(failed.Stderr) > 0 {
		first, _, _ := strings.Cut(strings.TrimSpace(string(failed.Stderr)), "\n")
		err = fmt.Errorf("%s: %s", name, first)
	}
	return string(out), err
}

// The same table as scripts/apply-blocks.sh, replaced in one step.
const table = `add table inet artexxetra
add set inet artexxetra blocked4 { type ipv4_addr; flags timeout; }
add set inet artexxetra blocked6 { type ipv6_addr; flags interval, timeout; }
add chain inet artexxetra drop_blocked { type filter hook prerouting priority -150; policy accept; }
flush chain inet artexxetra drop_blocked
add rule inet artexxetra drop_blocked ip saddr @blocked4 drop
add rule inet artexxetra drop_blocked ip6 saddr @blocked6 drop
flush set inet artexxetra blocked4
flush set inet artexxetra blocked6
`

// Agent applies lists on this machine.
type Agent struct {
	Run Run
	// Keep are addresses this machine never drops, added to the local and
	// private ones. The service is not trusted to choose them.
	Keep []netip.Prefix
}

type entry struct {
	Block
	prefix netip.Prefix
}

func (e entry) set() string {
	if e.prefix.Addr().Is4() {
		return "blocked4"
	}
	return "blocked6"
}

// Apply makes the firewall match a list, and reports on each block in it.
func (a Agent) Apply(ctx context.Context, list List) []Report {
	var reports []Report
	var entries []entry
	for _, b := range list.Blocks {
		p, err := block.Source(b.Source)
		switch {
		case err != nil || b.Seconds < 1 || b.Seconds > int(block.MaxLength.Seconds()):
			reports = append(reports, Report{ID: b.ID, State: "failed", Detail: "The block could not be read."})
		case block.Never(p, a.Keep) != "":
			reports = append(reports, Report{ID: b.ID, State: "failed", Detail: "This machine never blocks that address."})
		default:
			b.Source = block.Name(p) // only ever our own writing of it reaches a command
			entries = append(entries, entry{b, p})
		}
	}

	rules := table
	wanted := map[string]bool{}
	for _, e := range entries {
		rules += fmt.Sprintf("add element inet artexxetra %s { %s timeout %ds }\n", e.set(), e.Source, e.Seconds)
		wanted[e.Source] = true
	}
	problem := ""
	if _, err := a.Run(ctx, rules, "nft", "-f", "-"); err != nil {
		problem = "The firewall refused the change. " + err.Error()
	} else if err := a.hooked(ctx); err != nil {
		problem = err.Error()
	}

	var held []entry
	for _, e := range entries {
		switch {
		case problem != "":
			reports = append(reports, Report{ID: e.ID, State: "failed", Detail: problem})
		case !a.has(ctx, e):
			reports = append(reports, Report{ID: e.ID, State: "failed", Detail: "The address is not in the firewall."})
		default:
			held = append(held, e)
		}
	}
	reports = append(reports, a.cut(ctx, held)...)

	for _, b := range list.Gone {
		p, err := block.Source(b.Source)
		if err != nil {
			continue
		}
		b.Source = block.Name(p)
		switch {
		// A newer block of the same source replaces this one.
		case wanted[b.Source]:
			reports = append(reports, Report{ID: b.ID, State: "removed"})
		case problem != "" || a.has(ctx, entry{b, p}):
			reports = append(reports, Report{ID: b.ID, State: "failed", Detail: "The block has ended but could not be removed. It runs out by itself."})
		default:
			reports = append(reports, Report{ID: b.ID, State: "removed"})
		}
	}
	return reports
}

// hooked checks that packets really pass through the rules that drop.
func (a Agent) hooked(ctx context.Context) error {
	chain, err := a.Run(ctx, "", "nft", "list", "chain", "inet", "artexxetra", "drop_blocked")
	if err != nil {
		return fmt.Errorf("The firewall rules could not be read back. %w", err)
	}
	for _, part := range []string{"hook prerouting", "ip saddr @blocked4 drop", "ip6 saddr @blocked6 drop"} {
		if !strings.Contains(chain, part) {
			return errors.New("The firewall rules are not in place.")
		}
	}
	return nil
}

func (a Agent) has(ctx context.Context, e entry) bool {
	_, err := a.Run(ctx, "", "nft", "get", "element", "inet", "artexxetra", e.set(), "{ "+e.Source+" }")
	return err == nil
}

// open returns the addresses at the other end of this machine's connections,
// once for each connection.
func (a Agent) open(ctx context.Context) ([]netip.Addr, error) {
	out, err := a.Run(ctx, "", "ss", "-H", "-n", "-t", "-u", "state", "connected", "exclude", "time-wait")
	if err != nil {
		return nil, err
	}
	var peers []netip.Addr
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if peer, err := netip.ParseAddrPort(fields[len(fields)-1]); err == nil {
			peers = append(peers, peer.Addr().Unmap().WithZone(""))
		}
	}
	return peers, nil
}

func count(peers []netip.Addr, p netip.Prefix) (n int) {
	for _, peer := range peers {
		if p.Contains(peer) {
			n++
		}
	}
	return n
}

// cut closes the connections blocked sources still hold, and reports them as
// applied. The firewall drops their packets either way; closing also stops this
// machine sending to them and frees what served them.
func (a Agent) cut(ctx context.Context, held []entry) []Report {
	before, err := a.open(ctx)
	if err == nil {
		for _, e := range held {
			if count(before, e.prefix) == 0 {
				continue
			}
			// What is left is counted below, so a failure shows there.
			a.Run(ctx, "", "ss", "-K", "-t", "-u", "dst", e.Source)
			// A router also forgets the connections it passed on. Not every
			// machine has this program, and it fails when there are none.
			a.Run(ctx, "", "conntrack", "-D", "-s", e.Source)
		}
	}
	after, afterErr := a.open(ctx)
	reports := make([]Report, 0, len(held))
	for _, e := range held {
		r := Report{ID: e.ID, State: "applied"}
		switch left := count(after, e.prefix); {
		case err != nil || afterErr != nil:
			r.Detail = "Open connections could not be checked. Is ss installed?"
		default:
			r.Ended = max(count(before, e.prefix)-left, 0)
			if left > 0 {
				r.Detail = fmt.Sprintf("Connections still open: %d. Their packets are dropped, but this machine could not close them.", left)
			}
		}
		reports = append(reports, r)
	}
	return reports
}
