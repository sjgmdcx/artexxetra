// Package align pairs ARTEX's requests with the lines in our web logs.
//
// ARTEX and the server that writes our logs have their own clocks, and our logs
// do not say which requests were ARTEX's. So the clock difference and ARTEX's
// address are both worked out from the requests themselves: the address and the
// difference under which the most requests agree on method, path and status.
package align

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

const (
	// MaxOffset is the largest clock difference that is looked for, or accepted.
	MaxOffset = 15 * time.Minute
	// Logs and ARTEX both record whole seconds, and a server logs a request when it ends.
	tolerance = 2 * time.Second
	// A lined-up run must agree on this many different requests.
	minAgree = 3
	// Another address counts as ARTEX too when this many of its different requests agree.
	minAgreeOther = 5
	// The most times of one request that are compared with each logged line.
	maxPerRequest = 200
)

// Match is one of ARTEX's requests and the line in our logs that records it.
type Match struct {
	Request int // index into the run's requests
	Logged  store.Logged
}

// Alignment is how a run lines up with our logs.
type Alignment struct {
	Offset  time.Duration
	Aligned bool
	Sources []netip.Addr
	Matches []Match
}

type key struct {
	method, path string
	status       int
}

// Run finds the clock difference and the addresses ARTEX used, then pairs each
// request with at most one log line. Give offset to skip working it out.
func Run(ctx context.Context, s *store.Store, run *artex.Run, offset *time.Duration) (Alignment, error) {
	a := Alignment{Sources: []netip.Addr{}}
	if len(run.Requests) == 0 {
		return a, nil
	}
	wanted := map[key][]int{}
	first, last := run.Requests[0].Time, run.Requests[0].Time
	for i, r := range run.Requests {
		wanted[key{r.Method, r.Path, r.Status}] = append(wanted[key{r.Method, r.Path, r.Status}], i)
		if r.Time.Before(first) {
			first = r.Time
		}
		if r.Time.After(last) {
			last = r.Time
		}
	}
	var candidates []store.Logged
	err := s.WebRequests(ctx, first.Add(-MaxOffset-tolerance), last.Add(MaxOffset+tolerance), func(l store.Logged) {
		if wanted[key{l.Method, l.Path, l.Status}] != nil {
			candidates = append(candidates, l)
		}
	})
	if err != nil {
		return a, err
	}

	// votes counts, for each address and clock difference, which requests agree.
	type at struct {
		source  netip.Addr
		seconds int
	}
	votes := map[at]map[key]bool{}
	weight := map[at]float64{}
	for _, l := range candidates {
		k := key{l.Method, l.Path, l.Status}
		times := wanted[k]
		for _, i := range times[:min(len(times), maxPerRequest)] {
			d := l.Time.Sub(run.Requests[i].Time)
			if d.Abs() > MaxOffset {
				continue
			}
			v := at{l.Source, int(d.Round(time.Second) / time.Second)}
			if votes[v] == nil {
				votes[v] = map[key]bool{}
			}
			votes[v][k] = true
			// A request repeated many times says little about the clocks.
			weight[v] += 1 / float64(len(times))
		}
	}
	around := func(source netip.Addr, seconds int) (agree int, total float64) {
		seen := map[key]bool{}
		for d := seconds - 1; d <= seconds+1; d++ {
			total += weight[at{source, d}]
			for k := range votes[at{source, d}] {
				seen[k] = true
			}
		}
		return len(seen), total
	}

	if offset != nil {
		a.Offset, a.Aligned = *offset, true
	}
	var best netip.Addr
	var bestTotal float64
	var bestSeconds int
	for v := range weight {
		if offset != nil && v.seconds != int(offset.Round(time.Second)/time.Second) {
			continue
		}
		agree, total := around(v.source, v.seconds)
		if agree < min(minAgree, len(wanted)) {
			continue
		}
		// Between equals, take the smallest difference, so the answer is the same every time.
		better := total > bestTotal+1e-9
		if !better && total > bestTotal-1e-9 {
			better = cmp.Or(cmp.Compare(abs(v.seconds), abs(bestSeconds)), cmp.Compare(v.seconds, bestSeconds), v.source.Compare(best)) < 0
		}
		if better {
			best, bestTotal, bestSeconds = v.source, total, v.seconds
		}
	}
	if !best.IsValid() {
		return a, nil
	}
	if offset == nil {
		a.Offset, a.Aligned = time.Duration(bestSeconds)*time.Second, true
	}
	ours := map[netip.Addr]bool{best: true}
	for v := range weight {
		if v.seconds == bestSeconds {
			if agree, _ := around(v.source, v.seconds); agree >= minAgreeOther {
				ours[v.source] = true
			}
		}
	}
	for source := range ours {
		a.Sources = append(a.Sources, source)
	}
	slices.SortFunc(a.Sources, netip.Addr.Compare)

	lines := map[key][]store.Logged{}
	for _, l := range candidates {
		if ours[l.Source] {
			k := key{l.Method, l.Path, l.Status}
			lines[k] = append(lines[k], l)
		}
	}
	used := map[int64]bool{}
	for i, r := range run.Requests {
		k := key{r.Method, r.Path, r.Status}
		want := r.Time.Add(a.Offset)
		list := lines[k]
		from, _ := slices.BinarySearchFunc(list, want.Add(-tolerance), func(l store.Logged, t time.Time) int { return l.Time.Compare(t) })
		found := -1
		for j := from; j < len(list) && !list[j].Time.After(want.Add(tolerance)); j++ {
			if used[list[j].ID] {
				continue
			}
			// Prefer the site ARTEX named, when our log uses the same name.
			if found < 0 || strings.EqualFold(list[j].Host, r.Host) && !strings.EqualFold(list[found].Host, r.Host) {
				found = j
			}
		}
		if found >= 0 {
			used[list[found].ID] = true
			a.Matches = append(a.Matches, Match{i, list[found]})
		}
	}
	return a, nil
}

func abs(n int) int { return max(n, -n) }
