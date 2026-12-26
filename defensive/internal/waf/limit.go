package waf

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// maxSources is how many sources are counted at once, so that memory is bounded.
const maxSources = 100_000

// limiter gives each source a bucket of requests that fills again over a minute.
type limiter struct {
	rate    float64 // requests a second
	burst   float64
	mu      sync.Mutex
	buckets map[netip.Prefix]bucket
}

type bucket struct {
	left float64
	at   time.Time
}

func newLimiter(perMinute int) *limiter {
	if perMinute <= 0 {
		return nil
	}
	return &limiter{rate: float64(perMinute) / 60, burst: float64(perMinute), buckets: map[netip.Prefix]bucket{}}
}

// take uses one request of a source's, or says how long until it has one.
func (l *limiter) take(source netip.Prefix, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, seen := l.buckets[source]
	if !seen {
		if len(l.buckets) >= maxSources {
			l.sweep(now)
		}
		b = bucket{left: l.burst, at: now}
	}
	b.left = min(l.burst, b.left+max(now.Sub(b.at), 0).Seconds()*l.rate)
	b.at = now
	var wait time.Duration
	if b.left >= 1 {
		b.left--
	} else {
		wait = time.Duration((1 - b.left) / l.rate * float64(time.Second))
	}
	l.buckets[source] = b
	return wait
}

// sweep forgets the sources whose buckets have filled, and if that is too few,
// all of them, which lets each start again.
func (l *limiter) sweep(now time.Time) {
	for source, b := range l.buckets {
		if b.left+now.Sub(b.at).Seconds()*l.rate >= l.burst {
			delete(l.buckets, source)
		}
	}
	if len(l.buckets) >= maxSources*9/10 {
		clear(l.buckets)
	}
}

// tooSoon returns how long a source must wait, or zero when it may ask now.
func (f *firewall) tooSoon(from netip.Addr, now time.Time) time.Duration {
	if f.limit == nil || slices.ContainsFunc(f.cfg.Unlimited, func(p netip.Prefix) bool { return p.Contains(from) }) {
		return 0
	}
	// An IPv6 source holds a whole /64.
	return f.limit.take(store.ActorPrefix(from), now)
}
