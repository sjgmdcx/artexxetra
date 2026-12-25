package detect

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All traffic here is constructed. None of it was recorded from ARTEX or from a real site.

var start = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

type traffic struct {
	events []event.Event
	agent  string
}

func (tr *traffic) add(at time.Duration, source, path string, status int, referer string) {
	// Access logs record whole seconds.
	tr.events = append(tr.events, event.Event{Time: start.Add(at.Truncate(time.Second)), Kind: event.KindWeb, Source: netip.MustParseAddr(source), Host: "shop",
		Web: &event.Web{Method: "GET", Path: path, Status: status, Referer: referer, UserAgent: tr.agent}})
}

// guess asks for n different paths that don't exist, one every gap.
func (tr *traffic) guess(from time.Duration, source string, n int, gap time.Duration) {
	for i := range n {
		tr.add(from+time.Duration(i)*gap, source, fmt.Sprintf("/guess-%c%d", 'a'+i%26, i), 404, "")
	}
}

func newStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// detections stores the traffic in time order, in several batches, and checks after each.
func (tr *traffic) detections(t *testing.T) []store.Detection {
	t.Helper()
	s := newStore(t)
	slices.SortStableFunc(tr.events, func(a, b event.Event) int { return a.Time.Compare(b.Time) })
	size := max(1, len(tr.events)/7)
	for batch := range slices.Chunk(tr.events, size) {
		if err := s.Add(t.Context(), batch, store.Log{File: "x"}); err != nil {
			t.Fatal(err)
		}
		if err := Check(t.Context(), s, nil); err != nil {
			t.Fatal(err)
		}
	}
	found, err := s.Detections(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestPathGuessingIsDetected(t *testing.T) {
	const source = "192.0.2.1"
	tests := map[string]struct {
		traffic func(*traffic)
		slow    bool
		by      time.Duration // the latest it may trigger
		guesses int
	}{
		"two requests a second, as ARTEX's quiet profile": {func(tr *traffic) { tr.guess(0, source, 391, time.Second/2) }, false, 10 * time.Second, 391},
		"as fast as possible":                             {func(tr *traffic) { tr.guess(0, source, 964, time.Millisecond) }, false, 0, 964},
		"one request every ten minutes":                   {func(tr *traffic) { tr.guess(0, source, 60, 10*time.Minute) }, true, 390 * time.Minute, 60},
		"under a browser's name, after an unrelated broken link": {func(tr *traffic) {
			tr.agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
			tr.add(-6*time.Hour, source, "/favicon.ico", 404, "")
			tr.guess(0, source, 100, time.Second)
		}, false, 19 * time.Second, 100},
		"with real pages found on the way": {func(tr *traffic) {
			tr.guess(0, source, 100, 2*time.Second)
			for i := range 30 {
				tr.add(time.Duration(i)*6*time.Second, source, fmt.Sprintf("/real-%d", i), 200, "")
			}
		}, false, time.Minute, 100},
		"slowed by a rate limit": {func(tr *traffic) {
			tr.guess(0, source, 60, 5*time.Second)
			for i := range 500 {
				tr.add(time.Duration(i)*time.Second/2, source, fmt.Sprintf("/limited%d", i), 429, "")
			}
		}, false, 95 * time.Second, 60},
		"with a false referer": {func(tr *traffic) {
			tr.add(0, source, "/", 200, "")
			for i := range 391 {
				tr.add(time.Duration(i)*time.Second, source, fmt.Sprintf("/guess%d", i), 404, "https://shop/")
			}
		}, true, 100 * time.Second, 391},
		"hidden among three times as many real pages": {func(tr *traffic) {
			tr.guess(0, source, 200, time.Second)
			for i := range 600 {
				tr.add(time.Duration(i)*time.Second/3, source, fmt.Sprintf("/item-%d", i), 200, "")
			}
		}, true, 100 * time.Second, 200},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var tr traffic
			tc.traffic(&tr)
			got := tr.detections(t)
			if len(got) != 1 {
				t.Fatalf("got %d detections, want 1: %+v", len(got), got)
			}
			d := got[0]
			if d.Source != source || d.Host != "shop" || d.Technique != "T1595.003" || d.Slow != tc.slow || d.Guesses != tc.guesses {
				t.Errorf("got %+v, want slow %v and %d guesses", d, tc.slow, tc.guesses)
			}
			if by := d.Triggered.Sub(start); by > tc.by {
				t.Errorf("triggered after %v, want %v at the latest", by, tc.by)
			}
			if !d.First.Equal(start) {
				t.Errorf("starts at %v, want %v", d.First, start)
			}
		})
	}
}

func TestIPv6NetworkIsOneSource(t *testing.T) {
	var tr traffic
	for i := range 50 {
		tr.add(time.Duration(i)*time.Second, fmt.Sprintf("2001:db8:0:1:%x::1", i), fmt.Sprintf("/guess%d", i), 404, "")
	}
	got := tr.detections(t)
	if len(got) != 1 || got[0].Source != "2001:db8:0:1::/64" {
		t.Errorf("got %+v, want one detection for the network", got)
	}
}

func TestTwoAttacksDaysApartAreTwoDetections(t *testing.T) {
	var tr traffic
	tr.guess(0, "192.0.2.1", 50, time.Second)
	tr.guess(72*time.Hour, "192.0.2.1", 50, time.Second)
	if got := tr.detections(t); len(got) != 2 {
		t.Errorf("got %d detections, want 2: %+v", len(got), got)
	}
}

func TestNormalTrafficStaysQuiet(t *testing.T) {
	tests := map[string]func(*traffic){
		"a page with 30 broken images": func(tr *traffic) {
			for visitor := range 40 {
				at, source := time.Duration(visitor)*time.Minute, fmt.Sprintf("192.0.2.%d", visitor+1)
				tr.add(at, source, "/gallery", 200, "")
				for i := range 30 {
					tr.add(at+time.Second, source, fmt.Sprintf("/img/old-%d.png", i), 404, "https://shop/gallery")
				}
			}
		},
		"what browsers ask for by themselves": func(tr *traffic) {
			for i, path := range []string{"/favicon.ico", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png", "/apple-touch-icon-120x120.png",
				"/apple-touch-icon-120x120-precomposed.png", "/robots.txt", "/sitemap.xml", "/ads.txt", "/manifest.json", "/browserconfig.xml",
				"/.well-known/traffic-advice", "/.well-known/security.txt", "/.well-known/apple-app-site-association", "/.well-known/assetlinks.json"} {
				tr.add(time.Duration(i)*time.Second, "192.0.2.1", path, 404, "")
			}
		},
		"an uptime check of a page that is gone": func(tr *traffic) {
			for i := range 2880 {
				tr.add(time.Duration(i)*30*time.Second, "192.0.2.1", "/health", 404, "")
			}
		},
		"a search engine that meets some dead links": func(tr *traffic) {
			for i := range 1000 {
				status := 200
				if i%10 == 0 {
					status = 404
				}
				tr.add(time.Duration(i)*time.Minute, "192.0.2.1", fmt.Sprintf("/page-%d", i), status, "")
			}
		},
		"a search engine after pages were removed": func(tr *traffic) {
			for i := range 300 {
				tr.add(time.Duration(i)*time.Second, "198.51.100.1", fmt.Sprintf("/page-%d", i), 200, "")
				tr.add(24*time.Hour+time.Duration(i)*time.Minute, "192.0.2.1", fmt.Sprintf("/page-%d", i), 404, "")
			}
		},
		"an app that asks for deleted records": func(tr *traffic) {
			for i := range 500 {
				tr.add(time.Duration(i)*time.Second, "192.0.2.1", fmt.Sprintf("/api/orders/%d", i), 404, "")
				tr.add(time.Duration(i)*time.Second, "192.0.2.1", fmt.Sprintf("/api/files/%08x-0000-4000-8000-000000000000/meta", i), 404, "")
			}
		},
		"an office of 200 people behind one address": func(tr *traffic) {
			random := rand.New(rand.NewPCG(1, 2))
			for i := range 5000 {
				at := time.Duration(i) * 5 * time.Second
				if random.IntN(25) == 0 {
					tr.add(at, "192.0.2.1", fmt.Sprintf("/typo-%d", random.IntN(60)), 404, "")
				} else {
					tr.add(at, "192.0.2.1", fmt.Sprintf("/page-%d", random.IntN(400)), 200, "")
				}
			}
		},
		"many visitors who follow one dead link each": func(tr *traffic) {
			for i := range 250 {
				tr.add(time.Duration(i)*time.Second, fmt.Sprintf("192.0.2.%d", i+1), fmt.Sprintf("/old-%d", i), 404, "https://elsewhere.example/")
			}
		},
	}
	for name, build := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var tr traffic
			build(&tr)
			if got := tr.detections(t); len(got) != 0 {
				t.Errorf("got %+v, want no detections", got)
			}
		})
	}
}

func TestCheckingAgainChangesNothing(t *testing.T) {
	var tr traffic
	tr.guess(0, "192.0.2.1", 100, time.Second)
	s := newStore(t)
	if err := s.Add(t.Context(), tr.events, store.Log{File: "x"}); err != nil {
		t.Fatal(err)
	}
	var before []store.Detection
	for i := range 3 {
		// As after a crash between saving a detection and saving the progress.
		if err := s.SetRuleProgress(t.Context(), pathGuessing, 0); err != nil {
			t.Fatal(err)
		}
		if err := Check(t.Context(), s, nil); err != nil {
			t.Fatal(err)
		}
		got, err := s.Detections(t.Context(), 10)
		if err != nil {
			t.Fatal(err)
		}
		if i > 0 && fmt.Sprint(got) != fmt.Sprint(before) {
			t.Errorf("got %+v, want %+v", got, before)
		}
		before = got
	}
	if len(before) != 1 {
		t.Errorf("got %d detections, want 1", len(before))
	}
}
