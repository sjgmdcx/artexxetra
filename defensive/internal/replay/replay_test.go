package replay

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Everything here is constructed. None of it was recorded from ARTEX or from a real site.

var start = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func at(seconds int) time.Time { return start.Add(time.Duration(seconds) * time.Second) }

type scene struct {
	run    artex.Run
	events []event.Event
}

// request adds one of ARTEX's requests. It is logged, ahead seconds later by our clock, when source is given.
func (sc *scene) request(second int, path string, status int, source string, ahead int) {
	sc.run.Requests = append(sc.run.Requests, artex.Request{ID: fmt.Sprint(len(sc.run.Requests)), Time: at(second), Method: "GET", Host: "shop", Path: path, Status: status})
	if source != "" {
		sc.log(second+ahead, source, path, status)
	}
}

func (sc *scene) log(second int, source, path string, status int) {
	sc.events = append(sc.events, event.Event{Time: at(second), Kind: event.KindWeb, Source: netip.MustParseAddr(source), Host: "shop",
		Web: &event.Web{Method: "GET", Path: path, Status: status}})
}

func (sc *scene) action(second, until int, summary string) {
	sc.run.Actions = append(sc.run.Actions, artex.Action{Seq: int64(len(sc.run.Actions) + 1), Tool: "Bash", Summary: summary, Started: at(second), Finished: at(until)})
}

func (sc *scene) build(t *testing.T, offset *time.Duration) *Replay {
	t.Helper()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	slices.SortStableFunc(sc.events, func(a, b event.Event) int { return a.Time.Compare(b.Time) })
	if err := s.Add(t.Context(), sc.events, store.Log{File: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := detect.Check(t.Context(), s, nil); err != nil {
		t.Fatal(err)
	}
	sc.run.TaskID, sc.run.Started = "1", start
	slices.SortStableFunc(sc.run.Requests, func(a, b artex.Request) int { return a.Time.Compare(b.Time) })
	if err := s.SaveRun(t.Context(), &sc.run); err != nil {
		t.Fatal(err)
	}
	runs, err := s.Runs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out, err := Build(t.Context(), s, runs[0].ID, offset)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func wholeRun() *scene {
	const artexAddress, ahead = "192.0.2.66", 42
	sc := &scene{}
	sc.action(0, 40, "Bash ffuf -u http://shop/FUZZ")
	for i := range 30 {
		sc.request(1+i, fmt.Sprintf("/guess%d", i), 404, artexAddress, ahead)
	}
	sc.action(100, 110, "Bash curl http://shop/about")
	sc.request(101, "/about", 200, artexAddress, ahead)
	sc.action(200, 210, "Bash curl http://shop/admin")
	sc.request(201, "/admin", 403, artexAddress, ahead)
	sc.action(300, 310, "Bash curl http://shop/unlogged")
	sc.request(301, "/unlogged", 200, "", ahead)
	sc.action(400, 410, `Bash {"command":"nmap -sT shop"}`)
	sc.action(500, 505, `Bash {"command":"cat notes.txt"}`)
	// Visitors ask for some of the same pages at other times.
	for i := range 40 {
		sc.log(i*13, "198.51.100.7", "/about", 200)
	}
	return sc
}

func TestEachStepGetsItsOutcome(t *testing.T) {
	out := wholeRun().build(t, nil)
	if !out.Aligned || out.Offset != 42 || len(out.Sources) != 1 || out.Sources[0].String() != "192.0.2.66" {
		t.Fatalf("aligned %v, offset %v, sources %v", out.Aligned, out.Offset, out.Sources)
	}
	var got []string
	for _, step := range out.Steps {
		got = append(got, step.Outcome+" "+step.Need)
	}
	want := []string{"detected ", "logged ", "blocked ", "missed Web access log for shop", "missed Network connection log", "none "}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if out.Matched != 32 || out.Requests != 33 || !slices.Equal(out.Steps[0].Rules, []string{"path-guessing"}) {
		t.Errorf("matched %d of %d, rules %v", out.Matched, out.Requests, out.Steps[0].Rules)
	}
}

func TestClockBehind(t *testing.T) {
	sc := &scene{}
	for i := range 6 {
		sc.request(1000+i*7, fmt.Sprintf("/p%d", i), 200, "192.0.2.66", -600)
	}
	if out := sc.build(t, nil); out.Offset != -600 || out.Matched != 6 {
		t.Errorf("offset %v, matched %d", out.Offset, out.Matched)
	}
}

func TestGivenOffsetWins(t *testing.T) {
	zero := time.Duration(0)
	if out := wholeRun().build(t, &zero); out.Offset != 0 || !out.Manual || out.Matched != 0 {
		t.Errorf("offset %v, matched %d", out.Offset, out.Matched)
	}
}

func TestOrdinaryTrafficIsNotTakenForARTEX(t *testing.T) {
	sc := &scene{}
	for i := range 10 {
		sc.request(i*20, fmt.Sprintf("/page%d", i), 200, "", 0)
	}
	// Someone else asked for two of those pages, which is not enough to agree on.
	sc.log(0, "198.51.100.7", "/page0", 200)
	sc.log(90, "198.51.100.7", "/page1", 200)
	if out := sc.build(t, nil); out.Aligned || out.Matched != 0 || len(out.Warnings) == 0 {
		t.Errorf("aligned %v, matched %d, warnings %q", out.Aligned, out.Matched, out.Warnings)
	}
}
