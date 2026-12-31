package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
)

const testToken = "test-access-token"

// fakeARTEX plays ARTEX's task API. The samples follow the field names that the
// artex package reads. They are hand-written, not recorded.
type fakeARTEX struct {
	mu       sync.Mutex
	status   string
	created  map[string]any
	scopes   []string
	pauses   int
	badScope string // a target ARTEX refuses
}

func (f *fakeARTEX) handler() http.Handler {
	mux := http.NewServeMux()
	send := func(w http.ResponseWriter, body string) { w.Write([]byte(body)) }
	mux.HandleFunc("POST /api/tasks", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		defer f.mu.Unlock()
		json.Unmarshal(raw, &f.created)
		f.status = "running"
		send(w, `{"id":"42"}`)
	})
	mux.HandleFunc("POST /api/tasks/42/scope", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var in struct{ Value string }
		json.Unmarshal(raw, &in)
		if in.Value == f.badScope {
			w.WriteHeader(http.StatusBadRequest)
			send(w, `{"error":"not allowed"}`)
			return
		}
		f.mu.Lock()
		f.scopes = append(f.scopes, in.Value)
		f.mu.Unlock()
		send(w, `{}`)
	})
	mux.HandleFunc("POST /api/tasks/42/control", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.pauses++
		f.status = "paused"
		send(w, `{}`)
	})
	mux.HandleFunc("GET /api/tasks/42", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		send(w, `{"id":"42","name":"Lab","description":"Lab","status":"`+f.status+`","created_at":"2026-12-30T10:00:00Z","completed_at":"2026-12-30T10:30:00Z"}`)
	})
	mux.HandleFunc("GET /api/exploration/activity", func(w http.ResponseWriter, r *http.Request) { send(w, `{"cursor":0,"items":[]}`) })
	mux.HandleFunc("GET /api/traffic", func(w http.ResponseWriter, r *http.Request) { send(w, `{"total":0,"exchanges":[]}`) })
	mux.HandleFunc("GET /api/exploration/findings", func(w http.ResponseWriter, r *http.Request) { send(w, `[]`) })
	return mux
}

func (f *fakeARTEX) set(status string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = status
}

type fakeSaver struct {
	mu    sync.Mutex
	saved []string
}

func (s *fakeSaver) SaveRun(_ context.Context, run *artex.Run) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saved = append(s.saved, run.TaskID)
	return nil
}

func setup(t *testing.T, fake *fakeARTEX) (*Manager, *fakeSaver, *time.Time) {
	t.Helper()
	srv := httptest.NewServer(fake.handler())
	t.Cleanup(srv.Close)
	client, err := artex.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SetToken(testToken); err != nil {
		t.Fatal(err)
	}
	saver := &fakeSaver{}
	m := New(client, saver)
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return clock }
	return m, saver, &clock
}

func TestCheck(t *testing.T) {
	good := Plan{Name: "Lab shop", Goal: "Check the lab shop login", Targets: []string{"Shop.Lab.Example"}}
	if err := Check(&good); err != nil {
		t.Fatalf("Check(good) = %v", err)
	}
	if good.Minutes != DefaultMinutes || good.Targets[0] != "shop.lab.example" {
		t.Errorf("defaults not filled in: %+v", good)
	}
	bad := map[string]Plan{
		"short goal":    {Goal: "hi", Targets: []string{"10.0.0.5"}},
		"no targets":    {Goal: "Check the lab shop login"},
		"bad target":    {Goal: "Check the lab shop login", Targets: []string{"http://x.example"}},
		"too long":      {Goal: "Check the lab shop login", Targets: []string{"10.0.0.5"}, Minutes: MaxMinutes + 1},
		"duplicate":     {Goal: "Check the lab shop login", Targets: []string{"10.0.0.5", "10.0.0.5"}},
		"too many":      {Goal: "Check the lab shop login", Targets: manyTargets()},
		"long name":     {Name: strings.Repeat("n", maxName+1), Goal: "Check the lab shop login", Targets: []string{"10.0.0.5"}},
		"negative time": {Goal: "Check the lab shop login", Targets: []string{"10.0.0.5"}, Minutes: -1},
	}
	for name, p := range bad {
		if err := Check(&p); err == nil {
			t.Errorf("%s: Check succeeded, want an error", name)
		}
	}
}

func manyTargets() []string {
	var out []string
	for i := 0; i <= maxTargets; i++ {
		out = append(out, fmt.Sprintf("10.0.%d.%d", i/256, i%256))
	}
	return out
}

func TestStartSetsSafetyAndAddsTargets(t *testing.T) {
	fake := &fakeARTEX{}
	m, _, _ := setup(t, fake)
	run, err := m.Start(t.Context(), Plan{Goal: "Check the lab shop login", Targets: []string{"10.0.0.5", "shop.lab.example"}, Minutes: 30})
	if err != nil {
		t.Fatal(err)
	}
	if run.TaskID != "42" || run.State != running {
		t.Fatalf("run = %+v", run)
	}
	if fake.created["turbo"] != false || fake.created["target_gate"] != true {
		t.Errorf("turbo and target_gate not sent as false and true: %v", fake.created)
	}
	if fake.created["timeout_seconds"] != float64(1800) {
		t.Errorf("timeout_seconds = %v, want 1800", fake.created["timeout_seconds"])
	}
	if strings.Join(fake.scopes, ",") != "10.0.0.5,shop.lab.example" {
		t.Errorf("scopes = %v", fake.scopes)
	}
	if !run.Limit.Equal(run.Started.Add(30 * time.Minute)) {
		t.Errorf("limit = %v", run.Limit)
	}
}

func TestOnlyOneRunAtATime(t *testing.T) {
	fake := &fakeARTEX{}
	m, _, _ := setup(t, fake)
	if _, err := m.Start(t.Context(), Plan{Goal: "Check the lab shop login", Targets: []string{"10.0.0.5"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context(), Plan{Goal: "Check the lab shop login", Targets: []string{"10.0.0.6"}}); !errors.Is(err, ErrBusy) {
		t.Errorf("second Start = %v, want ErrBusy", err)
	}
}

func TestFailedTargetPausesTheTask(t *testing.T) {
	fake := &fakeARTEX{badScope: "10.0.0.9"}
	m, _, _ := setup(t, fake)
	run, err := m.Start(t.Context(), Plan{Goal: "Check the lab shop login", Targets: []string{"10.0.0.5", "10.0.0.9"}})
	if err == nil {
		t.Fatal("Start succeeded although a target was refused")
	}
	if fake.pauses != 1 || run.State != stopping {
		t.Errorf("pauses = %d, state = %s; want the task paused and stopping", fake.pauses, run.State)
	}
}

func TestFinishedTaskIsImported(t *testing.T) {
	fake := &fakeARTEX{}
	m, saver, _ := setup(t, fake)
	if _, err := m.Start(t.Context(), Plan{Goal: "Check the lab shop login", Targets: []string{"10.0.0.5"}}); err != nil {
		t.Fatal(err)
	}
	m.sweep(t.Context())
	if got := m.List()[0].State; got != running {
		t.Fatalf("state while running = %s", got)
	}
	fake.set("done")
	m.sweep(t.Context())
	list := m.List()
	if list[0].State != imported || len(saver.saved) != 1 || saver.saved[0] != "42" {
		t.Fatalf("after done: state %s, saved %v", list[0].State, saver.saved)
	}
	if _, err := m.Start(t.Context(), Plan{Goal: "Check the lab shop login", Targets: []string{"10.0.0.6"}}); err != nil {
		t.Errorf("a new run should start once the last one is imported: %v", err)
	}
}

func TestRunIsPausedAtItsLimit(t *testing.T) {
	fake := &fakeARTEX{}
	m, saver, clock := setup(t, fake)
	if _, err := m.Start(t.Context(), Plan{Goal: "Check the lab shop login", Targets: []string{"10.0.0.5"}, Minutes: 10}); err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(10*time.Minute + grace + time.Second)
	m.sweep(t.Context())
	if fake.pauses != 1 {
		t.Fatalf("pauses = %d, want the watcher to pause past the limit", fake.pauses)
	}
	m.sweep(t.Context()) // ARTEX now reports paused, so the run is imported
	if got := m.List()[0].State; got != imported || len(saver.saved) != 1 {
		t.Errorf("state = %s, saved = %v", got, saver.saved)
	}
}

func TestStop(t *testing.T) {
	fake := &fakeARTEX{}
	m, _, _ := setup(t, fake)
	if err := m.Stop(t.Context(), "42"); err == nil {
		t.Error("Stop worked for a run this service did not start")
	}
	if _, err := m.Start(t.Context(), Plan{Goal: "Check the lab shop login", Targets: []string{"10.0.0.5"}}); err != nil {
		t.Fatal(err)
	}
	if err := m.Stop(t.Context(), "42"); err != nil {
		t.Fatal(err)
	}
	if fake.pauses != 1 || m.List()[0].State != stopping {
		t.Errorf("pauses = %d, state = %s", fake.pauses, m.List()[0].State)
	}
	if err := m.Stop(t.Context(), "42"); err == nil {
		t.Error("a second stop of a stopping run should say it is not going")
	}
}

func TestTooManyTargetsIsTheReason(t *testing.T) {
	p := Plan{Goal: "Check the lab shop login", Targets: manyTargets()}
	if err := Check(&p); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("Check() = %v, want the count limit", err)
	}
}
