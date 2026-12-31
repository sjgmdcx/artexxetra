// Package runner starts ARTEX tasks from the console, watches them, and imports
// each one when it stops. The service uses it only when started with -artex-runs.
//
// It keeps the run list in memory. A restart forgets the runs that were still
// going, and their findings can then be imported with artexxetra import-run.
package runner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
)

const (
	// DefaultMinutes is the time limit when a plan gives none.
	DefaultMinutes = 60
	// MaxMinutes is the longest time limit a run may have.
	MaxMinutes = 240
	maxTargets = 20
	maxName    = 120
	maxGoal    = 4000
	// grace is how long after the limit a run may still be running before this
	// service pauses it too. ARTEX enforces the limit first.
	grace = 2 * time.Minute
)

// Run states, as the console shows them.
const (
	starting = "starting"
	running  = "running"
	stopping = "stopping"
	imported = "imported"
	failed   = "failed"
)

// ErrBusy means another run is still going.
var ErrBusy = errors.New("a run is already going. Stop it, or wait for it to finish, before you start another")

// Saver stores an imported run. The store satisfies it.
type Saver interface {
	SaveRun(context.Context, *artex.Run) error
}

// Plan is what the operator asks for.
type Plan struct {
	Name    string
	Goal    string
	Targets []string
	Minutes int
}

// Run is one task started from here. Its fields are copied out to the console.
type Run struct {
	TaskID  string    `json:"task"`
	Name    string    `json:"name"`
	Targets []string  `json:"targets"`
	Started time.Time `json:"started"`
	Limit   time.Time `json:"limit"` // ARTEX pauses the task at this time
	State   string    `json:"state"`
	Message string    `json:"message"`
}

// Manager runs at most one task at a time.
type Manager struct {
	client *artex.Client
	saver  Saver
	poll   time.Duration
	now    func() time.Time

	mu   sync.Mutex
	runs []*Run // oldest first
}

// New returns a manager that starts tasks with client and stores finished runs with saver.
func New(client *artex.Client, saver Saver) *Manager {
	return &Manager{client: client, saver: saver, poll: 15 * time.Second, now: time.Now}
}

// Check reports the first thing wrong with a plan, and fills in the default time limit.
func Check(p *Plan) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		p.Name = "Run from the console"
	}
	if utf8.RuneCountInString(p.Name) > maxName {
		return fmt.Errorf("the name can be at most %d characters", maxName)
	}
	p.Goal = strings.TrimSpace(p.Goal)
	if utf8.RuneCountInString(p.Goal) < 10 {
		return errors.New("say what the run should do, in at least 10 characters")
	}
	if utf8.RuneCountInString(p.Goal) > maxGoal {
		return fmt.Errorf("the goal can be at most %d characters", maxGoal)
	}
	if p.Minutes == 0 {
		p.Minutes = DefaultMinutes
	}
	if p.Minutes < 1 || p.Minutes > MaxMinutes {
		return fmt.Errorf("the time limit must be from 1 to %d minutes", MaxMinutes)
	}
	if len(p.Targets) == 0 {
		return errors.New("name at least one target, such as an address, a network or a host name")
	}
	if len(p.Targets) > maxTargets {
		return fmt.Errorf("a run can name at most %d targets", maxTargets)
	}
	seen := map[string]bool{}
	for i, t := range p.Targets {
		t = strings.ToLower(strings.TrimSpace(t))
		if _, err := artex.ScopeKind(t); err != nil {
			return err
		}
		if seen[t] {
			return fmt.Errorf("%s is named twice", t)
		}
		seen[t] = true
		p.Targets[i] = t
	}
	return nil
}

// Start creates the task in ARTEX and adds each target. If a target cannot be
// added, the task is paused, so it cannot act without the target.
func (m *Manager) Start(ctx context.Context, plan Plan) (Run, error) {
	if err := Check(&plan); err != nil {
		return Run{}, err
	}
	m.mu.Lock()
	for _, r := range m.runs {
		if r.State == starting || r.State == running || r.State == stopping {
			m.mu.Unlock()
			return Run{}, ErrBusy
		}
	}
	rec := &Run{Name: plan.Name, Targets: plan.Targets, State: starting, Started: m.now()}
	m.runs = append(m.runs, rec)
	m.mu.Unlock()

	taskID, err := m.client.StartTask(ctx, plan.Name, plan.Goal, plan.Minutes*60)
	if err != nil {
		m.update(rec, func(r *Run) { r.State, r.Message = failed, err.Error() })
		return m.snapshot(rec), err
	}
	m.update(rec, func(r *Run) {
		r.TaskID = taskID
		r.State = running
		r.Limit = r.Started.Add(time.Duration(plan.Minutes) * time.Minute)
	})
	for _, target := range plan.Targets {
		if err := m.client.AddScope(ctx, taskID, target, "Added from the console"); err != nil {
			msg := fmt.Sprintf("Could not add %s: %v. The task was paused, so it will not act on targets it was not given.", target, err)
			if perr := m.client.Pause(ctx, taskID); perr != nil {
				msg += " Pausing it also failed; pause it in ARTEX."
			}
			m.update(rec, func(r *Run) { r.State, r.Message = stopping, msg })
			return m.snapshot(rec), errors.New(msg)
		}
	}
	slog.Info("ARTEX task started from the console", "task", taskID, "targets", len(plan.Targets))
	return m.snapshot(rec), nil
}

// List returns the runs of this service, oldest first.
func (m *Manager) List() []Run {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Run, len(m.runs))
	for i, r := range m.runs {
		out[i] = *r
		out[i].Targets = append([]string(nil), r.Targets...)
	}
	return out
}

// Stop pauses a running task. The run is imported once ARTEX reports it paused.
func (m *Manager) Stop(ctx context.Context, taskID string) error {
	rec := m.find(taskID)
	if rec == nil {
		return errors.New("that run was not started by this service")
	}
	m.mu.Lock()
	state := rec.State
	m.mu.Unlock()
	if state != running {
		return errors.New("that run is not going")
	}
	if err := m.client.Pause(ctx, taskID); err != nil {
		return err
	}
	m.update(rec, func(r *Run) {
		r.State, r.Message = stopping, "Stopped by an operator. Importing when ARTEX has paused it."
	})
	return nil
}

// Watch checks the runs every poll interval until ctx ends.
func (m *Manager) Watch(ctx context.Context) {
	ticker := time.NewTicker(m.poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.sweep(ctx)
		}
	}
}

func (m *Manager) sweep(ctx context.Context) {
	m.mu.Lock()
	var active []*Run
	for _, r := range m.runs {
		if r.State == running || r.State == stopping {
			active = append(active, r)
		}
	}
	m.mu.Unlock()
	for _, rec := range active {
		m.check(ctx, rec)
	}
}

// terminal lists the ARTEX status words after which a task's record is complete.
var terminal = map[string]bool{"done": true, "failed": true, "timeout": true, "paused": true}

func (m *Manager) check(ctx context.Context, rec *Run) {
	m.mu.Lock()
	taskID, state, limit := rec.TaskID, rec.State, rec.Limit
	m.mu.Unlock()

	if state == running && m.now().After(limit.Add(grace)) {
		if err := m.client.Pause(ctx, taskID); err != nil {
			m.update(rec, func(r *Run) { r.Message = "Past its time limit, and pausing it failed: " + err.Error() })
			return
		}
		m.update(rec, func(r *Run) { r.State, r.Message = stopping, "Paused at its time limit." })
	}
	status, err := m.client.State(ctx, taskID)
	if err != nil {
		m.update(rec, func(r *Run) { r.Message = err.Error() })
		return
	}
	if !terminal[status] {
		return
	}
	run, err := m.client.Run(ctx, taskID)
	if err != nil {
		m.update(rec, func(r *Run) { r.State, r.Message = failed, "Could not read the run: "+err.Error() })
		return
	}
	if err := m.saver.SaveRun(ctx, run); err != nil {
		m.update(rec, func(r *Run) { r.State, r.Message = failed, "Could not save the run: "+err.Error() })
		return
	}
	msg := fmt.Sprintf("Imported: %d actions, %d requests, %d findings.", len(run.Actions), len(run.Requests), len(run.Findings))
	if len(run.Warnings) > 0 {
		msg += fmt.Sprintf(" %d warnings. See the import command for details.", len(run.Warnings))
	}
	slog.Info("ARTEX task imported", "task", taskID, "status", status)
	m.update(rec, func(r *Run) { r.State, r.Message = imported, msg })
}

func (m *Manager) find(taskID string) *Run {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.runs {
		if r.TaskID == taskID && taskID != "" {
			return r
		}
	}
	return nil
}

func (m *Manager) update(rec *Run, change func(*Run)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	change(rec)
}

// snapshot copies a run under the lock, because the watcher may be changing it.
func (m *Manager) snapshot(r *Run) Run {
	m.mu.Lock()
	defer m.mu.Unlock()
	return *r
}
