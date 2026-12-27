package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Entry is one identity to contain, or one whose time is over.
type Entry struct {
	ID     int64  `json:"id"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
}

// List is what a connector is told.
type List struct {
	Apply []Entry `json:"apply"`
	// Gone are those it acted on whose time is over, to be undone where they
	// can be.
	Gone []Entry `json:"gone"`
}

// Report is what a connector did about one.
type Report struct {
	ID     int64  `json:"id"`
	State  string `json:"state"` // applied, failed or removed
	Detail string `json:"detail,omitempty"`
}

// Run runs a program with arguments, never through a shell, and returns what
// it printed.
type Run func(ctx context.Context, name string, args ...string) ([]byte, error)

// Command is Run for this machine.
func Command(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out, problem bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &problem
	if err := cmd.Run(); err != nil {
		text := strings.TrimSpace(problem.String())
		return out.Bytes(), fmt.Errorf("%s: %w: %s", name, err, text[max(len(text)-200, 0):])
	}
	return out.Bytes(), nil
}

// Agent contains identities with the credentials of the machine it runs on.
type Agent struct {
	Run Run
	// Kinds are those this machine has the tool and credentials for.
	Kinds []string
	// Keep are identities it never touches, such as emergency accounts. The
	// service is not trusted to choose them.
	Keep []string
	// State is the directory that remembers what was changed, so that only that
	// is undone.
	State string
	// ADArgs are passed to samba-tool, such as -H and the address of a domain
	// controller.
	ADArgs []string
}

// memory is what was found before a change.
type memory struct {
	Kind    string    `json:"kind"`
	Target  string    `json:"target"`
	Since   time.Time `json:"since"`
	Already bool      `json:"already"` // it was disabled before we came
	Done    bool      `json:"done"`
}

func (a Agent) file(id int64) string {
	return filepath.Join(a.State, strconv.FormatInt(id, 10)+".json")
}

func (a Agent) remember(id int64, m memory) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err := os.WriteFile(a.file(id)+".new", data, 0o600); err != nil {
		return err
	}
	return os.Rename(a.file(id)+".new", a.file(id))
}

func (a Agent) recall(id int64) (m memory, found bool, err error) {
	data, err := os.ReadFile(a.file(id))
	if errors.Is(err, fs.ErrNotExist) {
		return m, false, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &m)
	}
	return m, err == nil, err
}

// Apply does what a list says, and reports on each entry of a kind this agent
// handles.
func (a Agent) Apply(ctx context.Context, list List) []Report {
	var reports []Report
	// What is over is undone first, so that a new containment of the same
	// identity is not undone by the old one.
	for _, e := range list.Gone {
		if !slices.Contains(a.Kinds, e.Kind) {
			continue
		}
		detail, err := a.undo(ctx, e)
		if err != nil {
			reports = append(reports, Report{e.ID, "failed", "Not undone. " + err.Error()})
		} else {
			reports = append(reports, Report{e.ID, "removed", detail})
		}
	}
	for _, e := range list.Apply {
		if !slices.Contains(a.Kinds, e.Kind) {
			continue
		}
		detail, err := a.contain(ctx, e)
		if err != nil {
			reports = append(reports, Report{e.ID, "failed", err.Error()})
		} else {
			reports = append(reports, Report{e.ID, "applied", detail})
		}
	}
	return reports
}

// contain makes one change once, and reads it back every time.
func (a Agent) contain(ctx context.Context, e Entry) (string, error) {
	// Checked here too: only our own reading of a name reaches a command.
	if why := Refusal(e.Kind, e.Target); why != "" {
		return "", errors.New(why)
	}
	if slices.ContainsFunc(a.Keep, func(k string) bool { return strings.EqualFold(k, e.Target) }) {
		return "", errors.New("this machine is set never to touch it")
	}
	m, found, err := a.recall(e.ID)
	if err != nil {
		return "", err
	}
	if found && (m.Kind != e.Kind || m.Target != e.Target) {
		found = false
	}
	p := a.provider(e)
	if !found {
		m = memory{Kind: e.Kind, Target: e.Target, Since: time.Now().UTC()}
		if p.undo != nil {
			held, err := p.held(ctx, m)
			if err != nil {
				return "", err
			}
			m.Already = held
		}
		// Written first, so that a change is never made and forgotten.
		if err := a.remember(e.ID, m); err != nil {
			return "", err
		}
	}
	change := !m.Done
	// One put back by someone else while still contained is changed again.
	if m.Done && !m.Already && p.undo != nil {
		held, err := p.held(ctx, m)
		if err != nil {
			return "", err
		}
		change = !held
	}
	if change {
		if err := p.do(ctx, m); err != nil {
			return "", err
		}
	}
	held, err := p.held(ctx, m)
	switch {
	case err != nil:
		return "", fmt.Errorf("could not read it back: %w", err)
	case !held:
		return "", errors.New("read back, it is not in effect")
	}
	if !m.Done {
		if p.proof != nil {
			if err := p.proof(ctx, m); err != nil {
				return "", err
			}
		}
		m.Done = true
		if err := a.remember(e.ID, m); err != nil {
			return "", err
		}
	}
	if m.Already {
		return "It was so already, and will be left so.", nil
	}
	return "Read back.", nil
}

// undo puts back what contain changed, and nothing else.
func (a Agent) undo(ctx context.Context, e Entry) (string, error) {
	m, found, err := a.recall(e.ID)
	switch {
	case err != nil:
		return "", err
	case !found || m.Kind != e.Kind || m.Target != e.Target:
		if (Agent{}).provider(e).undo == nil {
			return "There is nothing to undo.", nil
		}
		return "", errors.New("this machine has no record of changing it, so it is left as it is")
	}
	p := a.provider(e)
	detail := "Undone and read back."
	switch {
	case p.undo == nil:
		// Kept in memory, so that it is known for done if the stop ends.
		if !m.Done {
			return "It was never revoked.", nil
		}
		return "It stays revoked.", nil
	case m.Already:
		detail = "It was disabled before, so it is left so."
	default:
		if err := p.undo(ctx, m); err != nil {
			return "", err
		}
		held, err := p.held(ctx, m)
		if err != nil {
			return "", fmt.Errorf("could not read it back: %w", err)
		}
		if held {
			return "", errors.New("read back, it is still in effect")
		}
	}
	if err := os.Remove(a.file(e.ID)); err != nil {
		return "", err
	}
	return detail, nil
}
