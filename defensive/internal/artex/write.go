package artex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Writes start and steer one ARTEX task. They need the operator token and are
// used only when the service is started with -artex-runs.

// Settings every run is created with. Turbo would approve targets on its own, and
// the target gate is what stops a run from acting on a target nobody approved.
const (
	runTurbo      = false
	runTargetGate = true
	maxBody       = 1 << 20
)

var hostname = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// ScopeKind names the kind of target that ARTEX expects for one address, network
// or host name. It refuses anything else, so that nothing odd reaches ARTEX.
func ScopeKind(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if strings.Contains(value, "/") {
		if p, err := netip.ParsePrefix(value); err == nil {
			if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 32) {
				return "", fmt.Errorf("%s is too wide. Name a smaller network", value)
			}
			return "cidr", nil
		}
		return "", fmt.Errorf("%s is not an address, a network or a host name", value)
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return "ip", nil
	}
	if hostname.MatchString(value) && len(value) <= 253 {
		return "subdomain", nil
	}
	return "", fmt.Errorf("%s is not an address, a network or a host name", value)
}

// StartTask creates a task with the goal, time limit and safety settings. It
// returns the task number ARTEX gave it. ARTEX starts the task at once.
func (c *Client) StartTask(ctx context.Context, name, goal string, timeoutSeconds int) (string, error) {
	if timeoutSeconds <= 0 {
		return "", errors.New("the time limit must be more than zero")
	}
	body := map[string]any{
		"name":            name,
		"description":     name,
		"goal":            goal,
		"timeout_seconds": timeoutSeconds,
		"turbo":           runTurbo,
		"target_gate":     runTargetGate,
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := c.send(ctx, http.MethodPost, "/api/tasks", body, &created); err != nil {
		return "", err
	}
	if _, err := strconv.ParseUint(created.ID, 10, 63); err != nil || created.ID == "0" {
		return "", errors.New("ARTEX did not return a task number")
	}
	return created.ID, nil
}

// AddScope lets the task act on one target. The operator asks for it, so ARTEX
// records it as approved.
func (c *Client) AddScope(ctx context.Context, taskID, value, reason string) error {
	if _, err := strconv.ParseUint(taskID, 10, 63); err != nil {
		return errors.New("the ARTEX task must be a number")
	}
	kind, err := ScopeKind(value)
	if err != nil {
		return err
	}
	body := map[string]string{"kind": kind, "value": strings.ToLower(strings.TrimSpace(value)), "reason": reason}
	return c.send(ctx, http.MethodPost, "/api/tasks/"+taskID+"/scope", body, nil)
}

// State returns ARTEX's status word for a task, such as running, done or paused.
func (c *Client) State(ctx context.Context, taskID string) (string, error) {
	if _, err := strconv.ParseUint(taskID, 10, 63); err != nil {
		return "", errors.New("the ARTEX task must be a number")
	}
	var task struct {
		Status string `json:"status"`
	}
	if err := c.get(ctx, "/api/tasks/"+taskID, nil, &task); err != nil {
		return "", err
	}
	return text(task.Status), nil
}

// Pause stops a task. ARTEX keeps what it found, so the run can still be imported.
func (c *Client) Pause(ctx context.Context, taskID string) error {
	if _, err := strconv.ParseUint(taskID, 10, 63); err != nil {
		return errors.New("the ARTEX task must be a number")
	}
	return c.send(ctx, http.MethodPost, "/api/tasks/"+taskID+"/control", map[string]string{"action": "pause"}, nil)
}

// send makes one write with the operator token. Its errors never include what
// ARTEX sent, in line with get.
func (c *Client) send(ctx context.Context, method, path string, body any, into any) error {
	if c.token == "" {
		return errors.New("starting runs needs the ARTEX access token")
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fmt.Errorf("could not read ARTEX's answer for %s: %w", path, err)
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return errors.New("ARTEX did not accept the access token. Tokens last seven days, so it may have expired")
	case resp.StatusCode == http.StatusNotFound:
		return errors.New("ARTEX does not have this task")
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusConflict:
		// ARTEX's own reason is short and names the field, so it is shown.
		var reason struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &reason) == nil && reason.Error != "" {
			return errors.New("ARTEX refused: " + text(reason.Error))
		}
		return fmt.Errorf("ARTEX refused %s", path)
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return fmt.Errorf("ARTEX returned %d for %s", resp.StatusCode, path)
	}
	if into != nil && json.Unmarshal(raw, into) != nil {
		return fmt.Errorf("ARTEX's answer for %s is not in the expected form", path)
	}
	return nil
}
