package artex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sjgmdcx/artexxetra/defensive/internal/mask"
)

const (
	maxResponseBytes = 16 << 20
	maxText          = 2000 // characters kept of any one text
	activityPage     = 300
	trafficPage      = 500 // the most ARTEX v0.7.2 returns at once
	findingsLimit    = 200 // ARTEX v0.7.2 returns no more than this for one task
)

// Limits on one run. Variables, so that tests can lower them.
var (
	maxActions  = 50_000
	maxRequests = 200_000
)

// Run is one finished ARTEX task. All text in it is untrusted: a target can
// influence it. Secrets are already masked.
type Run struct {
	Source   string // the address of the ARTEX service
	TaskID   string
	Name     string
	Status   string
	Started  time.Time
	Finished time.Time // zero when ARTEX did not record it
	Actions  []Action
	Requests []Request
	Findings []Finding
	// Warnings say what is missing from the import.
	Warnings []string
}

// Action is one use of a tool.
type Action struct {
	Seq      int64
	Intent   string // the step of ARTEX's plan it belongs to
	Worker   string
	Tool     string
	Summary  string
	Started  time.Time
	Finished time.Time // zero when no result was recorded
	Failed   bool
}

// Request is one HTTP request that ARTEX captured. Headers and bodies are never fetched.
type Request struct {
	ID     string
	Time   time.Time // ARTEX v0.7.2 records whole seconds
	Method string
	Host   string
	Path   string
	Query  string
	Status int
	Bytes  int64
}

// Finding is one weakness that ARTEX reported.
type Finding struct {
	ID       string
	Class    string
	Name     string
	Severity string
	Status   string
	Summary  string
	Time     time.Time
}

// SetToken sets the access token that reading a run needs.
func (c *Client) SetToken(token string) error {
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return errors.New("the ARTEX access token is empty or not valid")
	}
	c.token = token
	return nil
}

// Run reads one task that is no longer running.
func (c *Client) Run(ctx context.Context, taskID string) (*Run, error) {
	if n, err := strconv.ParseUint(taskID, 10, 63); err != nil || n == 0 {
		return nil, errors.New("the ARTEX task must be a number")
	}
	var task struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		Description  string `json:"description"`
		Status       string `json:"status"`
		CreatedAt    string `json:"created_at"`
		CompletedAt  string `json:"completed_at"`
		LastActivity int64  `json:"last_activity_unix"`
	}
	if err := c.get(ctx, "/api/tasks/"+taskID, nil, &task); err != nil {
		return nil, err
	}
	if task.ID != taskID {
		return nil, errors.New("ARTEX answered with a different task")
	}
	switch task.Status {
	case "done", "failed", "timeout", "paused":
	default:
		return nil, fmt.Errorf("task %s is not finished (%s). Finish or pause it in ARTEX first", taskID, text(task.Status))
	}
	run := &Run{Source: c.base, TaskID: taskID, Name: text(task.Name), Status: task.Status, Finished: parseTime(task.CompletedAt)}
	if run.Name == "" {
		run.Name = text(task.Description)
	}
	if run.Finished.IsZero() && task.LastActivity > 0 {
		run.Finished = time.Unix(task.LastActivity, 0).UTC()
	}
	if run.Started = parseTime(task.CreatedAt); run.Started.IsZero() {
		return nil, errors.New("ARTEX did not say when the task started")
	}
	for _, read := range []func(context.Context, *Run) error{c.readActions, c.readRequests, c.readFindings} {
		if err := read(ctx, run); err != nil {
			return nil, err
		}
	}
	return run, nil
}

func (run *Run) warn(format string, args ...any) {
	run.Warnings = append(run.Warnings, fmt.Sprintf(format, args...))
}

func (c *Client) readActions(ctx context.Context, run *Run) error {
	type item struct {
		Seq       int64  `json:"seq"`
		Intent    string `json:"intent_id"`
		Worker    string `json:"worker"`
		TS        string `json:"ts"`
		Kind      string `json:"kind"`
		Tool      string `json:"tool"`
		ToolUseID string `json:"tool_use_id"`
		IsError   bool   `json:"is_error"`
		Summary   string `json:"summary"`
		Inherited bool   `json:"inherited"`
	}
	open := map[string]int{} // tool use to its place in run.Actions
	badTimes := 0
	for cursor := int64(0); ; {
		var page struct {
			Items  []item `json:"items"`
			Cursor int64  `json:"cursor"`
		}
		query := url.Values{"task": {run.TaskID}, "since": {strconv.FormatInt(cursor, 10)}, "limit": {strconv.Itoa(activityPage)}}
		if err := c.get(ctx, "/api/exploration/activity", query, &page); err != nil {
			return err
		}
		for _, it := range page.Items {
			if it.Inherited {
				continue
			}
			at := parseTime(it.TS)
			switch it.Kind {
			case "tool_use":
				if at.IsZero() {
					badTimes++
					continue
				}
				if len(run.Actions) == maxActions {
					run.warn("Only the first %d actions were imported.", maxActions)
					return nil
				}
				open[it.ToolUseID] = len(run.Actions)
				run.Actions = append(run.Actions, Action{Seq: it.Seq, Intent: text(it.Intent), Worker: text(it.Worker),
					Tool: text(it.Tool), Summary: text(it.Summary), Started: at})
			case "tool_result":
				if i, ok := open[it.ToolUseID]; ok {
					run.Actions[i].Finished, run.Actions[i].Failed = at, it.IsError
					delete(open, it.ToolUseID)
				}
			}
		}
		if len(page.Items) < activityPage {
			break
		}
		if page.Cursor <= cursor {
			return errors.New("ARTEX returned the same activity twice")
		}
		cursor = page.Cursor
	}
	if badTimes > 0 {
		run.warn("Actions left out because they had no valid time: %d.", badTimes)
	}
	return nil
}

func (c *Client) readRequests(ctx context.Context, run *Run) error {
	seen := map[string]bool{}
	broken := 0
	for page := 0; ; page++ {
		var body struct {
			Total     int `json:"total"`
			Exchanges []struct {
				ID      string `json:"id"`
				TS      string `json:"ts"`
				Method  string `json:"method"`
				URL     string `json:"url"`
				Status  int    `json:"status"`
				RespLen int64  `json:"resp_len"`
				TaskID  string `json:"task_id"`
			} `json:"exchanges"`
		}
		query := url.Values{"task_id": {run.TaskID}, "sort": {"ts"}, "order": {"asc"}, "page": {strconv.Itoa(page)}, "size": {strconv.Itoa(trafficPage)}}
		if err := c.get(ctx, "/api/traffic", query, &body); err != nil {
			return err
		}
		if page == 0 && body.Total == 0 {
			run.warn("ARTEX recorded no requests for this task. It links requests to a task only for sandboxed workers with traffic capture on.")
		}
		for _, ex := range body.Exchanges {
			if ex.TaskID != run.TaskID || seen[ex.ID] {
				continue
			}
			seen[ex.ID] = true
			at := parseTime(ex.TS)
			u, err := url.Parse(ex.URL)
			if at.IsZero() || err != nil || u.Hostname() == "" {
				broken++
				continue
			}
			if len(run.Requests) == maxRequests {
				run.warn("Only the first %d of %d requests were imported.", maxRequests, body.Total)
				return nil
			}
			run.Requests = append(run.Requests, Request{ID: text(ex.ID), Time: at, Method: text(ex.Method), Host: text(strings.ToLower(u.Hostname())),
				Path: text(u.EscapedPath()), Query: clip(mask.Query(u.RawQuery)), Status: ex.Status, Bytes: ex.RespLen})
		}
		if len(body.Exchanges) < trafficPage {
			break
		}
	}
	if broken > 0 {
		run.warn("Requests left out because they could not be read: %d.", broken)
	}
	return nil
}

func (c *Client) readFindings(ctx context.Context, run *Run) error {
	var body []struct {
		ID        string `json:"id"`
		Class     string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Status    string `json:"status"`
		Summary   string `json:"summary"`
		TS        string `json:"ts"`
		Inherited bool   `json:"inherited"`
	}
	if err := c.get(ctx, "/api/exploration/findings", url.Values{"task": {run.TaskID}}, &body); err != nil {
		return err
	}
	for _, f := range body {
		if f.Inherited { // it belongs to another task
			continue
		}
		run.Findings = append(run.Findings, Finding{ID: text(f.ID), Class: text(f.Class), Name: text(f.Name), Severity: text(f.Severity),
			Status: text(f.Status), Summary: text(f.Summary), Time: parseTime(f.TS)})
	}
	if len(run.Findings) >= findingsLimit {
		run.warn("ARTEX returns at most %d findings for a task, so some may be missing.", findingsLimit)
	}
	return nil
}

// get reads one JSON answer. Its errors never include what ARTEX sent.
func (c *Client) get(ctx context.Context, path string, query url.Values, into any) error {
	if c.token == "" {
		return errors.New("reading from ARTEX needs an access token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path+"?"+query.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return errors.New("ARTEX did not accept the access token. Tokens last seven days, so it may have expired")
	case http.StatusNotFound:
		return errors.New("ARTEX does not have this task")
	default:
		return fmt.Errorf("ARTEX returned %d for %s", resp.StatusCode, path)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("could not read ARTEX's answer for %s: %w", path, err)
	}
	if len(raw) > maxResponseBytes {
		return fmt.Errorf("ARTEX's answer for %s is too large", path)
	}
	if json.Unmarshal(raw, into) != nil {
		return fmt.Errorf("ARTEX's answer for %s is not in the expected form", path)
	}
	return nil
}

// text masks secrets, then limits the length. The other order could cut a secret
// so that it is no longer recognised.
func text(s string) string { return clip(mask.Text(s)) }

func clip(s string) string {
	if len(s) <= maxText {
		return s
	}
	end := maxText
	for !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}
