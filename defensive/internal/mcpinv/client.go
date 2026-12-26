// Package mcpinv takes stock of MCP tool servers you run: which answer without
// a sign-in, what tools they offer, and what their descriptions tell a model.
// It lists tools and never calls one.
package mcpinv

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	protocol  = "2025-06-18"
	maxAnswer = 4 << 20
	maxPages  = 50
	maxTools  = 1000
)

// Tool is one tool as a server describes it. Every field was written by whoever
// runs the server, so treat it as hostile.
type Tool struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

// ErrSignIn means the server asked who was calling.
var ErrSignIn = errors.New("the server asks for a sign-in")

var client = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}}

// Server checks the address of a server's MCP endpoint.
func Server(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" {
		return "", errors.New("give the address of an MCP endpoint, such as https://tools.internal/mcp, with no password or query")
	}
	return u.String(), nil
}

type session struct {
	address, token, id string
}

// call sends one message. A notification has no id and no answer.
func (s *session) call(ctx context.Context, id int, method string, params any, result any) error {
	message := map[string]any{"jsonrpc": "2.0", "method": method}
	if id > 0 {
		message["id"] = id
	}
	if params != nil {
		message["params"] = params
	}
	body, err := json.Marshal(message)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.address, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", protocol)
	if s.id != "" {
		req.Header.Set("Mcp-Session-Id", s.id)
	}
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return ErrSignIn
	case res.StatusCode/100 != 2:
		return fmt.Errorf("the server answered %s", res.Status)
	}
	if got := res.Header.Get("Mcp-Session-Id"); got != "" {
		s.id = got
	}
	if id == 0 {
		return nil
	}
	var answer struct {
		ID     int             `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	limited := io.LimitReader(res.Body, maxAnswer)
	if strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		lines := bufio.NewScanner(limited)
		lines.Buffer(make([]byte, 4096), maxAnswer)
		found := false
		for !found && lines.Scan() {
			// The stream can carry other messages before the answer.
			if data, ok := strings.CutPrefix(lines.Text(), "data:"); ok {
				found = json.Unmarshal([]byte(data), &answer) == nil && answer.ID == id
			}
		}
		if !found {
			return errors.New("no answer in the server's stream")
		}
	} else if err := json.NewDecoder(limited).Decode(&answer); err != nil || answer.ID != id {
		return errors.New("not an MCP answer")
	}
	if answer.Error != nil {
		return fmt.Errorf("the server refused %s: %+q", method, answer.Error.Message)
	}
	return json.Unmarshal(answer.Result, result)
}

// List asks a server for its tools. With no token, success means anyone who can
// reach it can do the same.
func List(ctx context.Context, address, token string) ([]Tool, error) {
	s := &session{address: address, token: token}
	var hello struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := s.call(ctx, 1, "initialize", map[string]any{"protocolVersion": protocol, "capabilities": map[string]any{},
		"clientInfo": map[string]string{"name": "artexxetra-inventory", "version": "1"}}, &hello); err != nil {
		return nil, err
	}
	if hello.ProtocolVersion == "" {
		return nil, errors.New("not an MCP server")
	}
	if err := s.call(ctx, 0, "notifications/initialized", nil, nil); err != nil {
		return nil, err
	}
	var tools []Tool
	cursor := ""
	for page := range maxPages {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		var got struct {
			Tools      []Tool `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := s.call(ctx, page+2, "tools/list", params, &got); err != nil {
			return nil, err
		}
		tools = append(tools, got.Tools...)
		if len(tools) > maxTools {
			break
		}
		if cursor = got.NextCursor; cursor == "" {
			return tools, nil
		}
	}
	return nil, errors.New("more tools than can be listed")
}

// Ports and paths that MCP servers are commonly found on.
var (
	ports = []string{"80", "443", "3000", "3001", "5000", "8000", "8001", "8080", "8931"}
	paths = []string{"/mcp", "/sse"}
)

// Candidate is an MCP endpoint found by looking.
type Candidate struct {
	Address string
	Old     bool // the older HTTP and SSE transport, whose tools are not listed
}

// Find looks for MCP servers on one private address of yours.
func Find(ctx context.Context, host string) ([]Candidate, error) {
	a, err := netip.ParseAddr(host)
	if err != nil || !(a.IsPrivate() || a.IsLoopback()) {
		return nil, errors.New("give one private address of yours, such as 10.0.0.5")
	}
	var found []Candidate
	for _, port := range ports {
		for _, path := range paths {
			scheme := "http"
			if port == "443" {
				scheme = "https"
			}
			if a.Is6() {
				host = "[" + a.String() + "]"
			}
			address := scheme + "://" + host + ":" + port + path
			short, cancel := context.WithTimeout(ctx, 3*time.Second)
			if path == "/sse" {
				if eventStream(short, address) {
					found = append(found, Candidate{Address: address, Old: true})
				}
			} else if _, err := List(short, address, ""); err == nil || errors.Is(err, ErrSignIn) && asksAsMCP(short, address) {
				found = append(found, Candidate{Address: address})
			}
			cancel()
		}
		if ctx.Err() != nil {
			return found, ctx.Err()
		}
	}
	return found, nil
}

// asksAsMCP tells an MCP server's refusal from any other: it says how to sign in.
func asksAsMCP(ctx context.Context, address string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader("{}"))
	if err != nil {
		return false
	}
	res, err := client.Do(req)
	if err != nil {
		return false
	}
	res.Body.Close()
	return res.StatusCode == http.StatusUnauthorized && strings.Contains(res.Header.Get("WWW-Authenticate"), "Bearer")
}

// eventStream recognises the older transport, which opens by naming where to post.
func eventStream(ctx context.Context, address string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Accept", "text/event-stream")
	res, err := client.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		return false
	}
	lines := bufio.NewScanner(io.LimitReader(res.Body, 4096))
	for lines.Scan() {
		if strings.TrimSpace(strings.TrimPrefix(lines.Text(), "event:")) == "endpoint" {
			return true
		}
	}
	return false
}
