// Package gate decides whether a tool call by one of your own agents goes
// ahead. A gateway in front of the agents' tool servers, such as agentgateway,
// sends each request here before passing it on, as an external authorisation
// check: an answer of 200 lets it through, and anything else refuses it.
package gate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/applog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/mask"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// What to do with a call.
const (
	Allow = "allow"
	Hold  = "hold" // until a person approves this exact call
	Deny  = "deny"
)

// Held is the reason recorded on a call that waits for a person.
const Held = "held for approval"

const (
	maxBody = 1 << 20
	// How long an approval may wait to be used.
	approvedFor = 10 * time.Minute
)

// Policy says what agents may call. The first entry whose name matches decides.
type Policy struct {
	Default string  `json:"default"`
	Tools   []Entry `json:"tools"`
}

// Entry is one rule of a policy. Name may use * for any run of characters.
type Entry struct {
	Name   string `json:"name"`
	Action string `json:"action"`
}

// Load reads a policy file.
func Load(file string) (Policy, error) {
	var p Policy
	data, err := os.ReadFile(file)
	if err != nil {
		return p, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, fmt.Errorf("%s: %w", file, err)
	}
	// A misspelt action must not quietly allow.
	known := []string{Allow, Hold, Deny}
	if !slices.Contains(known, p.Default) {
		return p, fmt.Errorf("%s: default must be allow, hold or deny", file)
	}
	for _, e := range p.Tools {
		if _, err := path.Match(e.Name, ""); err != nil || e.Name == "" || !slices.Contains(known, e.Action) {
			return p, fmt.Errorf("%s: each tool needs a name and an action of allow, hold or deny", file)
		}
	}
	return p, nil
}

func (p Policy) action(tool string) string {
	for _, e := range p.Tools {
		// A slash would stop * from matching.
		if ok, _ := path.Match(e.Name, strings.ReplaceAll(tool, "/", "_")); ok {
			return e.Action
		}
	}
	return p.Default
}

// Gate answers the gateway.
type Gate struct {
	Store  *store.Store
	Policy Policy
}

// call is one tool call in a request.
type call struct {
	tool      string
	arguments any
}

// read returns the tool calls in a request body. Anything that two programs
// could read differently is refused, or a call could hide from the check and
// still be made.
func read(body []byte) ([]call, error) {
	if err := unambiguous(body); err != nil {
		return nil, err
	}
	var messages []map[string]json.RawMessage
	if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(body, &messages); err != nil {
			return nil, err
		}
	} else {
		var one map[string]json.RawMessage
		if err := json.Unmarshal(body, &one); err != nil {
			return nil, err
		}
		messages = []map[string]json.RawMessage{one}
	}
	var calls []call
	for _, m := range messages {
		var method string
		if raw, ok := m["method"]; ok {
			if err := json.Unmarshal(raw, &method); err != nil {
				return nil, err
			}
		}
		if method != "tools/call" {
			continue
		}
		var params map[string]json.RawMessage
		var c call
		if err := json.Unmarshal(m["params"], &params); err != nil {
			return nil, errors.New("a tool call with no parameters")
		}
		if err := json.Unmarshal(params["name"], &c.tool); err != nil || c.tool == "" || len(c.tool) > 200 {
			return nil, errors.New("a tool call with no tool name")
		}
		if raw, ok := params["arguments"]; ok {
			if err := json.Unmarshal(raw, &c.arguments); err != nil {
				return nil, err
			}
		}
		calls = append(calls, c)
	}
	return calls, nil
}

// unambiguous refuses a body that is not one JSON value, or has an object that
// names a key twice, in any mix of capitals.
func unambiguous(body []byte) error {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var walk func(depth int) error
	walk = func(depth int) error {
		if depth > 100 {
			return errors.New("nested too deeply")
		}
		token, err := d.Token()
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				key, err := d.Token()
				if err != nil {
					return err
				}
				name := strings.ToLower(fmt.Sprint(key))
				if seen[name] {
					return fmt.Errorf("the key %+q is given twice", key)
				}
				seen[name] = true
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			_, err = d.Token()
		case json.Delim('['):
			for d.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			_, err = d.Token()
		}
		return err
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("more than one JSON value")
	}
	return nil
}

// strings in the arguments, as the tool will receive them.
func values(v any, out *[]string) {
	switch v := v.(type) {
	case string:
		*out = append(*out, v)
	case []any:
		for _, x := range v {
			values(x, out)
		}
	case map[string]any:
		for _, x := range v {
			values(x, out)
		}
	}
}

type verdict struct {
	call
	action, reason, note string
}

func (g Gate) judge(c call) verdict {
	v := verdict{call: c, action: g.Policy.action(c.tool), reason: "the policy"}
	var texts []string
	values(c.arguments, &texts)
	for _, text := range texts {
		if found := applog.ReachesOut(text); found != "" {
			v.action, v.reason, v.note = Deny, "an argument reaches where it should not", found
			break
		}
	}
	return v
}

func (g Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Opening or closing a session carries no call.
	if r.Method == http.MethodGet || r.Method == http.MethodDelete || r.Method == http.MethodOptions {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	var calls []call
	if err == nil {
		calls, err = read(body)
	}
	if err != nil {
		// What can't be read can't be checked.
		slog.Warn("the gate refused a request it could not read", "error", err)
		refuse(w, "ARTEXXETRA could not read this request, so it was refused")
		return
	}
	agent := agentAddress(r)
	var events []event.Event
	refusal := ""
	for _, c := range calls {
		v := g.judge(c)
		arguments, _ := json.Marshal(v.arguments)
		result, reason := event.Success, v.reason
		switch v.action {
		case Hold:
			sum := sha256.Sum256([]byte(agent.String() + "\x00" + v.tool + "\x00" + string(arguments)))
			id, approved, err := g.Store.HoldCall(r.Context(), hex.EncodeToString(sum[:]), agent.String(), v.tool, shown(v.arguments), approvedFor)
			if err != nil {
				slog.Error("could not hold a call", "error", err)
				refuse(w, "ARTEXXETRA could not check this call, so it was refused")
				return
			}
			if approved {
				reason = fmt.Sprintf("approved by a person (request %d)", id)
				break
			}
			result, reason = event.Denied, Held
			refusal = fmt.Sprintf("This call waits for a person's approval (request %d). Try the same call again once approved.", id)
		case Deny:
			result = event.Denied
			refusal = "ARTEXXETRA refused this call: " + v.reason
		}
		app := &event.App{Action: "tool-call", Object: v.tool, Result: result, Reason: reason}
		if v.note != "" {
			app.Flag, app.Note = applog.Arguments, mask.Text(v.note)
		}
		events = append(events, event.Event{Time: time.Now().UTC(), Kind: event.KindApp, Source: agent,
			Host: "agent gate", User: agentName(r), App: app})
	}
	if len(events) > 0 {
		if err := g.Store.Receive(r.Context(), events, "agent gate", "agent gate", 0); err != nil {
			slog.Error("could not record tool calls", "error", err)
			// A call that can't be recorded does not go ahead.
			refuse(w, "ARTEXXETRA could not record this call, so it was refused")
			return
		}
	}
	if refusal != "" {
		refuse(w, refusal)
	}
}

// shown is the arguments as a person is asked to approve them, with secrets
// masked.
func shown(arguments any) string {
	var hide func(any) any
	hide = func(v any) any {
		switch v := v.(type) {
		case string:
			return mask.Text(v)
		case []any:
			for i := range v {
				v[i] = hide(v[i])
			}
		case map[string]any:
			for k := range v {
				v[k] = hide(v[k])
			}
		}
		return v
	}
	var copied any
	data, _ := json.Marshal(arguments)
	_ = json.Unmarshal(data, &copied)
	out, _ := json.Marshal(hide(copied))
	return string(out)
}

// agentAddress is the caller, as the gateway reports it.
func agentAddress(r *http.Request) netip.Addr {
	if a, err := netip.ParseAddr(r.Header.Get("X-Agent-Address")); err == nil {
		return a.Unmap()
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	a, _ := netip.ParseAddr(host)
	return a.Unmap()
}

func agentName(r *http.Request) string {
	name := []rune(r.Header.Get("X-Agent-Name"))
	return string(name[:min(len(name), 100)])
}

func refuse(w http.ResponseWriter, why string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": why})
}

// Local reports whether an address is this machine only. The gate asks for no
// credentials, so it must not be reachable from others.
func Local(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}
