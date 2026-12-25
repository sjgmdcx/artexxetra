package detect

import (
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/applog"
)

// All traffic here is constructed.

func TestAIAttacksAreDetected(t *testing.T) {
	var tr traffic
	text := func(at time.Duration, flag string) {
		tr.signIn(at, "192.0.2.1", "mallory", "success")
		a := tr.events[len(tr.events)-1].App
		a.Action, a.Flag = "prompt", flag
	}
	for i := range 3 {
		text(time.Duration(i)*time.Second, applog.Injection)
	}
	text(time.Minute, applog.Exfil)
	text(time.Minute, applog.Arguments)
	for i, tool := range []string{"delete_user", "read_secrets", "run_shell"} {
		tr.signIn(2*time.Minute+time.Duration(i)*time.Second, "192.0.2.1", "mallory", "denied")
		a := tr.events[len(tr.events)-1].App
		a.Action, a.Path = "tool", tool
	}
	for i, path := range []string{"/mcp", "/v1/chat/completions", "/api/chat"} {
		tr.request(3*time.Minute+time.Duration(i)*time.Second, "192.0.2.1", "GET", path, "", 404)
	}
	found := map[string]int{}
	for _, d := range tr.detections(t) {
		found[d.Rule]++
	}
	for _, rule := range []string{aiInjection, aiExfil, aiArguments, aiRefused, aiProbing} {
		if found[rule] != 1 {
			t.Errorf("%s: %d detections", rule, found[rule])
		}
	}
	if found["ai-hidden-text"] != 0 {
		t.Error("hidden text was not sent")
	}
}

func TestOrdinaryAIUseStaysQuiet(t *testing.T) {
	var tr traffic
	for i := range 200 {
		at := time.Duration(i) * 3 * time.Second
		tr.signIn(at, "192.0.2.1", "sam", "success")
		tr.events[len(tr.events)-1].App.Action = "prompt"
		tr.request(at, "192.0.2.1", "POST", "/api/chat", "", 200)
		tr.request(at, "192.0.2.1", "GET", "/mcp", "", 401) // one address that asks for a sign-in
	}
	if got := tr.detections(t); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

func TestToolServerAddressesCountAsProbing(t *testing.T) {
	for _, path := range []string{"/api/command", "/api/python/execute"} {
		if !aiAddress.MatchString(path) {
			t.Error("not noticed:", path)
		}
	}
	for _, path := range []string{"/api/commands", "/shop/command"} {
		if aiAddress.MatchString(path) {
			t.Error("noticed:", path)
		}
	}
}
