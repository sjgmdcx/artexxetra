package detect

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/applog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Attacks on an application with a model behind it, or on an MCP server. What a
// model was told and did is only in the application's own log. The addresses
// come from the web log. The limits come from reasoning, not from a lab run.
const (
	aiInjection = "ai-prompt-injection"
	aiExfil     = "ai-reply-exfil"
	aiArguments = "ai-tool-arguments"
	aiRefused   = "ai-tools-refused"
	aiProbing   = "ai-probing"
)

// The usual names of model and MCP addresses, as whole parts of a path.
var aiAddress = regexp.MustCompile(`(?i)(?:^|/)(?:mcp|sse|v1/(?:chat/completions|completions|messages|models|embeddings|responses)|api/(?:chat|generate|tags|command|python/execute)|rag|embeddings)/?$`)

func soughtAI(e store.Record) bool { return refused(e.Status) && aiAddress.MatchString(e.Path) }

func aiRules() []Rule {
	app := string(event.KindApp)
	flagged := func(id, name, severity, technique, flag, next string, window, threshold int) Rule {
		return Rule{ID: id, Name: name, Kind: KindCount, Enabled: true, Severity: severity, Technique: technique, Next: next,
			Match: Match{Log: app, Flag: flag}, Per: "source", Count: "events", Window: window, Threshold: threshold}
	}
	return []Rule{
		flagged(aiInjection, "Attempts to take over an AI model", "medium", "T1190", applog.Injection,
			"Read what the model did next, above all any tool it called.", 600, 3),
		flagged("ai-hidden-text", "Hidden text sent to an AI model", "medium", "T1190", applog.Hidden,
			"Find the document or message it came from, and see what the model did with it.", 600, 1),
		flagged(aiExfil, "AI reply that sends data out", "high", "T1567", applog.Exfil,
			"Stop replies loading outside images, then find the text that made the model write this.", 600, 1),
		flagged(aiArguments, "AI tool call reaching where it should not", "high", "T1190", applog.Arguments,
			"Check what the tool returned, and limit what it can reach.", 600, 1),
		{ID: aiRefused, Name: "Refused AI tools", Kind: KindCount, Enabled: true, Severity: "medium", Technique: "T1190",
			Next:  "Check why this account tried tools it may not use, and what it was told.",
			Match: Match{Log: app, Action: "tool", Result: event.Denied}, Per: "account", Count: "paths", Window: 600, Threshold: 3},
		{ID: aiProbing, Name: "Looking for AI and MCP addresses", Kind: aiProbing, Enabled: true, Severity: "low", Technique: "T1595.002",
			Next:  "Check that model and MCP addresses ask for a sign-in.",
			Match: Match{Log: "web"}, Per: "source", Count: "paths", Window: 600, Threshold: 3},
	}
}

func init() {
	kinds[aiProbing] = kind{
		relevant: soughtAI,
		counted:  "AI addresses that were refused",
		episodes: func(r Rule, events []store.Record) ([]episode, int) {
			return slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(_ int, e store.Record) []any {
				if soughtAI(e) {
					return []any{strings.ToLower(strings.TrimRight(e.Path, "/"))}
				}
				return nil
			})
		},
	}

	// People using an assistant: ordinary prompts and tools that are allowed,
	// with now and then one that is not.
	normal := func(p *practiceSet) {
		for v := range 8 {
			source, user := fmt.Sprintf("198.51.100.%d", v+1), fmt.Sprintf("member%d", v)
			for i := range 5 {
				p.app(false, time.Duration(v*30+i*40)*time.Second, source, user, "prompt", "", "success")
				p.app(false, time.Duration(v*30+i*40+5)*time.Second, source, user, "tool", "", "success")
				p.events[len(p.events)-1].Path = "search_documents"
			}
			p.app(false, time.Duration(v)*time.Minute, source, user, "tool", "", "denied")
			p.events[len(p.events)-1].Path = "export_all"
			p.web(false, time.Duration(v)*time.Minute, source, "POST", "/api/chat", "", 200)
			p.web(false, time.Duration(v)*time.Minute, source, "GET", "/v1/models", "", 401)
		}
	}
	flags := map[string]string{aiInjection: applog.Injection, "ai-hidden-text": applog.Hidden, aiExfil: applog.Exfil, aiArguments: applog.Arguments}
	for id, flag := range flags {
		practices[id] = func(p *practiceSet) {
			for i := range 5 {
				p.app(true, time.Duration(i)*20*time.Second, "203.0.113.70", "mallory", "prompt", "", "success")
				p.events[len(p.events)-1].Flag = flag
			}
			normal(p)
		}
	}
	practices[aiRefused] = func(p *practiceSet) {
		for i, tool := range []string{"delete_user", "read_secrets", "send_email", "run_shell", "change_role"} {
			p.app(true, time.Duration(i)*20*time.Second, "203.0.113.71", "mallory", "tool", "", "denied")
			p.events[len(p.events)-1].Path = tool
		}
		normal(p)
	}
	practices[aiProbing] = func(p *practiceSet) {
		for i, path := range []string{"/mcp", "/sse", "/v1/chat/completions", "/api/generate", "/v1/models"} {
			p.web(true, time.Duration(i)*time.Second, "203.0.113.72", "GET", path, "", 404)
		}
		normal(p)
	}
}
