package detect

import (
	"context"
	"net/url"
	"slices"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// What scan-mcp saw on your tool servers. It looks, and these rules turn what it
// saw into alerts.
const (
	MCPExposed  = "mcp-exposed"
	MCPChanged  = "mcp-changed"
	MCPPoisoned = "mcp-poisoned"
)

func mcpRules() []Rule {
	rule := func(id, name, severity, next string) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: severity, Next: next,
			Per: "source", Count: "events", Window: 3600, Threshold: 1}
	}
	return []Rule{
		rule(MCPExposed, "Tool server answers without a sign-in", "high",
			"Anyone who can reach it can use its tools. Require a sign-in, or limit who can reach it."),
		rule(MCPChanged, "Tool server changed what it offers", "medium",
			"Check the change was yours. A description can be altered after it was approved, to steer your agents."),
		rule(MCPPoisoned, "Tool description carries hidden orders", "critical",
			"Disconnect agents from this server, read the description, and find who changed it."),
	}
}

func init() {
	for _, id := range []string{MCPExposed, MCPChanged, MCPPoisoned} {
		kinds[id] = kind{}
		queryRules[id] = checkMCP
	}
}

func checkMCP(ctx context.Context, s *store.Store, r Rule) error {
	after, err := s.RuleProgress(ctx, r.ID)
	if err != nil {
		return err
	}
	found, err := s.MCPFindings(ctx, r.ID, after)
	if err != nil {
		return err
	}
	for _, f := range found {
		after = f.ID
		host := f.Server
		if u, err := url.Parse(f.Server); err == nil && u.Host != "" {
			host = u.Host
		}
		if r.allowed(host) || r.allowed(f.Server) {
			continue
		}
		d := store.Detection{Rule: r.ID, Source: "tool server " + host, Host: host, First: f.At, Last: f.At, Triggered: f.At}
		d.Requests, d.Found, d.FoundAs, d.Counted = 1, []string{f.Detail}, "Seen", "things seen on the server"
		d.Examples = []string{}
		known, err := s.Overlapping(ctx, d)
		if err != nil {
			return err
		}
		for _, old := range known {
			d.First, d.Triggered = earliest(d.First, old.First), earliest(d.Triggered, old.Triggered)
			d.Last = latest(d.Last, old.Last)
			d.Requests += old.Requests
			for _, text := range old.Found {
				if len(d.Found) < maxSamples && !slices.Contains(d.Found, text) {
					d.Found = append(d.Found, text)
				}
			}
		}
		d.Count = len(d.Found)
		if err := s.SaveDetection(ctx, d, known); err != nil {
			return err
		}
	}
	if len(found) == 0 {
		return nil
	}
	return s.SetRuleProgress(ctx, r.ID, after)
}
