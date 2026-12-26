package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/mcpinv"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// scanMCP lists the tools of your MCP servers and records what is wrong. The
// running service raises the alerts.
func scanMCP(args []string) error {
	flags := flag.NewFlagSet("scan-mcp", flag.ContinueOnError)
	data := flags.String("data", "data", "directory for collected data")
	spector := flags.String("skillspector", "", "path of NVIDIA SkillSpector, to check descriptions with it too (optional)")
	var servers, hosts []string
	flags.Func("server", "address of an MCP endpoint of yours, such as http://10.0.0.5:8000/mcp. Repeat it for more", func(value string) error {
		address, err := mcpinv.Server(value)
		servers = append(servers, address)
		return err
	})
	flags.Func("find", "a private address of yours to look for MCP servers on. Repeat it for more", func(value string) error {
		hosts = append(hosts, value)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if len(servers) == 0 && len(hosts) == 0 {
		return errors.New("name your servers with -server, or addresses to search with -find")
	}
	// A token is for one server, so that it is never sent to another.
	token := os.Getenv("ARTEXXETRA_MCP_TOKEN")
	if token != "" && (len(servers) != 1 || len(hosts) != 0) {
		return errors.New("ARTEXXETRA_MCP_TOKEN is sent only when you name exactly one -server")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	db, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer db.Close()

	old := map[string]bool{}
	for _, host := range hosts {
		found, err := mcpinv.Find(ctx, host)
		if err != nil {
			return err
		}
		fmt.Printf("Found %d MCP endpoints on %s.\n", len(found), host)
		for _, c := range found {
			old[c.Address] = c.Old
			if !slices.Contains(servers, c.Address) {
				servers = append(servers, c.Address)
			}
		}
	}
	failed := 0
	for _, server := range servers {
		if old[server] {
			fmt.Printf("%s uses the older SSE transport. Its tools are not listed, so check by hand that it asks for a sign-in.\n", server)
			continue
		}
		if err := inventory(ctx, db, server, token, *spector); err != nil {
			fmt.Printf("%s: %v\n", server, err)
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d servers could not be checked", failed, len(servers))
	}
	return nil
}

func inventory(ctx context.Context, db *store.Store, server, token, spector string) error {
	now := time.Now()
	finding := func(rule, key, detail string) error {
		return db.AddMCPFinding(ctx, store.MCPFinding{Rule: rule, Server: server, Detail: detail, At: now}, key)
	}
	// Always try without signing in first, which is what a stranger would do.
	tools, err := mcpinv.List(ctx, server, "")
	switch {
	case err == nil:
		fmt.Printf("%s answers without a sign-in and offers %d tools.\n", server, len(tools))
		if err := finding(detect.MCPExposed, "open", fmt.Sprintf("%s lists %d tools to anyone", server, len(tools))); err != nil {
			return err
		}
	case errors.Is(err, mcpinv.ErrSignIn):
		if err := db.ClearMCPFinding(ctx, detect.MCPExposed, server); err != nil {
			return err
		}
		if token == "" {
			fmt.Printf("%s asks for a sign-in. Its tools were not listed.\n", server)
			return nil
		}
		if tools, err = mcpinv.List(ctx, server, token); err != nil {
			return err
		}
		fmt.Printf("%s asks for a sign-in and offers %d tools.\n", server, len(tools))
	default:
		return err
	}

	prints := map[string]string{}
	for _, t := range tools {
		prints[t.Name] = mcpinv.Fingerprint(t)
	}
	for _, t := range tools {
		wrong := mcpinv.Judge(t)
		if spector != "" {
			more, err := mcpinv.SkillSpector(ctx, spector, t)
			if err != nil {
				return err
			}
			if len(more) > 0 {
				wrong = append(wrong, "SkillSpector "+strings.Join(more, ", "))
			}
		}
		if len(wrong) == 0 {
			continue
		}
		// Names come from the server, so they are quoted.
		detail := fmt.Sprintf("tool %+q: %s", t.Name, strings.Join(wrong, "; "))
		fmt.Println("  POISONED", detail)
		if err := finding(detect.MCPPoisoned, t.Name+" "+prints[t.Name], detail); err != nil {
			return err
		}
	}
	added, changed, err := db.SawTools(ctx, server, prints)
	if err != nil {
		return err
	}
	for _, c := range []struct {
		word  string
		names []string
	}{{"new", added}, {"changed", changed}} {
		slices.Sort(c.names)
		for _, name := range c.names {
			detail := fmt.Sprintf("tool %+q is %s", name, c.word)
			fmt.Println("  CHANGE", detail)
			if err := finding(detect.MCPChanged, name+" "+prints[name], detail); err != nil {
				return err
			}
		}
	}
	return nil
}
