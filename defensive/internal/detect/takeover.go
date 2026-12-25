package detect

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A break-in is proved when the web server runs a command (ATT&CK T1059.004) or
// leaves itself a file it can run later (T1505.003). Deployments and
// maintenance are done by other programs, so they pass.
const (
	serverShell = "server-shell"
	serverWrote = "server-wrote-script"
)

var (
	// Programs that serve the web and little else.
	webServers = regexp.MustCompile(`^(nginx|apache2?|httpd|lighttpd|caddy|php-(fpm|cgi)[0-9.]*|gunicorn|uwsgi|uvicorn|puma|unicorn|w3wp\.exe|tomcat[0-9]*)$`)
	// Programs that serve the web, and also run deployment and other tools. They
	// count only with a web request at about the same time.
	runtimes = regexp.MustCompile(`^(php[0-9.]*|node|java|python[0-9.]*|ruby[0-9.]*|dotnet)$`)

	shells   = []string{"sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "busybox", "cmd.exe", "powershell.exe", "pwsh"}
	lookedAt = []string{"id", "whoami", "uname", "curl", "wget", "nc", "ncat", "socat"}
	// Files a web server or its runtime would run.
	runnable = []string{".php", ".phtml", ".phar", ".php5", ".jsp", ".jspx", ".war", ".asp", ".aspx", ".ashx", ".cgi", ".pl", ".py", ".rb", ".sh", ".so"}
)

// programName is the last part of a program's path, on any system.
func programName(program string) string {
	return strings.ToLower(path.Base(strings.ReplaceAll(program, `\`, "/")))
}

func servesWeb(program string) bool {
	name := programName(program)
	return webServers.MatchString(name) || runtimes.MatchString(name)
}

func takeoverRules() []Rule {
	host := Match{Log: string(event.KindHost)}
	return []Rule{
		{ID: serverShell, Name: "Web server started a shell", Kind: serverShell, Enabled: true, Severity: "critical", Technique: "T1059.004",
			Next:  "Treat the machine as taken: cut it off, keep its logs, and find the request that did it.",
			Match: host, Per: "host", Count: "events", Window: 30, Threshold: 1},
		{ID: serverWrote, Name: "Web server wrote a file it can run", Kind: serverWrote, Enabled: true, Severity: "high", Technique: "T1505.003",
			Next:  "Look at the file before it is used. If you did not put it there, remove it and find the request that wrote it.",
			Match: host, Per: "host", Count: "events", Window: 30, Threshold: 1},
	}
}

func init() {
	hostRules[serverShell] = hostRule{
		counted: "programs a web server should not start",
		alone:   func(e store.HostEvent) bool { return webServers.MatchString(programName(e.Parent)) },
		match: func(_ context.Context, _ *store.Store, r Rule, e store.HostEvent) (string, bool, error) {
			child := programName(e.Program)
			if e.Type != event.Process || !servesWeb(e.Parent) || !slices.Contains(shells, child) && !slices.Contains(lookedAt, child) ||
				r.allowed(e.Program, e.Parent, e.Command) {
				return "", false, nil
			}
			return fmt.Sprintf("%s started %s: %s", e.Parent, e.Program, e.Command), true, nil
		},
	}
	hostRules[serverWrote] = hostRule{
		counted: "runnable files written",
		alone:   func(e store.HostEvent) bool { return webServers.MatchString(programName(e.Program)) },
		match: func(_ context.Context, _ *store.Store, r Rule, e store.HostEvent) (string, bool, error) {
			if e.Type != event.File || !servesWeb(e.Program) || !slices.Contains(runnable, strings.ToLower(path.Ext(e.Path))) ||
				r.allowed(e.Program, e.Path) {
				return "", false, nil
			}
			return fmt.Sprintf("%s wrote %s", e.Program, e.Path), true, nil
		},
	}
	kinds[serverShell], kinds[serverWrote] = kind{}, kind{}
}
