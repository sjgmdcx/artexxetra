// Command artexxetra-collect reads this machine's audit log and passes what
// programs did to ARTEXXETRA. It runs as root, so it does as little as it can:
// it reads the log, and sends or writes lines. It takes no orders from the server.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/agents"
	"github.com/sjgmdcx/artexxetra/defensive/internal/audit"
)

const pollEvery = time.Second

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("the collector stopped", "error", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("artexxetra-collect", flag.ContinueOnError)
	log := flags.String("audit-log", "/var/log/audit/audit.log", "the audit log to read")
	state := flags.String("state", "/var/lib/artexxetra-collect/position", "file that remembers how far was read")
	server := flags.String("server", "", "intake address of the service, such as https://artexxetra.internal:8443")
	tokenFile := flags.String("token-file", "", "file holding this machine's sender token")
	ca := flags.String("ca", "", "certificate to trust for -server, such as intake.crt")
	out := flags.String("out", "", "file to write lines to instead, when the service runs on this machine")
	printRules := flags.Bool("print-rules", false, "print the audit rules to load, then exit")
	findAgents := flags.Bool("find-agents", false, "look over this machine for AI attack tools, say what was found, then exit")
	var webRoots []string
	flags.Func("web-root", "with -print-rules, a directory your web server serves. Repeat it for more", func(value string) error {
		webRoots = append(webRoots, value)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *findAgents {
		report(os.Stdout, "/")
		return nil
	}
	if *printRules {
		rules, err := audit.Rules(webRoots, audit.Watched("/"))
		if err != nil {
			return err
		}
		fmt.Print(rules)
		return nil
	}
	var to destination
	switch {
	case (*server == "") == (*out == ""):
		return errors.New("give either -server or -out")
	case *out != "":
		to = fileOut(*out)
	default:
		var err error
		if to, err = newSender(*server, *tokenFile, *ca); err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	assembler := &audit.Assembler{Self: os.Getpid(), Parent: programOf, Account: accounts()}
	t, err := newTail(*log, *state, assembler, to)
	if err != nil {
		return err
	}
	slog.Info("collecting", "audit log", *log)
	var last string
	for {
		problem := ""
		if err := t.poll(ctx); err != nil && ctx.Err() == nil {
			problem = err.Error()
		}
		if problem != "" && problem != last {
			slog.Warn("could not collect, trying again", "error", problem)
		}
		last = problem
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(pollEvery):
		}
	}
}

// report says what a look over the machine found. It changes nothing.
func report(w io.Writer, root string) {
	finds, partial := agents.Scan(root)
	for _, f := range finds {
		fmt.Fprintf(w, "%-6s  %s (%q)\n", f.Sure, f.What, f.Where)
	}
	if len(finds) == 0 {
		fmt.Fprintln(w, "No sign of ARTEX, HexStrike or Decepticon with their usual names, ports and files.")
	}
	if partial {
		fmt.Fprintln(w, "Some processes could not be read. Run it as root to see them all.")
	}
}

// programOf returns the program a running process has.
func programOf(pid int) string {
	program, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(program, " (deleted)")
}

// accounts returns a lookup of user names that remembers its answers.
func accounts() func(string) string {
	names := map[string]string{}
	return func(uid string) string {
		if name, ok := names[uid]; ok {
			return name
		}
		name := uid
		if u, err := user.LookupId(uid); err == nil {
			name = u.Username
		}
		if len(names) < 1000 {
			names[uid] = name
		}
		return name
	}
}

func newSender(server, tokenFile, ca string) (*sender, error) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("-server must look like https://artexxetra.internal:8443")
	}
	if tokenFile == "" {
		return nil, errors.New("-server needs -token-file")
	}
	info, err := os.Stat(tokenFile)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by others. Run: chmod 600 %s", tokenFile, tokenFile)
	}
	token, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, err
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("no certificate in " + ca)
		}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = config
	return &sender{
		url:   strings.TrimSuffix(server, "/") + "/intake/host",
		token: strings.TrimSpace(string(token)),
		client: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
			// The token goes to the address given and nowhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}
