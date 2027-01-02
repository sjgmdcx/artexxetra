// Command artexxetra serves the ARTEXXETRA API and console.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/adlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/applog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
	"github.com/sjgmdcx/artexxetra/defensive/internal/cloudlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/dblog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/devicelog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/dnslog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/entralog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/gate"
	"github.com/sjgmdcx/artexxetra/defensive/internal/hostlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/httpapi"
	"github.com/sjgmdcx/artexxetra/defensive/internal/intake"
	"github.com/sjgmdcx/artexxetra/defensive/internal/intel"
	"github.com/sjgmdcx/artexxetra/defensive/internal/netlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/notify"
	"github.com/sjgmdcx/artexxetra/defensive/internal/respond"
	"github.com/sjgmdcx/artexxetra/defensive/internal/runner"
	"github.com/sjgmdcx/artexxetra/defensive/internal/sensorlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/sshlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
	"github.com/sjgmdcx/artexxetra/defensive/internal/triage"
	"github.com/sjgmdcx/artexxetra/defensive/internal/weblog"
)

// artexRelease is the approved ARTEX release, set by scripts/build.sh.
var artexRelease = "unknown"

func main() {
	do := serve
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "import-run":
			do = func() error { return importRun(os.Args[2:]) }
		case "add-sender", "remove-sender":
			do = func() error { return sender(os.Args[1], os.Args[2:]) }
		case "watch-exposure":
			do = func() error { return watchExposure(os.Args[2:]) }
		case "patches":
			do = func() error { return patches(os.Args[2:]) }
		case "import-retests":
			do = func() error { return importRetests(os.Args[2:]) }
		case "add-blocker", "remove-blocker", "blockers":
			do = func() error { return blocker(os.Args[1], os.Args[2:]) }
		case "scorecard":
			do = func() error { return score(os.Args[2:]) }
		case "scan-mcp":
			do = func() error { return scanMCP(os.Args[2:]) }
		case "known-good":
			do = func() error { return knownGood(os.Args[2:]) }
		case "trail":
			do = func() error { return trail(os.Args[2:]) }
		case "test-notify":
			do = func() error { return testNotify(os.Args[2:]) }
		case "hunt":
			do = func() error { return runHunt(os.Args[2:]) }
		case "read-report":
			do = func() error { return readReport(os.Args[2:]) }
		case "import-intel":
			do = func() error { return importIntel(os.Args[2:]) }
		case "import-sigma":
			do = func() error { return importSigma(os.Args[2:]) }
		case "make-decoy":
			do = makeDecoy
		case "machine-token":
			do = func() error { return machineToken(os.Args[2:]) }
		}
	}
	if err := do(); err != nil {
		slog.Error("artexxetra stopped", "error", err)
		os.Exit(1)
	}
}

func serve() error {
	// Without -oidc-issuer there is no sign-in, so the default address is reachable from this machine only.
	addr := flag.String("addr", "127.0.0.1:8080", "address to listen on")
	oidcIssuer := flag.String("oidc-issuer", "", "sign-in provider's issuer, such as https://accounts.google.com (turns sign-in on)")
	oidcClient := flag.String("oidc-client-id", "", "client ID registered with the sign-in provider")
	oidcRedirect := flag.String("oidc-redirect-url", "", "this service's /auth/callback address as the provider sees it, such as https://console.example/auth/callback")
	firstAdmin := flag.String("first-admin", "", "email address made administrator the first time it signs in, while nobody is one")
	requireFactor := flag.Bool("require-second-factor", false, "everyone must add a passkey or authenticator app before using the console")
	var hostNames []string
	flag.Func("host-name", "a name this service may be reached by, besides localhost. Repeat it for more", func(value string) error {
		if value == "" || strings.ContainsAny(value, " /") {
			return errors.New("must be a host name such as console.example")
		}
		hostNames = append(hostNames, value)
		return nil
	})
	console := flag.String("console", "dist", "directory of the built console")
	artexURL := flag.String("artex-url", os.Getenv("ARTEXXETRA_ARTEX_URL"), "address of the separate ARTEX service (optional)")
	data := flag.String("data", "data", "directory for collected data")
	keep := flag.Duration("keep", 30*24*time.Hour, "how long to keep events")
	logs := map[string]collected{} // by file
	logFlag(logs, "web-log", "web server access log to collect, as host=file. Repeat it for more logs", weblog.Parse)
	logFlag(logs, "app-log", "application or sign-in log in JSON lines, as host=file. Repeat it for more logs", applog.Parse)
	logFlag(logs, "host-log", "this machine's program activity in JSON lines, as machine=file. Repeat it for more logs", hostlog.Parse)
	logFlag(logs, "dns-log", "this machine's dnsmasq query log, as machine=file. Repeat it for more logs", dnslog.Parse)
	logFlag(logs, "ssh-log", "this machine's system log with SSH sign-ins, as machine=file. Repeat it for more logs", sshlog.Parse)
	logFlag(logs, "cloud-log", "AWS CloudTrail records in JSON lines, as account=file. Repeat it for more logs", cloudlog.Parse)
	logFlag(logs, "ad-log", "domain controller Security events in JSON lines, as domain=file. Repeat it for more logs", adlog.Parse)
	logFlag(logs, "m365-log", "Microsoft 365 sign-in and audit records in JSON lines, as tenant=file. Repeat it for more logs", entralog.Parse)
	logFlag(logs, "k8s-log", "Kubernetes audit log, as cluster=file. Repeat it for more logs", cloudlog.ParseKubernetes)
	logFlag(logs, "azure-log", "Azure Activity log records in JSON lines, as subscription=file. Repeat it for more logs", cloudlog.ParseAzure)
	logFlag(logs, "gcp-log", "Google Cloud audit log entries in JSON lines, as project=file. Repeat it for more logs", cloudlog.ParseGCP)
	logFlag(logs, "db-log", "PostgreSQL JSON log with pgAudit entries, as server=file. Repeat it for more logs", dblog.Parse)
	logFlag(logs, "device-log", "ADB commands sent to Android devices in JSON lines, as device=file. Repeat it for more logs", devicelog.Parse)
	flag.Func("net-log", "firewall or network flow log to collect. Repeat it for more logs", func(value string) error {
		file, err := filepath.Abs(value)
		logs[file] = collected{netlog.Network, netlog.Parse}
		return err
	})
	flag.Func("sensor-log", "Zeek or Suricata JSON log to collect. Repeat it for more logs", func(value string) error {
		file, err := filepath.Abs(value)
		logs[file] = collected{netlog.Network, sensorlog.Parse}
		return err
	})
	taxii := flag.String("taxii", "", "TAXII 2.1 collection to read threat indicators from every hour (optional)")
	gateAddr := flag.String("gate-addr", "", "address on this machine for an agent gateway to ask about tool calls, such as 127.0.0.1:8090 (optional)")
	gatePolicy := flag.String("gate-policy", "", "JSON file saying which tool calls -gate-addr allows, holds or refuses")
	sites := map[string][]string{} // by machine
	flag.Func("serves", "a site a machine serves, as machine=site. Repeat it for more", func(value string) error {
		machine, site, ok := strings.Cut(value, "=")
		if !ok || machine == "" || site == "" {
			return errors.New("must look like web1=shop.example")
		}
		sites[machine] = append(sites[machine], site)
		return nil
	})
	autoLimit := flag.Int("auto-limit", respond.DefaultLimit, "most blocks an hour made without a person")
	dryRun := flag.Duration("auto-dry-run", respond.DefaultDryRun, "how long a rule is tried before it may block by itself")
	var keepOpen []netip.Prefix
	flag.Func("never-block", "an address or network that must never be blocked, such as your office. Repeat it for more", func(value string) error {
		p, err := netip.ParsePrefix(value)
		if a, err2 := netip.ParseAddr(value); err2 == nil {
			p, err = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
		}
		if err != nil {
			return errors.New("must be an address or a network")
		}
		keepOpen = append(keepOpen, p.Masked())
		return nil
	})
	artexRuns := flag.Bool("artex-runs", false, "let the console start, stop and import ARTEX runs. Needs -artex-url and ARTEXXETRA_ARTEX_TOKEN. Starting runs needs the runs:start permission, so sign-in is needed on any other machine")
	intakeAddr := flag.String("intake-addr", "", "address to receive logs from other machines on, such as :8443 (optional)")
	intakeCert := flag.String("intake-cert", "", "TLS certificate file for -intake-addr")
	intakeKey := flag.String("intake-key", "", "TLS key file for -intake-addr")
	notifyFile := flag.String("notify", "", "file naming where new alerts are sent (optional)")
	triageModel := flag.String("triage-model", "", "model to ask for an opinion on an alert when a person asks, such as claude-opus-5-6. Needs ANTHROPIC_API_KEY (optional)")
	triageStronger := flag.String("triage-stronger-model", "", "model to ask when -triage-model is stuck, such as claude-opus-5-6 (optional)")
	flag.Parse()
	if *autoLimit < 1 || *dryRun < 0 {
		return errors.New("-auto-limit must be at least 1, and -auto-dry-run can't be negative")
	}
	if *intakeAddr != "" && (*intakeCert == "" || *intakeKey == "") {
		return errors.New("-intake-addr needs -intake-cert and -intake-key, so that logs are never sent in the clear")
	}
	if *triageStronger != "" && (*triageModel == "" || *triageModel == *triageStronger) {
		return errors.New("-triage-stronger-model needs a different model in -triage-model")
	}
	if *keep <= 0 {
		return errors.New("-keep must be more than zero")
	}

	db, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer db.Close()

	cfg := httpapi.Config{ARTEXRelease: artexRelease, Console: os.DirFS(*console), Store: db, NeverBlock: keepOpen, Sites: sites,
		AutoLimit: *autoLimit, DryRun: *dryRun, HostNames: hostNames}
	if *oidcIssuer != "" {
		discovery, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cfg.Auth, err = httpapi.NewAuth(discovery, httpapi.SignIn{Issuer: *oidcIssuer, ClientID: *oidcClient,
			ClientSecret: os.Getenv("ARTEXXETRA_OIDC_CLIENT_SECRET"), RedirectURL: *oidcRedirect, FirstAdmin: *firstAdmin, RequireFactor: *requireFactor})
		if err != nil {
			return err
		}
	} else if a, _ := netip.ParseAddrPort(*addr); !a.IsValid() || !a.Addr().IsLoopback() {
		return errors.New("without -oidc-issuer ARTEXXETRA has no sign-in, so -addr must be on this machine, such as 127.0.0.1:8080")
	}
	if *triageModel != "" {
		cfg.Triage = triage.New(db, *triageModel, *triageStronger, keepOpen)
	}
	if *artexURL != "" {
		client, err := artex.New(*artexURL)
		if err != nil {
			return err
		}
		cfg.ARTEX = client
	}
	if *artexRuns {
		// The access token is read only here. Without this flag the service never holds it.
		if cfg.ARTEX == nil {
			return errors.New("-artex-runs needs -artex-url")
		}
		if err := cfg.ARTEX.SetToken(os.Getenv("ARTEXXETRA_ARTEX_TOKEN")); err != nil {
			return fmt.Errorf("%w. Set ARTEXXETRA_ARTEX_TOKEN", err)
		}
		cfg.Runs = runner.New(cfg.ARTEX, db)
		// Starting and stopping runs need the runs:start and runs:stop permissions.
		// Without sign-in, the person at this machine holds all of them.
		if cfg.Auth == nil {
			slog.Warn("anyone at this machine can start ARTEX runs, because sign-in is off", "artex", cfg.ARTEX.URL())
		}
	}

	var policy gate.Policy
	if *gateAddr != "" {
		if !gate.Local(*gateAddr) {
			return errors.New("-gate-addr must be on this machine, such as 127.0.0.1:8090, because it asks for no sign-in")
		}
		if *gatePolicy == "" {
			return errors.New("-gate-addr needs -gate-policy")
		}
		if policy, err = gate.Load(*gatePolicy); err != nil {
			return err
		}
	}
	var feed *intel.Collection
	if *taxii != "" {
		if feed, err = collection(*taxii); err != nil {
			return err
		}
	}

	var tell notify.Config
	if *notifyFile != "" {
		if tell, err = notify.Load(*notifyFile); err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	var background sync.WaitGroup
	defer background.Wait()
	defer stop()
	for file, log := range logs {
		follower, err := weblog.NewFollower(ctx, db, file, log.host)
		if err != nil {
			return fmt.Errorf("follow %s: %w", file, err)
		}
		follower.Parse = log.parse
		background.Go(func() { follower.Run(ctx) })
	}
	background.Go(func() { detect.Run(ctx, db, sites) })
	background.Go(func() { respond.Policy{Store: db, Keep: keepOpen, Limit: *autoLimit}.Run(ctx) })
	if feed != nil {
		background.Go(func() { follow(ctx, db, feed) })
	}
	background.Go(func() { prune(ctx, db, *keep) })
	if cfg.Runs != nil {
		background.Go(func() { cfg.Runs.Watch(ctx) })
	}
	// Also without a file, to forget channels that have been removed.
	background.Go(func() {
		if err := notify.Run(ctx, db, tell); err != nil && ctx.Err() == nil {
			slog.Error("alerts are not being delivered", "error", err)
		}
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           httpapi.New(cfg),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}
	failed := make(chan error, 3)
	go func() { failed <- srv.ListenAndServe() }()
	if *gateAddr != "" {
		check := &http.Server{
			Addr:              *gateAddr,
			Handler:           gate.Gate{Store: db, Policy: policy},
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       time.Minute,
		}
		defer check.Close()
		go func() { failed <- check.ListenAndServe() }()
		slog.Info("checking agents' tool calls", "address", *gateAddr)
	}
	if *intakeAddr != "" {
		receive := &http.Server{
			Addr:              *intakeAddr,
			Handler:           intake.New(intake.Config{Store: db, Sites: sites, NeverBlock: keepOpen}),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       time.Minute,
		}
		defer receive.Close()
		go func() { failed <- receive.ListenAndServeTLS(*intakeCert, *intakeKey) }()
		slog.Info("receiving logs from other machines", "address", *intakeAddr)
	}
	slog.Info("ARTEXXETRA is running", "address", "http://"+*addr)

	select {
	case err := <-failed:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	}
}

// collected is one log file the service follows.
type collected struct {
	host  string
	parse func(string) (event.Event, error)
}

func logFlag(logs map[string]collected, name, usage string, parse func(string) (event.Event, error)) {
	flag.Func(name, usage, func(value string) error {
		host, file, ok := strings.Cut(value, "=")
		if !ok || host == "" || file == "" {
			return errors.New("must look like shop.example=/var/log/nginx/access.log")
		}
		file, err := filepath.Abs(file)
		if err != nil {
			return err
		}
		if _, ok := logs[file]; ok {
			return errors.New("this file is already listed")
		}
		logs[file] = collected{host, parse}
		return nil
	})
}

func prune(ctx context.Context, db *store.Store, keep time.Duration) {
	for {
		if err := db.Prune(ctx, time.Now().Add(-keep)); err != nil && ctx.Err() == nil {
			slog.Warn("could not delete old events", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}
