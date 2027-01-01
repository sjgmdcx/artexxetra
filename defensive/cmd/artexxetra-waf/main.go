// Command artexxetra-waf is a web firewall that stands in front of one
// application. It only flags what looks like an attack until started with
// -block.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/waf"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("artexxetra-waf stopped", "error", err)
		os.Exit(1)
	}
}

// makeTraps prints new decoys for -traps, and says how to lead an attacker to them.
func makeTraps(out, help io.Writer) error {
	traps := waf.NewTraps()
	data, err := json.MarshalIndent(traps, "", "  ")
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "%s\n", data); err != nil {
		return err
	}
	_, err = fmt.Fprintf(help, "Save this to a file that your web server does not serve, and give it with -traps.\n"+
		"Name the decoys nowhere in the application: a guesser finds them, and a name in a comment or robots.txt is what scanners look for.\n"+
		"Then check them against your application's own answers with: artexxetra-waf check-traps -traps FILE -app ANSWERS.json\n")
	return err
}

// checkTraps runs the decoy self-test and prints each check. It fails when any check fails.
func checkTraps(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("check-traps", flag.ContinueOnError)
	trapFile := flags.String("traps", "", "file of decoys, made with: artexxetra-waf make-traps")
	appFile := flags.String("app", "", "JSON file of the application's answers, one object for each: method, path, status, headers, body")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *trapFile == "" || *appFile == "" {
		return errors.New("give -traps and -app")
	}
	data, err := os.ReadFile(*trapFile)
	if err != nil {
		return err
	}
	traps, err := waf.ReadTraps(data)
	if err != nil {
		return err
	}
	answers, err := os.ReadFile(*appFile)
	if err != nil {
		return err
	}
	samples, err := waf.ReadSamples(answers)
	if err != nil {
		return err
	}
	results, err := waf.CheckTraps(traps, samples)
	if err != nil {
		return err
	}
	for _, r := range results {
		if r.Passed {
			fmt.Fprintf(out, "pass  %s: %s\n", r.Decoy, r.Check)
			continue
		}
		fmt.Fprintf(out, "FAIL  %s: %s. %s. Fix: %s\n", r.Decoy, r.Check, r.Detail, r.Fix)
	}
	if n := waf.Failed(results); n > 0 {
		return fmt.Errorf("%d of %d checks failed", n, len(results))
	}
	fmt.Fprintf(out, "all %d checks passed\n", len(results))
	return nil
}

// loadTraps reads the decoys, and warns where one hides a page of the application.
func loadTraps(file string, application *url.URL) (*waf.Traps, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	traps, err := waf.ReadTraps(data)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, path := range []string{traps.SettingsFile, traps.SignIn} {
		answer, err := client.Get(application.JoinPath(path).String())
		if err != nil {
			continue // the application may not be up yet
		}
		answer.Body.Close()
		if answer.StatusCode >= 200 && answer.StatusCode < 300 {
			slog.Warn("the application answers a decoy address, which visitors can no longer reach. Check that it is not a real page", "path", path)
		}
	}
	return traps, nil
}

func run(args []string) error {
	if len(args) == 1 && args[0] == "make-traps" {
		return makeTraps(os.Stdout, os.Stderr)
	}
	if len(args) > 0 && args[0] == "check-traps" {
		return checkTraps(args[1:], os.Stdout)
	}
	flags := flag.NewFlagSet("artexxetra-waf", flag.ContinueOnError)
	listen := flags.String("listen", ":8000", "address visitors connect to")
	upstream := flags.String("upstream", "", "address of the application, such as http://127.0.0.1:3000")
	logFile := flags.String("log", "", "file to write the access log to, for ARTEXXETRA's -web-log")
	block := flags.Bool("block", false, "refuse attacks, instead of only flagging them")
	rules := flags.String("rules", "", "file of your own rules, such as a virtual patch, with ids below 200000")
	cert := flags.String("cert", "", "TLS certificate file, to serve HTTPS")
	key := flags.String("key", "", "TLS key file")
	bodyLimit := flags.Int("body-limit", waf.DefaultBodyLimit, "bytes of a request body to inspect. -block refuses a longer one")
	rate := flags.Int("rate", 0, "requests a minute one source may make, or 0 for no limit")
	trapFile := flags.String("traps", "", "file of decoy addresses and a bait login, made with: artexxetra-waf make-traps")
	server := flags.String("server", "", "intake address of ARTEXXETRA, to obey its emergency stop")
	tokenFile := flags.String("token-file", "", "file holding this machine's sender token, for -server")
	ca := flags.String("ca", "", "certificate to trust for -server, such as intake.crt")
	cfg := waf.Config{}
	flags.Func("unlimited", "address or network that -rate does not apply to. Repeat it for more", func(value string) error {
		p, err := waf.ParseProxy(value)
		cfg.Unlimited = append(cfg.Unlimited, p)
		return err
	})
	flags.Func("exclude", "id of a rule to switch off. Repeat it for more", func(value string) error {
		id, err := strconv.Atoi(strings.TrimSpace(value))
		cfg.Exclude = append(cfg.Exclude, id)
		return err
	})
	flags.Func("trusted-proxy", "address or network of a proxy in front, whose X-Forwarded-For is believed. Repeat it for more", func(value string) error {
		p, err := waf.ParseProxy(value)
		cfg.Trusted = append(cfg.Trusted, p)
		return err
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *rate < 0 {
		return errors.New("-rate can't be negative")
	}
	to, err := url.Parse(*upstream)
	if err != nil || to.Scheme != "http" && to.Scheme != "https" || to.Host == "" {
		return errors.New("give -upstream, such as http://127.0.0.1:3000")
	}
	if *logFile == "" {
		return errors.New("give -log")
	}
	if (*cert == "") != (*key == "") {
		return errors.New("give both -cert and -key, or neither")
	}
	if *rules != "" {
		text, err := os.ReadFile(*rules)
		if err != nil {
			return err
		}
		cfg.Extra = string(text)
	}
	if *trapFile != "" {
		if cfg.Traps, err = loadTraps(*trapFile, to); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *server != "" {
		if cfg.Stopped, err = watchStop(ctx, *server, *tokenFile, *ca); err != nil {
			return err
		}
	}
	// Addresses in the log can hold secrets, so only this user may read it.
	out, err := os.OpenFile(*logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	cfg.Upstream, cfg.Block, cfg.BodyLimit, cfg.Rate, cfg.Log = to, *block, *bodyLimit, *rate, out
	handler, err := waf.New(cfg)
	if err != nil {
		return err
	}

	// No limit on how long a request or answer may take, as uploads and streams
	// are the application's business.
	web := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	failed := make(chan error, 1)
	go func() {
		if *cert != "" {
			failed <- web.ListenAndServeTLS(*cert, *key)
		} else {
			failed <- web.ListenAndServe()
		}
	}()
	mode := "flagging only"
	if *block {
		mode = "blocking"
	}
	slog.Info("the web firewall is running", "address", *listen, "application", to.String(), "mode", mode)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return web.Shutdown(shutdown)
	}
}
