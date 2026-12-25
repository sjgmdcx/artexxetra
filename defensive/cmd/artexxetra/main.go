// Command artexxetra serves the ARTEXXETRA API and console.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/applog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/httpapi"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
	"github.com/sjgmdcx/artexxetra/defensive/internal/weblog"
)

// artexRelease is the approved ARTEX release, set by scripts/build.sh.
var artexRelease = "unknown"

func main() {
	do := serve
	if len(os.Args) > 1 && os.Args[1] == "import-run" {
		do = func() error { return importRun(os.Args[2:]) }
	}
	if err := do(); err != nil {
		slog.Error("artexxetra stopped", "error", err)
		os.Exit(1)
	}
}

func serve() error {
	// There is no login yet, so the default address is reachable from this machine only.
	addr := flag.String("addr", "127.0.0.1:8080", "address to listen on")
	console := flag.String("console", "dist", "directory of the built console")
	artexURL := flag.String("artex-url", os.Getenv("ARTEXXETRA_ARTEX_URL"), "address of the separate ARTEX service (optional)")
	data := flag.String("data", "data", "directory for collected data")
	keep := flag.Duration("keep", 30*24*time.Hour, "how long to keep events")
	logs := map[string]collected{} // by file
	logFlag(logs, "web-log", "web server access log to collect, as host=file. Repeat it for more logs", weblog.Parse)
	logFlag(logs, "app-log", "application or sign-in log in JSON lines, as host=file. Repeat it for more logs", applog.Parse)
	flag.Parse()
	if *keep <= 0 {
		return errors.New("-keep must be more than zero")
	}

	db, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer db.Close()

	cfg := httpapi.Config{ARTEXRelease: artexRelease, Console: os.DirFS(*console), Store: db}
	if *artexURL != "" {
		client, err := artex.New(*artexURL)
		if err != nil {
			return err
		}
		cfg.ARTEX = client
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
	background.Go(func() { detect.Run(ctx, db) })
	background.Go(func() { prune(ctx, db, *keep) })

	srv := &http.Server{
		Addr:              *addr,
		Handler:           httpapi.New(cfg),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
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
