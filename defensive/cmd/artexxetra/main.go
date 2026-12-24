// Command artexxetra serves the ARTEXXETRA API and console.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
	"github.com/sjgmdcx/artexxetra/defensive/internal/httpapi"
)

// artexRelease is the approved ARTEX release, set by scripts/build.sh.
var artexRelease = "unknown"

func main() {
	if err := run(); err != nil {
		slog.Error("artexxetra stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	// There is no login yet, so the default address is reachable from this machine only.
	addr := flag.String("addr", "127.0.0.1:8080", "address to listen on")
	console := flag.String("console", "dist", "directory of the built console")
	artexURL := flag.String("artex-url", os.Getenv("ARTEXXETRA_ARTEX_URL"), "address of the separate ARTEX service (optional)")
	flag.Parse()

	cfg := httpapi.Config{ARTEXRelease: artexRelease, Console: os.DirFS(*console)}
	if *artexURL != "" {
		client, err := artex.New(*artexURL)
		if err != nil {
			return err
		}
		cfg.ARTEX = client
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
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
