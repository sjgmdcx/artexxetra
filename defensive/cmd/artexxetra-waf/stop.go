package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

const askEvery = 5 * time.Second

// watchStop asks ARTEXXETRA every few seconds whether the emergency stop is on,
// and returns the latest answer. While it can't be asked, the last answer
// stands, so that an outage neither starts nor ends a stop.
func watchStop(ctx context.Context, server, tokenFile, ca string) (func() bool, error) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("-server must look like https://artexxetra.internal:8443")
	}
	info, err := os.Stat(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("-server needs -token-file: %w", err)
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
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		// The token goes to the address given and nowhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var stopped atomic.Bool
	ask := func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(server, "/")+"/intake/stop", nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 64))
		answer := strings.TrimSpace(string(body))
		if err != nil || res.StatusCode != http.StatusOK || answer != "stopped" && answer != "running" {
			return fmt.Errorf("the service answered %s", res.Status)
		}
		if now := answer == "stopped"; stopped.Swap(now) != now {
			slog.Warn("the emergency stop changed", "stopped", now)
		}
		return nil
	}
	// Asked once before serving, so that a restart doesn't lift a stop.
	first := ask()
	if first != nil {
		slog.Warn("could not ask about the emergency stop, trying again", "error", first)
	}
	go func() {
		failing := first != nil
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(askEvery):
			}
			err := ask()
			if err != nil && !failing && ctx.Err() == nil {
				slog.Warn("could not ask about the emergency stop, trying again", "error", err)
			}
			failing = err != nil
		}
	}()
	return stopped.Load, nil
}
