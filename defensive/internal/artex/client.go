// Package artex is the only place in the defensive code that talks to ARTEX.
//
// ARTEX runs as a separate service. It handles content that a hostile target can
// influence, so treat everything it returns as untrusted data. This package must
// stay read-only, and must not import ARTEX's own Go packages.
package artex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxHealthBytes = 1 << 10

// Client reads from one ARTEX instance.
type Client struct {
	base  string
	token string // never log it, and never put it in an error
	http  *http.Client
}

// New returns a client for the ARTEX instance at rawURL.
func New(rawURL string) (*Client, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("ARTEX URL is not valid")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("ARTEX URL must start with http:// or https:// and name a host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("ARTEX URL must not contain credentials, a query or a fragment")
	}
	return &Client{
		base: strings.TrimRight(u.String(), "/"),
		http: &http.Client{
			Timeout: time.Minute,
			// A redirect could send the request to a host nobody configured.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// URL is the address an operator opens to use ARTEX itself.
func (c *Client) URL() string { return c.base }

// Healthy returns nil when ARTEX answers its public health check.
func (c *Client) Healthy(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/health", nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ARTEX health check returned %d", resp.StatusCode)
	}
	var body struct {
		OK bool `json:"ok"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxHealthBytes)).Decode(&body); err != nil {
		return fmt.Errorf("ARTEX health check: %w", err)
	}
	if !body.OK {
		return errors.New("ARTEX reports that it is not healthy")
	}
	return nil
}
