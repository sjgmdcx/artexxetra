// Command artexxetra-enforce makes a machine drop what ARTEXXETRA has blocked,
// and tells ARTEXXETRA whether it worked. It runs as root on Linux with
// nftables and ss.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/enforce"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("artexxetra-enforce", flag.ContinueOnError)
	server := flags.String("server", "", "where ARTEXXETRA receives from other machines, such as https://artexxetra.internal:8443")
	tokenFile := flags.String("token-file", "", "file holding this machine's sender token")
	ca := flags.String("ca", "", "certificate to trust for the server, when it is not from a public authority")
	every := flags.Duration("every", 5*time.Second, "how often to apply and report")
	agent := enforce.Agent{Run: enforce.Command}
	flags.Func("keep", "address or network this machine never blocks. Repeat it for more", func(value string) error {
		p, err := netip.ParsePrefix(value)
		if a, err2 := netip.ParseAddr(value); err2 == nil {
			p, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
		agent.Keep = append(agent.Keep, p)
		return err
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *every < time.Second {
		return errors.New("usage: artexxetra-enforce -server URL -token-file FILE [-ca FILE] [-every 5s] [-keep ADDRESS]")
	}
	service, err := connect(*server, *tokenFile, *ca)
	if err != nil {
		return err
	}
	said := map[int64]string{} // what was last logged of each block
	for {
		if err := once(ctx, service, agent, said); err != nil {
			// Blocks already made stay until they run out by themselves.
			log.Print(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(*every):
		}
	}
}

func once(ctx context.Context, service *client, agent enforce.Agent, said map[int64]string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var list enforce.List
	if err := service.do(ctx, http.MethodGet, nil, &list); err != nil {
		return fmt.Errorf("could not take the blocks: %w", err)
	}
	reports := agent.Apply(ctx, list)
	for _, r := range reports {
		if now := r.State + " " + r.Detail; said[r.ID] != now || r.Ended > 0 {
			said[r.ID] = now
			log.Printf("block %d %s, connections closed: %d. %s", r.ID, r.State, r.Ended, r.Detail)
		}
	}
	if len(reports) == 0 {
		return nil
	}
	if err := service.do(ctx, http.MethodPost, reports, nil); err != nil {
		return fmt.Errorf("could not report: %w", err)
	}
	return nil
}

type client struct {
	url, token string
	http       *http.Client
}

func connect(server, tokenFile, ca string) (*client, error) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("-server must look like https://artexxetra.internal:8443")
	}
	info, err := os.Stat(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("-token-file: %w", err)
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
	return &client{
		url:   strings.TrimSuffix(server, "/") + "/intake/enforce",
		token: strings.TrimSpace(string(token)),
		http: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
			// The token goes to the address given and nowhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *client) do(ctx context.Context, method string, send, into any) error {
	var body io.Reader
	if send != nil {
		text, err := json.Marshal(send)
		if err != nil {
			return err
		}
		body = bytes.NewReader(text)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("the server answered " + res.Status)
	}
	if into == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(into)
}
