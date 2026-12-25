// Package exposure looks at our own domains the way an attacker would: what
// certificates name, which names point at nothing, and which files that should
// be private are being served. Those lookups never pass through our logs, so
// all we can do is find what they reveal first.
//
// It checks only the domains it is given. It never keeps what a file holds.
package exposure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	certificates = "https://crt.sh/"
	maxNames     = 2000
	maxList      = 32 << 20
	sniff        = 4096
)

// Kinds of finding.
const (
	Name     = "name"     // a certificate or lookup shows the name
	Dangling = "dangling" // it points at a name that does not exist
	File     = "file"     // a private file is being served
)

// Finding is one thing that can be seen from outside.
type Finding struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Detail string `json:"detail,omitempty"`
}

// Resolver looks names up. net.Resolver is one.
type Resolver interface {
	LookupCNAME(context.Context, string) (string, error)
	LookupHost(context.Context, string) ([]string, error)
}

// Checker does the looking.
type Checker struct {
	HTTP     *http.Client
	Resolver Resolver
}

// New returns a Checker that follows no redirects, so that it asks only the
// names it means to.
func New() *Checker {
	return &Checker{Resolver: net.DefaultResolver, HTTP: &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Files that are private wherever they are found, and what shows that the answer
// is the file and not a page saying something else.
var private = []struct {
	path  string
	shows *regexp.Regexp
}{
	{"/.env", regexp.MustCompile(`(?m)^\s*(?:export\s+)?[A-Z][A-Z0-9_]*=`)},
	{"/.git/config", regexp.MustCompile(`(?m)^\[core\]`)},
	{"/.git-credentials", regexp.MustCompile(`(?m)^https?://[^\s:]+:[^\s@]+@`)},
	{"/.aws/credentials", regexp.MustCompile(`aws_access_key_id`)},
	{"/.htpasswd", regexp.MustCompile(`(?m)^[^\s:<]+:[$\{]`)},
	{"/backup.sql", regexp.MustCompile(`(?i)create table|insert into|-- .*dump`)},
	{"/dump.sql", regexp.MustCompile(`(?i)create table|insert into|-- .*dump`)},
	{"/backup.zip", regexp.MustCompile(`^PK\x03\x04`)},
	{"/id_rsa", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
}

var hostname = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$`)

// within reports whether a name is one of the domains or under one.
func within(name string, domains []string) bool {
	return slices.ContainsFunc(domains, func(d string) bool { return name == d || strings.HasSuffix(name, "."+d) })
}

// Domain checks that a domain is written as one.
func Domain(s string) (string, error) {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if !hostname.MatchString(s) {
		return "", fmt.Errorf("%q is not a domain such as example.com", s)
	}
	return s, nil
}

// Check looks at the domains. Warnings say what could not be looked at, so that
// silence is never mistaken for safety.
func (c *Checker) Check(ctx context.Context, domains []string) (findings []Finding, warnings []string) {
	names := slices.Clone(domains)
	for _, domain := range domains {
		listed, err := c.certificateNames(ctx, domain)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("Certificates for %s could not be listed: %v", domain, err))
		}
		for _, name := range listed {
			if within(name, domains) && hostname.MatchString(name) {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) > maxNames {
		warnings = append(warnings, fmt.Sprintf("Only %d of %d names were checked.", maxNames, len(names)))
		names = names[:maxNames]
	}
	for _, name := range names {
		if ctx.Err() != nil {
			return findings, append(warnings, "Stopped before every name was checked.")
		}
		findings = append(findings, Finding{Kind: Name, Name: name})
		// The final dot keeps the machine's search domains out of it.
		target, _ := c.Resolver.LookupCNAME(ctx, name+".")
		target = strings.TrimSuffix(strings.ToLower(target), ".")
		addresses, err := c.Resolver.LookupHost(ctx, name+".")
		var notFound *net.DNSError
		missing := errors.As(err, &notFound) && notFound.IsNotFound
		switch {
		case missing && target != "" && target != name:
			findings = append(findings, Finding{Dangling, name, "points at " + target + ", which does not exist. Remove the record"})
		case err != nil && !missing:
			warnings = append(warnings, fmt.Sprintf("%s could not be looked up.", name))
		case len(addresses) == 0:
		case target != "" && target != name && !within(target, domains):
			// Someone else runs what answers there, so we don't ask it for files.
			warnings = append(warnings, fmt.Sprintf("%s points at %s, outside your domains, so its files were not checked.", name, target))
		default:
			found, err := c.files(ctx, name)
			findings = append(findings, found...)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("%s: its files could not be checked over HTTPS.", name))
			}
		}
	}
	return findings, warnings
}

func (c *Checker) certificateNames(ctx context.Context, domain string) ([]string, error) {
	body, status, err := c.get(ctx, certificates+"?"+url.Values{"q": {"%." + domain}, "output": {"json"}}.Encode(), maxList)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("crt.sh answered %d", status)
	}
	var list []struct {
		Names string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, errors.New("crt.sh did not answer with a list")
	}
	var names []string
	for _, entry := range list {
		for _, name := range strings.Fields(strings.ToLower(entry.Names)) {
			names = append(names, strings.TrimPrefix(strings.TrimSuffix(name, "."), "*."))
		}
	}
	return names, nil
}

func (c *Checker) files(ctx context.Context, name string) ([]Finding, error) {
	var found []Finding
	for _, file := range private {
		body, status, err := c.get(ctx, "https://"+name+file.path, sniff)
		if err != nil {
			return found, err // the rest would fail the same way
		}
		if status == http.StatusOK && file.shows.Match(body) {
			found = append(found, Finding{File, name, file.path + " is served to anyone. Remove it and change every secret in it"})
		}
	}
	return found, nil
}

// get reads at most limit bytes of one answer.
func (c *Checker) get(ctx context.Context, address string, limit int64) ([]byte, int, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, 0, err
	}
	r.Header.Set("User-Agent", "artexxetra-exposure-check")
	response, err := c.HTTP.Do(r)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, limit))
	return body, response.StatusCode, err
}

// Since returns the findings that were not there before.
func Since(before, now []Finding) []Finding {
	var fresh []Finding
	for _, f := range now {
		if !slices.Contains(before, f) {
			fresh = append(fresh, f)
		}
	}
	return fresh
}
