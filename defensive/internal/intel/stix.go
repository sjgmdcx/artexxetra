// Package intel reads threat intelligence shared as STIX 2.1: from a file, or
// from a TAXII 2.1 server such as the one in OpenCTI. It keeps the indicators
// that a log can show: addresses, networks and domain names.
package intel

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Lifetime is how long an indicator that names no end is used for, from when it
// was last changed. Addresses and domains change hands.
const Lifetime = 90 * 24 * time.Hour

// Kinds of indicator.
const (
	Address = "address" // one address or a network, written as a prefix
	Domain  = "domain"  // a domain name, and every name under it
)

// Indicator is one thing a feed says to look out for.
type Indicator struct {
	ID       string // of the STIX object it came from
	Kind     string
	Value    string
	Port     int // 0 is any
	Name     string
	Modified time.Time
	From     time.Time
	Until    time.Time
}

// Feed is what one file or one answer of a server held.
type Feed struct {
	Indicators []Indicator
	// Replaced lists every indicator object read, whether or not anything in it
	// can be matched, so that a withdrawn or changed one is forgotten.
	Replaced map[string]time.Time
	Skipped  int // indicator objects with nothing a log can show
}

type object struct {
	Type        string    `json:"type"`
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Pattern     string    `json:"pattern"`
	PatternType string    `json:"pattern_type"`
	Created     time.Time `json:"created"`
	Modified    time.Time `json:"modified"`
	From        time.Time `json:"valid_from"`
	Until       time.Time `json:"valid_until"`
	Revoked     bool      `json:"revoked"`
}

// add reads the objects of a bundle or a TAXII envelope. Anything that is not an
// indicator is passed over, and one that can't be read is counted.
func (f *Feed) add(objects []json.RawMessage) {
	if f.Replaced == nil {
		f.Replaced = map[string]time.Time{}
	}
	for _, raw := range objects {
		var kind struct{ Type string }
		if json.Unmarshal(raw, &kind) != nil || kind.Type != "indicator" {
			continue
		}
		var o object
		if json.Unmarshal(raw, &o) != nil || !strings.HasPrefix(o.ID, "indicator--") || len(o.ID) > 100 {
			f.Skipped++
			continue
		}
		if o.Modified.IsZero() {
			o.Modified = o.Created
		}
		// The newest version of an object wins, however they are ordered.
		if seen, ok := f.Replaced[o.ID]; ok && o.Modified.Before(seen) {
			continue
		}
		f.Replaced[o.ID] = o.Modified
		f.Indicators = slices.DeleteFunc(f.Indicators, func(i Indicator) bool { return i.ID == o.ID })
		if o.Revoked {
			continue
		}
		var found []match
		if o.PatternType == "stix" || o.PatternType == "" {
			found = parsePattern(o.Pattern)
		}
		if len(found) == 0 {
			f.Skipped++
			continue
		}
		if o.From.IsZero() {
			o.From = o.Modified
		}
		if o.Until.IsZero() {
			o.Until = latest(o.From, o.Modified).Add(Lifetime)
		}
		name := []rune(o.Name)
		for _, m := range found {
			f.Indicators = append(f.Indicators, Indicator{ID: o.ID, Kind: m.kind, Value: m.value, Port: m.port,
				Name: string(name[:min(len(name), 120)]), Modified: o.Modified, From: o.From, Until: o.Until})
		}
	}
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// maxFile is the most one file or answer may hold.
const maxFile = 64 << 20

type envelope struct {
	Type    string            `json:"type"`
	Objects []json.RawMessage `json:"objects"`
	More    bool              `json:"more"`
	Next    string            `json:"next"`
}

func decode(r io.Reader) (envelope, error) {
	var e envelope
	data, err := io.ReadAll(io.LimitReader(r, maxFile+1))
	if err != nil {
		return e, err
	}
	if len(data) > maxFile {
		return e, fmt.Errorf("more than %d MiB", maxFile>>20)
	}
	if err := json.Unmarshal(data, &e); err != nil {
		return e, fmt.Errorf("not STIX 2.1 JSON: %w", err)
	}
	return e, nil
}

// Read reads a STIX 2.1 bundle, such as MISP or OpenCTI export.
func Read(r io.Reader) (Feed, error) {
	var f Feed
	e, err := decode(r)
	if err != nil {
		return f, err
	}
	if e.Type != "bundle" {
		return f, errors.New("not a STIX bundle")
	}
	f.add(e.Objects)
	return f, nil
}

type match struct {
	kind, value string
	port        int
}

var (
	observation = regexp.MustCompile(`\[([^\[\]]*(?:\[\*\][^\[\]]*)*)\]`)
	comparison  = regexp.MustCompile(`^\s*([a-z0-9_:.\-\[\]*]+)\s*(=|ISSUBSET)\s*'?([^'\\]*?)'?\s*$`)
	orWord      = regexp.MustCompile(`\s+OR\s+`)
	andWord     = regexp.MustCompile(`\s+AND\s+`)
)

// parsePattern returns what a STIX pattern says to match. It reads alternatives
// (OR) of one address or domain each, with the type and port that MISP adds. A
// pattern that asks for more than that, such as two things together or one
// after another, is left out, because matching part of it would accuse wrongly.
func parsePattern(pattern string) []match {
	if len(pattern) > 100_000 {
		return nil
	}
	groups := observation.FindAllStringSubmatch(pattern, -1)
	for _, between := range observation.Split(pattern, -1) {
		if s := strings.TrimSpace(between); s != "" && s != "OR" {
			return nil
		}
	}
	var out []match
	for _, group := range groups {
		for _, alternative := range orWord.Split(group[1], -1) {
			if m, ok := parseAll(andWord.Split(alternative, -1)); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

// parseAll reads comparisons that must all hold.
func parseAll(comparisons []string) (m match, ok bool) {
	for _, text := range comparisons {
		c := comparison.FindStringSubmatch(text)
		if c == nil {
			return m, false
		}
		field, value := c[1], c[3]
		var found match
		switch field {
		case "ipv4-addr:value", "ipv6-addr:value", "network-traffic:src_ref.value", "network-traffic:dst_ref.value":
			found = match{kind: Address, value: prefix(value)}
		case "domain-name:value":
			found = match{kind: Domain, value: domain(value)}
		case "network-traffic:src_ref.type", "network-traffic:dst_ref.type":
			continue
		case "network-traffic:dst_port":
			port, err := strconv.Atoi(value)
			if err != nil || port < 1 || port > 65535 {
				return m, false
			}
			m.port = port
			continue
		default:
			return m, false
		}
		if found.value == "" || m.kind != "" {
			return m, false
		}
		m.kind, m.value = found.kind, found.value
	}
	return m, m.kind != ""
}

// prefix writes an address or network as a prefix. It refuses one that could
// only be a mistake in a feed: your own networks, or a large part of the internet.
func prefix(value string) string {
	p, err := netip.ParsePrefix(value)
	if err != nil {
		a, err := netip.ParseAddr(value)
		if err != nil || a.Zone() != "" {
			return ""
		}
		p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
	}
	p = p.Masked()
	a := p.Addr()
	if a.Is4() && p.Bits() < 8 || a.Is6() && p.Bits() < 32 || !a.IsGlobalUnicast() || a.IsPrivate() {
		return ""
	}
	return p.String()
}

var domainName = regexp.MustCompile(`^(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]+$`)

func domain(value string) string {
	value = strings.ToLower(strings.TrimSuffix(value, "."))
	if len(value) > 253 || !domainName.MatchString(value) {
		return ""
	}
	return value
}
