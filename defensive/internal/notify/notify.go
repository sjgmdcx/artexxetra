// Package notify sends each new alert to the places a person names: a webhook
// or SIEM, a chat, email, or a file a SIEM's agent reads. What is waiting is
// kept in the database, so an outage or a restart loses nothing. A record sent
// to a program is an OCSF Detection Finding (https://schema.ocsf.io, Apache 2.0).
package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Channel is one place alerts are sent.
type Channel struct {
	Name string `json:"name"`
	Type string `json:"type"` // webhook, chat, email or file
	// For webhook and chat.
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	// Wrap puts a webhook's record in this field, as Splunk's collector wants "event".
	Wrap string `json:"wrap,omitempty"`
	// For email. User and password are only sent over TLS.
	Server   string   `json:"server,omitempty"`
	From     string   `json:"from,omitempty"`
	To       []string `json:"to,omitempty"`
	User     string   `json:"user,omitempty"`
	Password string   `json:"password,omitempty"`
	// For file: one record to a line.
	Path string `json:"path,omitempty"`
}

// Config is the file given to -notify.
type Config struct {
	// Console is the address people open ARTEXXETRA at, to link to in messages.
	Console  string    `json:"console,omitempty"`
	Channels []Channel `json:"channels"`
}

var channelName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// Load reads the file. It holds keys and passwords, so nobody else may read it.
func Load(path string) (Config, error) {
	var c Config
	info, err := os.Stat(path)
	if err != nil {
		return c, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return c, fmt.Errorf("%s can be read by others. Run: chmod 600 %s", path, path)
	}
	text, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	d := json.NewDecoder(strings.NewReader(string(text)))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	seen := map[string]bool{}
	for _, ch := range c.Channels {
		if !channelName.MatchString(ch.Name) || seen[ch.Name] {
			return c, fmt.Errorf("%s: give each channel its own name, of letters, digits, dots and dashes", path)
		}
		seen[ch.Name] = true
		if err := ch.check(); err != nil {
			return c, fmt.Errorf("%s: channel %s: %w", path, ch.Name, err)
		}
	}
	return c, nil
}

func local(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

func (c Channel) check() error {
	switch c.Type {
	case "webhook", "chat":
		u, err := url.Parse(c.URL)
		if err != nil || u.Host == "" || u.Scheme != "https" && !(u.Scheme == "http" && local(u.Hostname())) {
			return errors.New("url must start with https:// (http:// is for this machine only)")
		}
	case "email":
		if _, _, err := net.SplitHostPort(c.Server); err != nil {
			return errors.New("server must be a name and port, such as smtp.example.com:587")
		}
		if len(c.To) == 0 {
			return errors.New("say who to send to")
		}
		for _, address := range append([]string{c.From}, c.To...) {
			if a, err := mail.ParseAddress(address); err != nil || a.Address != address {
				return fmt.Errorf("%q is not a plain email address", address)
			}
		}
	case "file":
		if c.Path == "" {
			return errors.New("say the path")
		}
	default:
		return errors.New("type must be webhook, chat, email or file")
	}
	return nil
}

// Message is what is said about one alert.
type Message struct {
	ID          int64
	Severity    int // as detect.Severities counts
	Source      string
	Rules       []string
	RuleIDs     []string
	Techniques  []string
	Next        string
	First, Last time.Time
	Link        string
}

// clean keeps text from logs from starting new lines or steering a terminal.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
	if runes := []rune(s); len(runes) > 200 {
		s = string(runes[:200])
	}
	return s
}

// Title is one line saying what happened.
func (m Message) Title() string {
	what := "Alert"
	if len(m.Rules) > 0 {
		what = m.Rules[0]
	}
	if len(m.Rules) > 1 {
		what += fmt.Sprintf(" and %d more", len(m.Rules)-1)
	}
	return fmt.Sprintf("%s: %s from %s", detect.Severities[m.Severity], what, clean(m.Source))
}

// Text is the message for a person.
func (m Message) Text() string {
	text := fmt.Sprintf("%s\n\nRules: %s\nFirst seen: %s\nLast seen: %s\n", m.Title(), strings.Join(m.Rules, ", "),
		m.First.Format(time.RFC1123), m.Last.Format(time.RFC1123))
	if m.Next != "" {
		text += "Next step: " + m.Next + "\n"
	}
	if m.Link != "" {
		text += "\n" + m.Link + "\n"
	}
	return text
}

// message describes an alert with the rules as they are now.
func message(rules []detect.Rule, a store.Alert, console string) Message {
	m := Message{ID: a.ID, Severity: min(max(a.Severity, 0), len(detect.Severities)-1), Source: a.Source,
		First: a.First, Last: a.Last}
	m.Rules, m.Next = detect.Fired(rules, a)
	seen := map[string]bool{}
	for _, d := range a.Evidence {
		if !slices.Contains(m.RuleIDs, d.Rule) {
			m.RuleIDs = append(m.RuleIDs, d.Rule)
		}
		for _, r := range rules {
			if r.ID == d.Rule && r.Technique != "" && !seen[r.Technique] {
				seen[r.Technique] = true
				m.Techniques = append(m.Techniques, r.Technique)
			}
		}
	}
	if console != "" {
		m.Link = strings.TrimSuffix(console, "/") + "/defensive/investigations"
	}
	return m
}

// Retry waits grow from first to longest while a place stays down.
const (
	every   = 5 * time.Second
	longest = 5 * time.Minute
)

// Run sends new alerts until the context ends. Each channel goes its own way,
// so one that is down delays no other.
func Run(ctx context.Context, db *store.Store, c Config) error {
	var names []string
	for _, ch := range c.Channels {
		names = append(names, ch.Name)
	}
	if err := db.SetChannels(ctx, names); err != nil {
		return err
	}
	var all sync.WaitGroup
	for _, ch := range c.Channels {
		all.Go(func() {
			wait := every
			for {
				err := Deliver(ctx, db, ch, c.Console)
				switch {
				case ctx.Err() != nil:
					return
				case err != nil:
					slog.Warn("could not deliver an alert", "channel", ch.Name, "error", err, "retry", wait)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
				if err != nil {
					wait = min(2*wait, longest)
				} else {
					wait = every
				}
			}
		})
	}
	all.Wait()
	return nil
}

// Deliver sends what is waiting for one channel, until done or one fails.
func Deliver(ctx context.Context, db *store.Store, ch Channel, console string) error {
	if err := db.QueueAlerts(ctx, ch.Name); err != nil {
		return err
	}
	for {
		a, ok, err := db.NextDelivery(ctx, ch.Name)
		if err != nil || !ok {
			return err
		}
		rules, err := detect.Rules(ctx, db)
		if err != nil {
			return err
		}
		if err := ch.Send(ctx, message(rules, a, console)); err != nil {
			why := err.Error()
			if failed := db.NotDelivered(ctx, ch.Name, a.ID, why[:min(len(why), 300)]); failed != nil {
				return failed
			}
			return err
		}
		if err := db.Delivered(ctx, ch.Name, a.ID); err != nil {
			return err
		}
	}
}
