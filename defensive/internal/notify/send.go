package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/smtp"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/attack"
	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
)

// Record is the alert as an OCSF 1.6.0 Detection Finding.
func Record(m Message) map[string]any {
	attacks := []any{}
	for _, t := range m.Techniques {
		technique := map[string]any{"uid": t}
		if name := attack.Names[t]; name != "" {
			technique["name"] = name
		}
		attacks = append(attacks, map[string]any{"technique": technique})
	}
	id := strconv.FormatInt(m.ID, 10)
	info := map[string]any{"uid": id, "title": m.Title(), "analytic": map[string]any{"type_id": 1, "uid": strings.Join(m.RuleIDs, ","), "name": strings.Join(m.Rules, ", ")},
		"first_seen_time": m.First.UnixMilli(), "last_seen_time": m.Last.UnixMilli(), "attacks": attacks}
	if m.Link != "" {
		info["src_url"] = m.Link
	}
	record := map[string]any{
		"metadata": map[string]any{"version": "1.6.0", "uid": "artexxetra-alert-" + id,
			"product": map[string]any{"name": "ARTEXXETRA", "vendor_name": "ARTEXXETRA"}},
		"category_uid": 2, "class_uid": 2004, "activity_id": 1, "type_uid": 200401,
		// OCSF counts severity from 2, which is low.
		"severity_id": m.Severity + 2, "status_id": 1, "is_alert": true,
		"time": m.First.UnixMilli(), "start_time": m.First.UnixMilli(), "end_time": m.Last.UnixMilli(),
		"message": m.Title(), "finding_info": info,
	}
	if m.Next != "" {
		record["remediation"] = map[string]any{"desc": m.Next}
	}
	// A source is an address, a network or an account. Only an address is an endpoint.
	if a, err := netip.ParseAddr(m.Source); err == nil {
		record["evidences"] = []any{map[string]any{"src_endpoint": map[string]any{"ip": a.String()}}}
	} else {
		record["unmapped"] = map[string]any{"source": clean(m.Source)}
	}
	return record
}

// Send delivers one message, and returns an error unless it arrived.
func (c Channel) Send(ctx context.Context, m Message) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	switch c.Type {
	case "webhook":
		var body any = Record(m)
		if c.Wrap != "" {
			body = map[string]any{c.Wrap: body}
		}
		return c.post(ctx, body)
	case "chat":
		// Slack, Mattermost and Google Chat all take "text". Text from logs must
		// not make links or mentions.
		text := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "@", "@\u200b").Replace(m.Text())
		return c.post(ctx, map[string]string{"text": text})
	case "email":
		return c.mail(ctx, m)
	case "file":
		line, err := json.Marshal(Record(m))
		if err != nil {
			return err
		}
		f, err := os.OpenFile(c.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
		if err != nil {
			return err
		}
		_, err = f.Write(append(line, '\n'))
		return errors.Join(err, f.Close())
	}
	return errors.New("unknown type of channel")
}

var client = &http.Client{
	// The message and keys go to the address given and nowhere else.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (c Channel) post(ctx context.Context, body any) error {
	text, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(text))
	if err != nil {
		return errors.New("the url could not be used")
	}
	req.Header.Set("Content-Type", "application/json")
	for name, value := range c.Headers {
		req.Header.Set(name, value)
	}
	res, err := client.Do(req)
	if err != nil {
		// A chat's address is its key, so it must not reach the log or console.
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		return fmt.Errorf("could not reach it: %w", err)
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return errors.New("it answered " + res.Status)
	}
	return nil
}

// roots lets tests trust their own server.
var roots *tls.Config

// mail sends over TLS: from the start on port 465, and by STARTTLS otherwise.
// Only a server on this machine may be spoken to in the clear.
func (c Channel) mail(ctx context.Context, m Message) error {
	host, port, err := net.SplitHostPort(c.Server)
	if err != nil {
		return err
	}
	config := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if roots != nil {
		config.RootCAs = roots.RootCAs
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", c.Server)
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	if port == "465" {
		conn = tls.Client(conn, config)
	}
	s, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer s.Close()
	if port != "465" {
		if ok, _ := s.Extension("STARTTLS"); ok {
			if err := s.StartTLS(config); err != nil {
				return err
			}
		} else if !local(host) {
			return errors.New("the mail server does not offer STARTTLS, and mail is not sent in the clear")
		}
	}
	if c.User != "" {
		if err := s.Auth(smtp.PlainAuth("", c.User, c.Password, host)); err != nil {
			return err
		}
	}
	if err := s.Mail(c.From); err != nil {
		return err
	}
	for _, to := range c.To {
		if err := s.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := s.Data()
	if err != nil {
		return err
	}
	// The same ID each time, so that a repeat after a lost answer can be seen.
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <alert-%d-%d@artexxetra>\r\n"+
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n%s",
		c.From, strings.Join(c.To, ", "), mime.QEncoding.Encode("utf-8", "ARTEXXETRA "+m.Title()),
		time.Now().Format(time.RFC1123Z), m.ID, m.First.Unix(), m.Text())
	if err := w.Close(); err != nil {
		return err
	}
	// The server has taken it. A failure to say goodbye is not a failure to send.
	s.Quit()
	return nil
}

// Sample is a message for testing a channel.
func Sample(console string) Message {
	m := Message{ID: 0, Severity: len(detect.Severities) - 2, Source: "203.0.113.9", Rules: []string{"Test message"}, RuleIDs: []string{"test"},
		Techniques: []string{"T1595.003"}, Next: "Nothing. This is a test of this channel.", First: time.Now().UTC(), Last: time.Now().UTC()}
	if console != "" {
		m.Link = strings.TrimSuffix(console, "/") + "/defensive/investigations"
	}
	return m
}
