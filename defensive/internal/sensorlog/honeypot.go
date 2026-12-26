package sensorlog

import (
	"cmp"
	"strings"
	"time"
)

// Cowrie (SSH and Telnet) and OpenCanary (other services) are honeypots that run
// on their own. Passwords they record are never read.

type honeypotRecord struct {
	// Cowrie
	Event  string `json:"eventid"`
	To     string `json:"dst_ip"`
	Port   int    `json:"dst_port"`
	Name   string `json:"username"`
	Input  string `json:"input"`
	URL    string `json:"url"`
	Target string `json:"dst_host"` // OpenCanary's destination too
	// OpenCanary
	LogType int    `json:"logtype"`
	From    string `json:"src_host"`
	UTC     string `json:"utc_time"`
	Data    struct {
		User    string `json:"USERNAME"`
		Path    string `json:"PATH"`
		Command string `json:"CMD"`
		Repo    string `json:"REPO"`
	} `json:"logdata"`
}

// what reports the event a honeypot line is about: where the touch came from and
// went to, what was done, and when.
func what(r record) (source, destination string, port int, done string, at time.Time, err error) {
	h := r.honeypot
	if h.Event != "" {
		switch h.Event {
		case "cowrie.session.connect":
			done = "connected"
		case "cowrie.login.success", "cowrie.login.failed":
			done = "tried to sign in as " + h.Name
		case "cowrie.command.input":
			done = "ran " + h.Input
		case "cowrie.session.file_download", "cowrie.session.file_download.failed":
			done = "tried to fetch " + h.URL
		case "cowrie.direct-tcpip.request":
			done = "tried to connect onwards to " + h.Target
		default:
			return "", "", 0, "", at, errOther
		}
		at, err = time.Parse(time.RFC3339Nano, r.Timestamp)
		return r.SrcIP, h.To, h.Port, done, at, err
	}
	// Below 2000 are OpenCanary's notes about itself.
	if h.LogType < 2000 || h.From == "" {
		return "", "", 0, "", at, errOther
	}
	switch {
	case h.Data.User != "":
		done = "tried to sign in as " + h.Data.User
	case h.Data.Path != "":
		done = "asked for " + h.Data.Path
	case h.Data.Command != "":
		done = "sent " + h.Data.Command
	case h.Data.Repo != "":
		done = "asked for repository " + h.Data.Repo
	default:
		done = "connected"
	}
	at, err = time.Parse("2006-01-02 15:04:05.999999", h.UTC)
	return h.From, h.Target, max(h.Port, 0), done, at, err
}

// isHoneypot reports whether a line came from a honeypot.
func (r record) isHoneypot() bool {
	return strings.HasPrefix(r.honeypot.Event, "cowrie.") || r.honeypot.LogType > 0 && r.honeypot.UTC != ""
}

// detail is what was done, masked and cut as other texts are.
func detail(done string) string {
	return cmp.Or(short(strings.Join(strings.Fields(done), " ")), "connected")
}
