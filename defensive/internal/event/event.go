// Package event defines the one shape that every collected log line is stored in.
package event

import (
	"net/netip"
	"time"
)

// Kind says which type of log an event came from.
type Kind string

// KindWeb is one request in a web server or reverse proxy access log.
const KindWeb Kind = "web"

// Event is one thing that happened, whichever log recorded it. The top fields
// mean the same for every kind, so searches and screens can rely on them. Each
// kind adds its own details as one more optional field, as Web does.
type Event struct {
	ID     int64      `json:"id"`
	Time   time.Time  `json:"time"` // as exact as the log allows, in UTC
	Kind   Kind       `json:"kind"`
	Source netip.Addr `json:"source"` // the address that acted
	Host   string     `json:"host"`   // the system that was acted on
	User   string     `json:"user,omitempty"`
	Web    *Web       `json:"web,omitempty"`
}

// Web holds the details of one web request. Every text field was chosen by the
// client, so treat it as hostile.
type Web struct {
	Method    string `json:"method"`
	Path      string `json:"path"` // as sent, without the query
	Query     string `json:"query,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	Status    int    `json:"status"`
	Bytes     int64  `json:"bytes"`
	Referer   string `json:"referer,omitempty"`
	UserAgent string `json:"userAgent,omitempty"`
	// Malformed holds the request line when it was not valid HTTP. Method and Path are then empty.
	Malformed string `json:"malformed,omitempty"`
}
