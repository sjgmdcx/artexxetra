// Package event defines the one shape that every collected log line is stored in.
package event

import (
	"net/netip"
	"time"
)

// Kind says which type of log an event came from.
type Kind string

const (
	KindWeb Kind = "web" // one request in a web server or reverse proxy access log
	KindApp Kind = "app" // one action an application recorded, such as a sign-in
)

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
	App    *App       `json:"app,omitempty"`
	// Request is the logged web request that an application event came from,
	// when one matches. It is found when searching, not stored.
	Request *Request `json:"request,omitempty"`
}

// Request names one web request.
type Request struct {
	ID     int64  `json:"id"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
}

// Results of an application event.
const (
	Success = "success"
	Failure = "failure" // it did not work, such as a wrong password
	Denied  = "denied"  // the account was not allowed to
)

// App holds what an application says about one action. The account is the
// event's User. Every text field can hold text a client chose.
type App struct {
	Action  string `json:"action"`
	Object  string `json:"object,omitempty"`
	Result  string `json:"result"`
	Session string `json:"session,omitempty"` // a fingerprint, never the session token
	Method  string `json:"method,omitempty"`
	Path    string `json:"path,omitempty"` // without the query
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
