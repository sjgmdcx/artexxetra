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
	KindNet Kind = "net" // one connection that a firewall or flow log saw
	// KindHost is one thing a program on a machine did: started, wrote a file,
	// looked up a name or connected out.
	KindHost Kind = "host"
	// KindCloud is one call that a cloud provider's audit log recorded.
	KindCloud Kind = "cloud"
	// KindDB is one statement that a database's audit log recorded.
	KindDB Kind = "db"
	// KindSensor is one thing a network sensor saw: a connection, a DNS lookup,
	// a TLS handshake or a signature that matched.
	KindSensor Kind = "sensor"
	// KindDevice is one ADB command that a client sent to an Android device.
	KindDevice Kind = "device"
)

// Event is one thing that happened, whichever log recorded it. The top fields
// mean the same for every kind, so searches and screens can rely on them. Each
// kind adds its own details as one more optional field, as Web does.
type Event struct {
	ID   int64     `json:"id"`
	Time time.Time `json:"time"` // as exact as the log allows, in UTC
	Kind Kind      `json:"kind"`
	// Source is the address that acted. A machine's own logs don't say who was
	// behind a program, so it is not set for host events.
	Source   netip.Addr `json:"source"`
	Host     string     `json:"host"` // the system that was acted on, or the machine
	User     string     `json:"user,omitempty"`
	Web      *Web       `json:"web,omitempty"`
	App      *App       `json:"app,omitempty"`
	Activity *Activity  `json:"activity,omitempty"` // of a host event
	Flow     *Flow      `json:"flow,omitempty"`     // of a net or sensor event
	Cloud    *Cloud     `json:"cloud,omitempty"`
	DB       *DB        `json:"db,omitempty"`
	Device   *Device    `json:"device,omitempty"`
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

// Types of host event.
const (
	Process = "process" // a program started
	File    = "file"    // a program wrote a file
	DNS     = "dns"     // a program looked up a name
	Connect = "connect" // a program connected to another system
	Script  = "script"  // PowerShell ran a block of script
	Tamper  = "tamper"  // protection or logging was turned down or wiped
)

// Activity is what a program on a machine did. Every text field can hold text
// an attacker chose.
type Activity struct {
	Type    string `json:"type"`
	Program string `json:"program"`           // that did it, or for a process the one that started
	Parent  string `json:"parent,omitempty"`  // of a process: the program that started it
	Command string `json:"command,omitempty"` // of a process
	Path    string `json:"file,omitempty"`    // of a file write
	Name    string `json:"name,omitempty"`    // of a lookup, or of the system connected to
	Address string `json:"address,omitempty"` // connected to
	Port    int    `json:"port,omitempty"`
	// Of a Windows process, where Sysmon says.
	Original      string `json:"original,omitempty"` // the name the program was built with
	ParentCommand string `json:"parentCommand,omitempty"`
}

// Cloud is one call to a cloud provider's API. The identity that made it is the
// event's User, and Host is the name you gave the cloud account.
type Cloud struct {
	Action    string `json:"action"` // service and operation, such as iam:CreateAccessKey
	Result    string `json:"result"`
	Error     string `json:"error,omitempty"`
	Region    string `json:"region,omitempty"`
	KeyID     string `json:"keyId,omitempty"` // names the access key, and is not the secret
	UserAgent string `json:"userAgent,omitempty"`
}

// DB is one statement a database ran. The account is the event's User, and Host
// is the name you gave the database server. The statement itself is not kept.
type DB struct {
	Action   string `json:"action"` // the command, such as SELECT or COPY
	Class    string `json:"class"`  // read, write or ddl, as the audit log sorts them
	Object   string `json:"object,omitempty"`
	Database string `json:"database,omitempty"`
	Rows     int64  `json:"rows,omitempty"` // read or changed
	// Note is the start of a text that reads like a ransom demand.
	Note string `json:"note,omitempty"`
}

// Device is one ADB command sent to an Android device. The client is the event's
// Source, and Host is the name given to the device. Serial is the device's ADB
// serial. Command is the shell text, with any typed text left out, or the
// service name for other services.
type Device struct {
	Action  string `json:"action"` // input, screen, root, personal, install, setting, network, sync, shell or other
	Serial  string `json:"serial,omitempty"`
	Command string `json:"command,omitempty"`
}

// What a network sensor saw.
const (
	Connection = "connection"
	Lookup     = "dns"
	Handshake  = "tls"
	Signature  = "alert"
	Honeypot   = "honeypot" // a touch on a honeypot
)

// LongName is the note on a looked up name long enough to be carrying data.
const LongName = "long name"

// Flow is one connection, as a firewall, flow log or network sensor saw it.
type Flow struct {
	Destination string `json:"destination"`
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	// Action is allowed or dropped, when a firewall log says. Of a sensor event
	// it is what was seen, such as Lookup.
	Action string `json:"action,omitempty"`
	// Object is the name looked up, or that a TLS client asked for.
	Object string `json:"object,omitempty"`
	// Note is the signature that matched, what is wrong with a certificate,
	// LongName, or what was done to a honeypot.
	Note string `json:"note,omitempty"`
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
	// Reason is why something was refused. Algorithm and KeyID are what a token
	// claimed about itself, never the token.
	Reason    string `json:"reason,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
	KeyID     string `json:"keyId,omitempty"`
	// Flag says what was wrong with a text an AI application recorded, and Note
	// is the part that showed it. The rest of the text is not kept.
	Flag string `json:"flag,omitempty"`
	Note string `json:"note,omitempty"`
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
	// The headers that give the length of the request body, when the log has them.
	ContentLength    string `json:"contentLength,omitempty"`
	TransferEncoding string `json:"transferEncoding,omitempty"`
	// ContentType is what the client said the body was. A multipart boundary is
	// left out, because it is different every time.
	ContentType string `json:"contentType,omitempty"`
	// BodyShape is how the body was written, where our web firewall read it:
	// "json-escape" and "multipart-odd", comma-separated. Empty when the body was
	// not read or nothing in it stood out.
	BodyShape string `json:"bodyShape,omitempty"`
	// Firewall is what our web firewall did with the request, "flagged" or
	// "refused" or "limited", and FirewallRules the ids of the rules that matched.
	Firewall      string `json:"firewall,omitempty"`
	FirewallRules string `json:"firewallRules,omitempty"`
	// Trap says the request used a decoy our web firewall serves: "page" or
	// "login".
	Trap string `json:"trap,omitempty"`
	// Elapsed is how long the server took to answer, in milliseconds. Zero when the log does not say.
	Elapsed int64 `json:"elapsedMs,omitempty"`
	// Malformed holds the request line when it was not valid HTTP. Method and Path are then empty.
	Malformed string `json:"malformed,omitempty"`
}
