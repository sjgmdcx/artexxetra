package cloudlog

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// gcpEntry is what is read from one Google Cloud audit log entry, as Cloud
// Logging exports it in JSON lines. The request and the answer are never read.
type gcpEntry struct {
	Time    string `json:"timestamp"`
	Payload struct {
		Type    string `json:"@type"`
		Method  string `json:"methodName"`
		Service string `json:"serviceName"`
		Auth    struct {
			Principal string `json:"principalEmail"`
		} `json:"authenticationInfo"`
		Meta struct {
			IP    string `json:"callerIp"`
			Agent string `json:"callerSuppliedUserAgent"`
		} `json:"requestMetadata"`
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
	} `json:"protoPayload"`
}

// gRPC status codes that say the caller was refused, as against a call that
// failed for another reason.
const (
	gcpPermissionDenied = 7
	gcpUnauthenticated  = 16
)

// ParseGCP reads one Google Cloud audit log entry. The caller sets the event's
// Host to the name of the project. Errors never quote the line.
//
// Google's own services call on a person's behalf without an address, so no
// rule takes them for a new place.
func ParseGCP(text string) (event.Event, error) {
	var g gcpEntry
	if err := json.Unmarshal([]byte(text), &g); err != nil {
		return event.Event{}, errors.New("not a Google Cloud audit log entry in one JSON object")
	}
	p := g.Payload
	if !strings.Contains(p.Type, "google.cloud.audit.AuditLog") {
		return event.Event{}, errors.New("not a Google Cloud audit log entry in one JSON object")
	}
	at, err := time.Parse(time.RFC3339, g.Time)
	if err != nil || p.Method == "" || p.Service == "" {
		return event.Event{}, errors.New("timestamp, serviceName or methodName is missing")
	}
	// The method is named in full, such as google.iam.admin.v1.CreateServiceAccountKey,
	// so only its last part is kept.
	method := p.Method[strings.LastIndex(p.Method, ".")+1:]
	service := strings.TrimSuffix(p.Service, ".googleapis.com")
	c := &event.Cloud{Action: clean("gcp:" + service + ":" + method), Result: event.Success, UserAgent: clean(p.Meta.Agent)}
	switch code := p.Status.Code; {
	case code == gcpPermissionDenied || code == gcpUnauthenticated:
		c.Result = event.Denied
	case code != 0:
		c.Result = event.Failure
	}
	if p.Status.Code != 0 {
		c.Error = strconv.Itoa(p.Status.Code)
	}
	user := p.Auth.Principal
	if user == "" {
		user = "unknown"
	}
	e := event.Event{Time: at.UTC(), Kind: event.KindCloud, User: clean(user), Cloud: c}
	if a, err := netip.ParseAddr(p.Meta.IP); err == nil {
		e.Source = a.Unmap().WithZone("")
	}
	return e, nil
}
