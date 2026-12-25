// Package cloudlog reads a cloud provider's audit log, one record per line. It
// reads AWS CloudTrail.
package cloudlog

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/mask"
)

const maxText = 500 // bytes kept of any one text

// record is what is read from a CloudTrail record. The parameters of a call and
// its answer can hold secrets, so they are never read.
type record struct {
	Time     string `json:"eventTime"`
	Service  string `json:"eventSource"`
	Name     string `json:"eventName"`
	Region   string `json:"awsRegion"`
	Source   string `json:"sourceIPAddress"`
	Agent    string `json:"userAgent"`
	Error    string `json:"errorCode"`
	Identity struct {
		Type      string `json:"type"`
		ARN       string `json:"arn"`
		Principal string `json:"principalId"`
		User      string `json:"userName"`
		KeyID     string `json:"accessKeyId"`
		InvokedBy string `json:"invokedBy"`
		Session   struct {
			Issuer struct {
				User string `json:"userName"`
			} `json:"sessionIssuer"`
		} `json:"sessionContext"`
	} `json:"userIdentity"`
}

// Parse reads one CloudTrail record. The caller sets the event's Host to the name
// of the cloud account. Errors never quote the line.
//
// An event has no source when AWS made the call itself, on someone's behalf, so
// that no rule takes an AWS service for a new place.
func Parse(text string) (event.Event, error) {
	var r record
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		return event.Event{}, errors.New("not a CloudTrail record in one JSON object")
	}
	at, err := time.Parse(time.RFC3339, r.Time)
	if err != nil {
		return event.Event{}, errors.New("eventTime is missing")
	}
	if r.Service == "" || r.Name == "" {
		return event.Event{}, errors.New("eventSource or eventName is missing")
	}
	c := &event.Cloud{
		Action: clean(strings.TrimSuffix(r.Service, ".amazonaws.com") + ":" + r.Name),
		Result: event.Success, Error: clean(r.Error), Region: clean(r.Region), UserAgent: clean(r.Agent),
		KeyID: short(r.Identity.KeyID),
	}
	switch {
	case strings.Contains(r.Error, "AccessDenied") || strings.Contains(r.Error, "Unauthorized"):
		c.Result = event.Denied
	case r.Error != "":
		c.Result = event.Failure
	}
	// Roles are named for the role, not for each session of it, so that what a
	// role usually does can be learned.
	id := r.Identity
	user := id.User
	switch {
	case id.Session.Issuer.User != "":
		user = "role/" + id.Session.Issuer.User
	case id.Type == "Root":
		user = "root"
	}
	for _, next := range []string{id.ARN, id.Principal, id.InvokedBy, "unknown"} {
		if user == "" {
			user = next
		}
	}
	e := event.Event{Time: at.UTC(), Kind: event.KindCloud, User: clean(user), Cloud: c}
	if a, err := netip.ParseAddr(r.Source); err == nil && id.InvokedBy == "" {
		e.Source = a.Unmap().WithZone("")
	}
	return e, nil
}

func clean(s string) string { return short(mask.Text(s)) }

func short(s string) string {
	if len(s) <= maxText {
		return s
	}
	end := maxText
	for !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}
