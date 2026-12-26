// Package entralog reads Microsoft 365 records, one JSON object per line: Entra
// sign-ins and directory changes, as Microsoft Graph or a diagnostic export
// writes them, and the unified audit log's mail changes.
package entralog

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

const maxText = 200 // bytes kept of any one text

// Actions of the events that are kept. Sign-ins are also read by the password
// rules, so they are named as other sign-ins are.
const (
	SignIn        = "sign-in"
	DeviceCode    = "device-code-sign-in"
	Consent       = "app-consent"
	AppCredential = "app-credential-added"
	Forwarding    = "mail-forwarding"
)

// Sign-in errors that mean the password was wrong or the account is no use. Any
// other error, such as a request for a second factor, means the password was
// right, and counting it as a failure would hide that.
var failures = map[float64]bool{50034: true, 50053: true, 50126: true}

type person struct {
	Name    string `json:"userPrincipalName"`
	Address string `json:"ipAddress"`
}

type record struct {
	// Sign-ins.
	Created string `json:"createdDateTime"`
	User    string `json:"userPrincipalName"`
	Address string `json:"ipAddress"`
	Status  *struct {
		Code float64 `json:"errorCode"`
	} `json:"status"`
	Protocol string `json:"authenticationProtocol"`
	Transfer string `json:"originalTransferMethod"`

	// Directory changes.
	Activity string `json:"activityDisplayName"`
	At       string `json:"activityDateTime"`
	Result   string `json:"result"`
	By       struct {
		User *person `json:"user"`
		App  *struct {
			Name string `json:"displayName"`
		} `json:"app"`
	} `json:"initiatedBy"`
	Targets []struct {
		Name string `json:"displayName"`
		UPN  string `json:"userPrincipalName"`
	} `json:"targetResources"`

	// The unified audit log.
	Creation   string `json:"CreationTime"`
	Operation  string `json:"Operation"`
	UserID     string `json:"UserId"`
	Client     string `json:"ClientIP"`
	Status2    string `json:"ResultStatus"`
	Parameters []struct {
		Name  string `json:"Name"`
		Value string `json:"Value"`
	} `json:"Parameters"`

	// A diagnostic export wraps the record in this.
	Properties *record `json:"properties"`
}

var leftOut = event.LeftOut("left out: not a record the rules use")

// Parse reads one record. The caller sets the event's Host to the tenant. A
// record that no rule would use is returned as an error, so it is counted as
// skipped and not stored.
func Parse(s string) (event.Event, error) {
	var r record
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		return event.Event{}, errors.New("not a Microsoft 365 record in one JSON object")
	}
	if r.Properties != nil {
		r = *r.Properties
	}
	switch {
	case r.Operation != "":
		return mail(r)
	case r.Activity != "":
		return change(r)
	case r.User != "" && r.Status != nil:
		return signIn(r)
	}
	return event.Event{}, leftOut
}

func signIn(r record) (event.Event, error) {
	app := &event.App{Action: SignIn, Result: event.Success}
	if code := r.Status.Code; code != 0 {
		if !failures[code] {
			return event.Event{}, leftOut
		}
		app.Result = event.Failure
	} else if strings.EqualFold(r.Protocol, "deviceCode") || strings.EqualFold(r.Transfer, "deviceCodeFlow") {
		app.Action = DeviceCode
	}
	e, err := build(r.Created, r.User, r.Address, app)
	if err == nil && !e.Source.IsValid() {
		return event.Event{}, event.LeftOut("left out: a sign-in with no address")
	}
	return e, err
}

func change(r record) (event.Event, error) {
	if !strings.EqualFold(r.Result, "success") {
		return event.Event{}, leftOut
	}
	app := &event.App{Result: event.Success}
	activity := strings.ToLower(r.Activity)
	switch {
	case activity == "consent to application":
		app.Action = Consent
	// "Add service principal credentials" and "Update application – Certificates
	// and secrets management", whichever dash is used.
	case activity == "add service principal credentials" || strings.Contains(activity, "certificates and secrets management"):
		app.Action = AppCredential
	default:
		return event.Event{}, leftOut
	}
	var by, address string
	switch {
	case r.By.User != nil && r.By.User.Name != "":
		by, address = r.By.User.Name, r.By.User.Address
	case r.By.App != nil:
		by = "app " + r.By.App.Name
	}
	if len(r.Targets) > 0 {
		app.Object = clean(r.Targets[0].Name)
	}
	return build(r.At, by, address, app)
}

func mail(r record) (event.Event, error) {
	values := map[string]string{}
	for _, p := range r.Parameters {
		values[strings.ToLower(p.Name)] = p.Value
	}
	var names []string
	switch strings.ToLower(r.Operation) {
	case "new-inboxrule", "set-inboxrule":
		names = []string{"forwardto", "forwardasattachmentto", "redirectto"}
	case "set-mailbox":
		names = []string{"forwardingsmtpaddress", "forwardingaddress"}
	default:
		return event.Event{}, leftOut
	}
	var to []string
	for _, name := range names {
		if v := values[name]; v != "" {
			to = append(to, v)
		}
	}
	if len(to) == 0 || strings.EqualFold(r.Status2, "failed") {
		return event.Event{}, leftOut
	}
	// The address may carry a port: 192.0.2.1:443 or [2001:db8::1]:443.
	address := r.Client
	if ap, err := netip.ParseAddrPort(address); err == nil {
		address = ap.Addr().String()
	}
	// This log gives UTC with no zone.
	when := r.Creation
	if !strings.HasSuffix(when, "Z") {
		when += "Z"
	}
	return build(when, r.UserID, address, &event.App{Action: Forwarding, Result: event.Success, Object: clean(strings.Join(to, ", "))})
}

func build(when, account, address string, app *event.App) (event.Event, error) {
	at, err := time.Parse(time.RFC3339, when)
	if err != nil {
		return event.Event{}, errors.New("the time must look like 2026-12-24T19:13:12Z")
	}
	if account == "" {
		return event.Event{}, event.LeftOut("left out: no account")
	}
	e := event.Event{Time: at.UTC(), Kind: event.KindApp, User: clean(strings.ToLower(account)), App: app}
	if a, err := netip.ParseAddr(address); err == nil && !a.IsLoopback() {
		e.Source = a.Unmap().WithZone("")
	}
	return e, nil
}

func clean(s string) string {
	s = mask.Text(s)
	if len(s) <= maxText {
		return s
	}
	end := maxText
	for !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}
