// Package adlog reads the Security events of an Active Directory domain
// controller, one JSON object per line, as Winlogbeat or NXLog writes them.
package adlog

import (
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/mask"
)

const maxText = 200 // bytes kept of any one text

// Actions of the events that are kept.
const (
	SignIn       = "sign-in"
	Ticket       = "service-ticket"
	WeakTicket   = "service-ticket-rc4" // in the old cipher, which is quick to crack
	NoPreauth    = "ticket-no-preauth"
	Anonymous    = "anonymous-logon"
	Replication  = "replication"
	AdminAdded   = "admin-group-add"
	anonymousTag = "anonymous logon"

	// Certificate Services, from the Security log of the CA and its domain.
	CertMismatch     = "cert-identity-mismatch"  // a machine asked for a certificate for another name
	TemplateChanged  = "cert-template-changed"   // 4899
	TemplateSecurity = "cert-template-security"  // 4900: who may enrol or write changed
	CAPermissions    = "ca-permissions-changed"  // 4882
	CAManagers       = "ca-manager-changed"      // 4890: manager approval or enrolment agents
	CAConfig         = "ca-config-changed"       // 4891: policy, exit module, CRL settings
	AuditOff         = "ca-audit-filter-changed" // 4885
	RowsDeleted      = "ca-rows-deleted"         // 4896
)

// certActions are the Certificate Services events that name the actor and need no
// other field. Each one is kept as it is.
var certActions = map[string]string{"4882": CAPermissions, "4885": AuditOff, "4890": CAManagers,
	"4891": CAConfig, "4896": RowsDeleted, "4899": TemplateChanged, "4900": TemplateSecurity}

// Rights that let an account copy every password in the domain.
var replicationRights = []string{"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"}

var adminGroups = []string{"domain admins", "enterprise admins", "schema admins", "administrators", "account operators", "backup operators"}

// data holds the fields of the events that are read.
type data struct {
	Target     string `json:"TargetUserName"`
	Subject    string `json:"SubjectUserName"`
	Address    string `json:"IpAddress"`
	LogonType  any    `json:"LogonType"`
	Status     string `json:"Status"`
	Service    string `json:"ServiceName"`
	Encryption string `json:"TicketEncryptionType"`
	PreAuth    any    `json:"PreAuthType"`
	Properties string `json:"Properties"`
	// Certificate Services: who asked, the request's attributes and the name it asked for.
	Requester  string `json:"Requester"`
	Attributes string `json:"Attributes"`
	SAN        string `json:"SubjectAlternativeName"`
}

type line struct {
	// NXLog and the like put the fields at the top.
	ID      any    `json:"EventID"`
	Created string `json:"TimeCreated"`
	When    string `json:"EventTime"`
	data
	// Winlogbeat puts them under winlog.
	Timestamp string `json:"@timestamp"`
	Winlog    struct {
		ID   any  `json:"event_id"`
		Data data `json:"event_data"`
	} `json:"winlog"`
}

// text is a number or a string, as shippers differ.
func text(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

// Parse reads one event. The caller sets the event's Host to the domain
// controller or domain. An event that no rule would use is returned as an error,
// so it is counted as skipped and not stored.
func Parse(s string) (event.Event, error) {
	var l line
	if err := json.Unmarshal([]byte(s), &l); err != nil {
		return event.Event{}, errors.New("not a Windows event in one JSON object")
	}
	id, d, when := text(l.ID), l.data, l.Created
	if w := text(l.Winlog.ID); w != "" {
		id, d, when = w, l.Winlog.Data, l.Timestamp
	}
	if when == "" {
		when = l.When
	}
	at, err := time.Parse(time.RFC3339, when)
	if err != nil {
		return event.Event{}, errors.New("the time must look like 2026-12-24T19:13:12Z")
	}
	leftOut := event.LeftOut("left out: not an event the rules use")
	app := &event.App{Result: event.Success}
	// A ticket names the account as name@DOMAIN, and Windows ignores case.
	account, _, _ := strings.Cut(strings.ToLower(d.Target), "@")
	ok := d.Status == "" || d.Status == "0x0"
	needsSource := true
	switch id {
	case "4624":
		switch {
		case account == anonymousTag:
			app.Action = Anonymous
		case slices.Contains([]string{"2", "3", "8", "10"}, text(d.LogonType)):
			app.Action = SignIn
		default:
			return event.Event{}, leftOut
		}
	case "4625", "4771":
		app.Action, app.Result = SignIn, event.Failure
	case "4768":
		switch {
		case !ok:
			app.Action, app.Result = SignIn, event.Failure
		case text(d.PreAuth) == "0":
			app.Action = NoPreauth
		default:
			app.Action = SignIn
		}
	case "4769":
		service := strings.ToLower(d.Service)
		// Tickets for machines and for the domain itself are everyday traffic.
		if !ok || service == "" || service == "krbtgt" || strings.HasSuffix(service, "$") {
			return event.Event{}, leftOut
		}
		app.Action, app.Path = Ticket, clean(service)
		if e := strings.ToLower(d.Encryption); e == "0x17" || e == "0x18" {
			app.Action = WeakTicket
		}
	case "4887":
		// Only a machine asking for a certificate for another name is kept. Users
		// and their own names are left to the rules about templates.
		name := d.Requester
		if i := strings.LastIndex(name, `\`); i >= 0 {
			name = name[i+1:]
		}
		machine := strings.ToLower(strings.TrimSuffix(name, "$"))
		san := sanName(d.SAN, d.Attributes)
		if !strings.HasSuffix(name, "$") || machine == "" || san == "" || san == machine {
			return event.Event{}, leftOut
		}
		app.Action, app.Path, account, needsSource = CertMismatch, clean(san), machine, false
	case "4882", "4885", "4890", "4891", "4896", "4899", "4900":
		app.Action, account, needsSource = certActions[id], strings.ToLower(d.Subject), false
	case "4662":
		properties := strings.ToLower(d.Properties)
		if !slices.ContainsFunc(replicationRights, func(g string) bool { return strings.Contains(properties, g) }) {
			return event.Event{}, leftOut
		}
		app.Action, account, needsSource = Replication, strings.ToLower(d.Subject), false
	case "4728", "4732", "4756":
		if !slices.Contains(adminGroups, account) {
			return event.Event{}, leftOut
		}
		app.Action, app.Path, account, needsSource = AdminAdded, account, strings.ToLower(d.Subject), false
	default:
		return event.Event{}, leftOut
	}
	// Domain controllers replicate and machines sign in all day.
	if account == "" || strings.HasSuffix(account, "$") {
		return event.Event{}, leftOut
	}
	e := event.Event{Time: at.UTC(), Kind: event.KindApp, User: clean(account), App: app}
	if a, err := netip.ParseAddr(d.Address); err == nil && !a.IsLoopback() {
		e.Source = a.Unmap().WithZone("")
	} else if needsSource {
		return event.Event{}, event.LeftOut("left out: no other machine's address")
	}
	return e, nil
}

var (
	dnsName = regexp.MustCompile(`(?i)dns name\s*=\s*([^\s,;]+)`)
	samDNS  = regexp.MustCompile(`(?i)san\s*:\s*dns\s*=\s*([^\s,;]+)`)
)

// sanName gives the first label of the DNS name that a certificate asked for, in
// lower case, or "" when it names no DNS name. It reads the SAN line of the
// event, and the SAN in the request's attributes when that is all there is.
func sanName(san, attributes string) string {
	m := dnsName.FindStringSubmatch(san)
	if m == nil {
		m = samDNS.FindStringSubmatch(attributes)
	}
	if m == nil {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(m[1], "."))
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	label, _, _ := strings.Cut(host, ".")
	return label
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
