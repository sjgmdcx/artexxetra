package weblog

import (
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/mask"
)

// parseJSON reads one request written as JSON, which can carry what the combined
// format can't: times in milliseconds and the headers that describe a body.
//
//	{"time":"2026-12-24T19:13:12.345Z","source":"192.0.2.1","method":"POST","uri":"/pay?x=1","protocol":"HTTP/1.1","status":"200","bytes":"5","elapsedMs":"842","contentLength":"3","transferEncoding":"","contentType":"application/json"}
//
// Numbers may be quoted, because that is how NGINX's variables are easiest to
// write. Errors never quote the line.
func parseJSON(line string) (event.Event, error) {
	var l struct {
		Time             string      `json:"time"`
		Source           string      `json:"source"`
		User             string      `json:"user"`
		Method           string      `json:"method"`
		URI              string      `json:"uri"`
		Protocol         string      `json:"protocol"`
		Status           json.Number `json:"status"`
		Bytes            json.Number `json:"bytes"`
		Referer          string      `json:"referer"`
		UserAgent        string      `json:"userAgent"`
		ContentLength    string      `json:"contentLength"`
		TransferEncoding string      `json:"transferEncoding"`
		ContentType      string      `json:"contentType"`
		BodyShape        string      `json:"bodyShape"`
		Firewall         string      `json:"firewall"`
		FirewallRules    string      `json:"firewallRules"`
		Trap             string      `json:"trap"`
		ElapsedMs        json.Number `json:"elapsedMs"`
	}
	if err := json.Unmarshal([]byte(line), &l); err != nil {
		return event.Event{}, errors.New("not a JSON object in the expected form")
	}
	at, err := time.Parse(time.RFC3339, l.Time)
	if err != nil {
		return event.Event{}, errors.New("time must look like 2026-12-24T19:13:12.345Z")
	}
	source, err := netip.ParseAddr(l.Source)
	if err != nil {
		return event.Event{}, errors.New("source must be an IP address")
	}
	status, err := l.Status.Int64()
	if err != nil || status < 0 || status > 999 {
		return event.Event{}, errors.New("status is not valid")
	}
	size, _ := l.Bytes.Int64()
	web := &event.Web{Status: int(status), Bytes: max(size, 0), Referer: mask.Text(dash(l.Referer)), UserAgent: dash(l.UserAgent),
		ContentLength: header(l.ContentLength), TransferEncoding: header(l.TransferEncoding),
		ContentType: header(boundary.ReplaceAllString(l.ContentType, `$1$2*$3`)), BodyShape: bodyShape(l.BodyShape)}
	if l.Firewall == "flagged" || l.Firewall == "refused" || l.Firewall == "limited" {
		web.Firewall, web.FirewallRules = l.Firewall, header(l.FirewallRules)
	}
	if l.Trap == "page" || l.Trap == "login" {
		web.Trap = l.Trap
	}
	if elapsed, err := l.ElapsedMs.Int64(); err == nil && elapsed > 0 {
		web.Elapsed = elapsed
	}
	request := l.Method + " " + l.URI
	if l.Protocol != "" {
		request += " " + l.Protocol
	}
	setRequest(web, request)
	return event.Event{Time: at.UTC(), Kind: event.KindWeb, Source: source.Unmap().WithZone(""), User: dash(l.User), Web: web}, nil
}

// bodyShape keeps only the shapes our web firewall writes, so a log line cannot
// put free text in the field.
func bodyShape(s string) string {
	var keep []string
	for _, shape := range strings.Split(s, ",") {
		if shape == "json-escape" || shape == "multipart-odd" {
			keep = append(keep, shape)
		}
	}
	return strings.Join(keep, ",")
}

// boundary finds the value of a multipart boundary, quoted or not. The rest of
// the header is kept as written, because how it is written can matter.
var boundary = regexp.MustCompile(`(?i)(boundary\s*=\s*)(?:(")[^"]*(")|[^;\s"]+)`)

// header keeps what a client sent in a short header, masked and limited.
func header(s string) string {
	s = strings.ToValidUTF8(mask.Text(dash(s)), "\uFFFD")
	if len(s) > 100 {
		s = strings.ToValidUTF8(s[:100], "")
	}
	return s
}
