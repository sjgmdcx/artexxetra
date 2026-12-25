// Package weblog reads web server access logs and stores each request as an event.
package weblog

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/mask"
)

const timeLayout = "02/Jan/2006:15:04:05 -0700"

var errFormat = errors.New("not in the combined log format")

// Parse reads one line in the NGINX and Apache combined format:
//
//	192.0.2.1 - user [24/Dec/2026:19:13:12 +0000] "GET /path HTTP/1.1" 200 123 "referer" "agent"
//
// The format does not name the site, so the caller sets the event's Host.
func Parse(line string) (event.Event, error) {
	// Logs can hold any bytes, but the store and the API need valid text.
	line = strings.ToValidUTF8(line, "\uFFFD")

	if strings.HasPrefix(line, "{") {
		return parseJSON(line)
	}

	address, rest, ok := strings.Cut(line, " ")
	if !ok {
		return event.Event{}, errFormat
	}
	source, err := netip.ParseAddr(address)
	if err != nil {
		return event.Event{}, errors.New("does not start with an IP address")
	}
	// The user name is free text and may contain spaces, so find the time by its brackets.
	_, rest, ok = strings.Cut(rest, " ")
	if !ok {
		return event.Event{}, errFormat
	}
	user, rest, ok := cutTime(rest)
	if !ok {
		return event.Event{}, errFormat
	}
	stamp, rest, ok := strings.Cut(rest, "] ")
	if !ok {
		return event.Event{}, errFormat
	}
	at, err := time.Parse(timeLayout, stamp)
	if err != nil {
		return event.Event{}, errors.New("time is not valid")
	}
	request, rest, ok := quoted(rest)
	if !ok {
		return event.Event{}, errFormat
	}
	numbers, rest, ok := strings.Cut(strings.TrimPrefix(rest, " "), ` "`)
	if !ok {
		return event.Event{}, errFormat
	}
	statusText, bytesText, _ := strings.Cut(numbers, " ")
	status, err := strconv.Atoi(statusText)
	if err != nil || status < 0 || status > 999 {
		return event.Event{}, errors.New("status is not valid")
	}
	var bytes int64
	if bytesText != "-" {
		if bytes, err = strconv.ParseInt(bytesText, 10, 64); err != nil || bytes < 0 {
			return event.Event{}, errors.New("size is not valid")
		}
	}
	referer, rest, ok := quoted(`"` + rest)
	if !ok {
		return event.Event{}, errFormat
	}
	// Some sites log more fields after the User-Agent. They are not needed.
	agent, _, ok := quoted(strings.TrimPrefix(rest, " "))
	if !ok {
		return event.Event{}, errFormat
	}

	web := &event.Web{Status: status, Bytes: bytes, Referer: mask.Text(dash(referer)), UserAgent: dash(agent)}
	setRequest(web, request)
	return event.Event{
		Time:   at.UTC(),
		Kind:   event.KindWeb,
		Source: source.Unmap().WithZone(""),
		User:   dash(user),
		Web:    web,
	}, nil
}

// cutTime splits "user [time] ..." at the first bracket that opens a valid time.
func cutTime(s string) (user, rest string, ok bool) {
	for from := 0; ; {
		i := strings.Index(s[from:], " [")
		if i < 0 {
			return "", "", false
		}
		i += from
		rest = s[i+2:]
		if len(rest) > len(timeLayout) && rest[len(timeLayout)] == ']' {
			return s[:i], rest, true
		}
		from = i + 2
	}
}

// quoted reads a value in double quotes and undoes the server's escaping of
// printable characters. Other escapes, such as \x00, stay as the server wrote them.
func quoted(s string) (value, rest string, ok bool) {
	if !strings.HasPrefix(s, `"`) {
		return "", "", false
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == '"':
			return b.String(), s[i+1:], true
		case s[i] == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\'):
			i++
			b.WriteByte(s[i])
		case s[i] == '\\' && i+3 < len(s) && s[i+1] == 'x':
			if c, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil && c >= 0x20 && c < 0x7f {
				b.WriteByte(byte(c))
				i += 3
				continue
			}
			b.WriteByte('\\')
		default:
			b.WriteByte(s[i])
		}
	}
	return "", "", false
}

func setRequest(web *event.Web, request string) {
	method, target, ok := strings.Cut(request, " ")
	if !ok || method == "" {
		web.Malformed = mask.Text(dash(request))
		return
	}
	if i := strings.LastIndexByte(target, ' '); i >= 0 && strings.HasPrefix(target[i+1:], "HTTP/") {
		target, web.Protocol = target[:i], target[i+1:]
	}
	// A client may send the whole address instead of only the path.
	if !strings.HasPrefix(target, "/") {
		if u, err := url.Parse(target); err == nil && u.Host != "" {
			target = u.RequestURI()
		}
	}
	web.Method = method
	path, query, _ := strings.Cut(target, "?")
	// Addresses can carry tokens and passwords, which must not be stored.
	web.Path, web.Query = mask.Text(path), mask.Query(query)
}

func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}
