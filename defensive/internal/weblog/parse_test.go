package weblog

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

const good = `192.0.2.1 - - [24/Dec/2026:19:13:12 +0100] "GET /shop?id=7 HTTP/1.1" 200 512 "https://shop.example/" "Mozilla/5.0"`

func TestParse(t *testing.T) {
	at := time.Date(2026, 12, 24, 18, 13, 12, 0, time.UTC)
	tests := map[string]struct {
		line string
		want event.Event
	}{
		"ordinary": {good, event.Event{Source: netip.MustParseAddr("192.0.2.1"), Web: &event.Web{
			Method: "GET", Path: "/shop", Query: "id=7", Protocol: "HTTP/1.1", Status: 200, Bytes: 512, Referer: "https://shop.example/", UserAgent: "Mozilla/5.0"}}},
		"no size, referer or agent": {`192.0.2.1 - - [24/Dec/2026:18:13:12 +0000] "HEAD / HTTP/2.0" 304 - "-" "-"`,
			event.Event{Source: netip.MustParseAddr("192.0.2.1"), Web: &event.Web{Method: "HEAD", Path: "/", Protocol: "HTTP/2.0", Status: 304}}},
		"IPv6 and a user name with brackets and spaces": {`2001:db8::1 - a [x] b [24/Dec/2026:18:13:12 +0000] "GET / HTTP/1.1" 200 1 "-" "-"`,
			event.Event{Source: netip.MustParseAddr("2001:db8::1"), User: "a [x] b", Web: &event.Web{Method: "GET", Path: "/", Protocol: "HTTP/1.1", Status: 200, Bytes: 1}}},
		"IPv4 written as IPv6": {strings.Replace(good, "192.0.2.1", "::ffff:192.0.2.1", 1), event.Event{Source: netip.MustParseAddr("192.0.2.1"), Web: &event.Web{
			Method: "GET", Path: "/shop", Query: "id=7", Protocol: "HTTP/1.1", Status: 200, Bytes: 512, Referer: "https://shop.example/", UserAgent: "Mozilla/5.0"}}},
		"Apache and NGINX escapes": {`192.0.2.1 - - [24/Dec/2026:18:13:12 +0000] "GET /\"a\\b HTTP/1.1" 404 0 "-" "\x22x\x5C\x00"`,
			event.Event{Source: netip.MustParseAddr("192.0.2.1"), Web: &event.Web{Method: "GET", Path: `/"a\b`, Protocol: "HTTP/1.1", Status: 404, UserAgent: `"x\\x00`}}},
		"TLS sent to a plain port": {`192.0.2.1 - - [24/Dec/2026:18:13:12 +0000] "\x16\x03\x01" 400 150 "-" "-"`,
			event.Event{Source: netip.MustParseAddr("192.0.2.1"), Web: &event.Web{Status: 400, Bytes: 150, Malformed: `\x16\x03\x01`}}},
		"no request": {`192.0.2.1 - - [24/Dec/2026:18:13:12 +0000] "-" 408 0 "-" "-"`,
			event.Event{Source: netip.MustParseAddr("192.0.2.1"), Web: &event.Web{Status: 408}}},
		"whole address as target": {`192.0.2.1 - - [24/Dec/2026:18:13:12 +0000] "GET http://other.example/a?b HTTP/1.1" 404 0 "-" "-"`,
			event.Event{Source: netip.MustParseAddr("192.0.2.1"), Web: &event.Web{Method: "GET", Path: "/a", Query: "b", Protocol: "HTTP/1.1", Status: 404}}},
		"extra fields at the end": {`192.0.2.1 - - [24/Dec/2026:18:13:12 +0000] "GET / HTTP/1.1" 200 1 "-" "-" "10.0.0.1" 0.003`,
			event.Event{Source: netip.MustParseAddr("192.0.2.1"), Web: &event.Web{Method: "GET", Path: "/", Protocol: "HTTP/1.1", Status: 200, Bytes: 1}}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := Parse(tc.line)
			if err != nil {
				t.Fatal(err)
			}
			tc.want.Kind, tc.want.Time = event.KindWeb, at
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %+v %+v\nwant %+v %+v", got, got.Web, tc.want, tc.want.Web)
			}
		})
	}
}

func TestParseRejectsBrokenLines(t *testing.T) {
	for _, line := range []string{
		"", " ", "hello", good[:60], "{}",
		strings.Replace(good, "192.0.2.1", "client.example", 1),
		strings.Replace(good, "24/Dec", "99/Dec", 1),
		strings.Replace(good, " 200 ", " two ", 1),
		strings.Replace(good, " 512 ", " -5 ", 1),
		`192.0.2.1 - - [24/Dec/2026:18:13:12 +0000] "GET / HTTP/1.1`,
		`192.0.2.1 - - [24/Dec/2026:18:13:12 +0000] "GET / HTTP/1.1" 200 1 "-" "\`,
	} {
		if _, err := Parse(line); err == nil {
			t.Errorf("Parse(%q) succeeded, want an error", line)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(good)
	f.Add(`::1 - - [24/Dec/2026:18:13:12 +0000] "\x" 0 - "\" "\\"`)
	f.Fuzz(func(t *testing.T, line string) {
		e, err := Parse(line)
		if err == nil && (e.Web == nil || !e.Source.IsValid()) {
			t.Errorf("Parse(%q) = %+v without a source or a request", line, e)
		}
	})
}
