package sensorlog

import (
	"strings"
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// The lines are what Zeek 8 and Suricata 8 wrote for made-up traffic, shortened.
func TestALongNameIsMarkedAndNotKeptWhole(t *testing.T) {
	read := func(label string) *event.Flow {
		e, err := Parse(`{"ts":1798285227,"id.orig_h":"10.0.0.5","id.resp_h":"10.0.0.53","id.resp_p":53,"proto":"udp","query":"` + label + `.t.tunnel.example"}`)
		if err != nil {
			t.Fatal(err)
		}
		return e.Flow
	}
	a, b := read("j2wxgkiydb3u5pvzsa6ncmf73o2twgqt4zpiybp5xvyjekwv"), read("j2wxgkiydb3u5pvzsa6ncmf73o2twgqt4zpiybp5xvyjekww")
	if a.Note != event.LongName || a.Object == b.Object || len(a.Object) > 50 || !strings.HasPrefix(a.Object, "j2wxgk~") || !strings.HasSuffix(a.Object, ".t.tunnel.example") {
		t.Errorf("got %+v and %+v", a, b)
	}
}

func TestParse(t *testing.T) {
	tests := []struct {
		name, line           string
		kind                 event.Kind
		action, object, note string
		port                 int
	}{
		{"zeek probe", `{"ts":1798285227.961,"id.orig_h":"198.51.100.9","id.resp_h":"10.0.0.5","id.resp_p":1000,"proto":"tcp","conn_state":"REJ"}`, event.KindNet, "dropped", "", "", 1000},
		{"zeek connection", `{"ts":1798285227.974,"id.orig_h":"10.0.0.5","id.resp_h":"203.0.113.5","id.resp_p":443,"proto":"tcp","conn_state":"SF"}`, event.KindSensor, event.Connection, "", "", 443},
		{"zeek lookup", `{"ts":1798285227.956,"id.orig_h":"10.0.0.5","id.resp_h":"203.0.113.53","id.resp_p":53,"proto":"udp","query":"WWW.Example.com","qtype_name":"A"}`, event.KindSensor, event.Lookup, "www.example.com", "", 53},
		{"zeek handshake", `{"ts":1798285227.97,"id.orig_h":"10.0.0.5","id.resp_h":"203.0.113.5","id.resp_p":443,"version":"TLSv12","cipher":"TLS_X","server_name":"updates.beacon.example","validation_status":"self signed certificate"}`, event.KindSensor, event.Handshake, "updates.beacon.example", "self-signed certificate", 443},
		{"suricata probe", `{"timestamp":"2026-12-26T11:40:27.956094+0000","event_type":"flow","src_ip":"198.51.100.9","dest_ip":"10.0.0.5","dest_port":1022,"proto":"TCP","flow":{"start":"2026-12-26T11:40:27.961649+0000"},"tcp":{"tcp_flags_ts":"02","tcp_flags_tc":"14"}}`, event.KindNet, "dropped", "", "", 1022},
		{"suricata connection", `{"timestamp":"2026-12-26T11:40:28.000000+0000","event_type":"flow","src_ip":"10.0.0.5","dest_ip":"203.0.113.5","dest_port":443,"proto":"TCP","flow":{"start":"2026-12-26T11:40:27.961649+0000"},"tcp":{"tcp_flags_ts":"1b","tcp_flags_tc":"1b"}}`, event.KindSensor, event.Connection, "", "", 443},
		{"suricata lookup", `{"timestamp":"2026-12-26T11:40:27.956806+0000","event_type":"dns","src_ip":"10.0.0.5","dest_ip":"203.0.113.53","dest_port":53,"proto":"UDP","dns":{"version":3,"type":"request","queries":[{"rrname":"mail.example.org","rrtype":"A"}]}}`, event.KindSensor, event.Lookup, "mail.example.org", "", 53},
		{"suricata 7 lookup", `{"timestamp":"2026-12-26T11:40:27.956806+0000","event_type":"dns","src_ip":"10.0.0.5","dest_ip":"203.0.113.53","dest_port":53,"proto":"UDP","dns":{"type":"query","rrname":"mail.example.org"}}`, event.KindSensor, event.Lookup, "mail.example.org", "", 53},
		{"suricata handshake", `{"timestamp":"2026-12-26T11:40:27.975644+0000","event_type":"tls","src_ip":"10.0.0.5","dest_ip":"203.0.113.5","dest_port":443,"proto":"TCP","tls":{"subject":"CN=a","issuerdn":"CN=a","sni":"a.example"}}`, event.KindSensor, event.Handshake, "a.example", "self-signed certificate", 443},
		{"suricata alert", `{"timestamp":"2026-12-26T11:40:27.961840+0000","event_type":"alert","src_ip":"10.0.0.5","dest_ip":"203.0.113.5","dest_port":4444,"proto":"TCP","alert":{"signature":"LOCAL connection to port 4444","severity":1}}`, event.KindSensor, event.Signature, "", "LOCAL connection to port 4444", 4444},
	}
	for _, test := range tests {
		e, err := Parse(test.line)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		if f := e.Flow; e.Kind != test.kind || f.Action != test.action || f.Object != test.object || f.Note != test.note || f.Port != test.port || e.Time.Year() != 2026 {
			t.Errorf("%s: got %s %+v at %s", test.name, e.Kind, f, e.Time)
		}
	}
	for _, line := range []string{
		"", "not JSON", "{}",
		`{"event_type":"stats","timestamp":"2026-12-26T11:40:27.961840+0000"}`,
		`{"event_type":"alert","timestamp":"2026-12-26T11:40:27.961840+0000","src_ip":"10.0.0.5","dest_ip":"10.0.0.6","alert":{"signature":"SURICATA note","severity":3}}`,
		`{"ts":1798285227,"id.orig_h":"10.0.0.5","id.resp_h":"10.0.0.53","id.resp_p":53,"query":"5.0.0.10.in-addr.arpa","qtype_name":"PTR"}`,
		`{"ts":1798285227,"id.orig_h":"nowhere","id.resp_h":"10.0.0.53","conn_state":"SF"}`,
	} {
		if e, err := Parse(line); err == nil {
			t.Errorf("%q was read as %+v", line, e)
		}
	}
}
