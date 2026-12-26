// Package sensorlog reads what a network sensor or honeypot writes: Suricata's
// EVE JSON, Zeek's conn, dns and ssl logs in JSON, and the JSON logs of Cowrie
// and OpenCanary. They run on their own, and only their output is read.
package sensorlog

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/mask"
	"github.com/sjgmdcx/artexxetra/defensive/internal/netlog"
)

const (
	maxName = 253 // a domain name is at most this long
	// A name this long may be carrying data, as may a label longer than
	// longLabel.
	longName  = 50
	longLabel = 30
)

var errOther = event.LeftOut("not a record that is used")

type record struct {
	// Suricata
	EventType string `json:"event_type"`
	Timestamp string `json:"timestamp"`
	SrcIP     string `json:"src_ip"`
	DestIP    string `json:"dest_ip"`
	DestPort  int    `json:"dest_port"`
	Protocol  string `json:"proto"`
	DNS       struct {
		Type    string `json:"type"`
		Name    string `json:"rrname"`
		Queries []struct {
			Name string `json:"rrname"`
		} `json:"queries"`
	} `json:"dns"`
	TLS struct {
		SNI     string `json:"sni"`
		Subject string `json:"subject"`
		Issuer  string `json:"issuerdn"`
	} `json:"tls"`
	Alert struct {
		Signature string `json:"signature"`
		Severity  int    `json:"severity"`
	} `json:"alert"`
	Flow struct {
		Start string `json:"start"`
	} `json:"flow"`
	TCP struct {
		FromClient string `json:"tcp_flags_ts"`
		FromServer string `json:"tcp_flags_tc"`
	} `json:"tcp"`

	// Zeek
	At         float64 `json:"ts"`
	Origin     string  `json:"id.orig_h"`
	Responder  string  `json:"id.resp_h"`
	Port       int     `json:"id.resp_p"`
	State      string  `json:"conn_state"`
	Query      string  `json:"query"`
	QueryType  string  `json:"qtype_name"`
	Server     string  `json:"server_name"`
	Cipher     string  `json:"cipher"`
	Validation string  `json:"validation_status"`

	honeypot honeypotRecord
}

// Parse reads one line. A TCP connection that was never accepted comes back as a
// net event, as a firewall would log it, so that scans are seen. Everything else
// is a sensor event.
func Parse(line string) (event.Event, error) {
	var r record
	if !strings.HasPrefix(line, "{") || !json.Valid([]byte(line)) {
		return event.Event{}, errors.New("not a JSON object")
	}
	// The two are read apart, as they use some names for different things.
	sensorErr := json.Unmarshal([]byte(line), &r)
	if json.Unmarshal([]byte(line), &r.honeypot) == nil && r.isHoneypot() {
		return honeypot(r)
	}
	if sensorErr != nil {
		return event.Event{}, errors.New("not a record that could be read")
	}
	flow := &event.Flow{Protocol: strings.ToLower(r.Protocol)}
	var at time.Time
	var source, destination string
	probe := false
	switch {
	case r.EventType != "":
		source, destination, flow.Port = r.SrcIP, r.DestIP, r.DestPort
		when := r.Timestamp
		switch r.EventType {
		case "flow":
			flow.Action, when = event.Connection, r.Flow.Start
			// The other end never sent SYN.
			probe = flow.Protocol == "tcp" && flags(r.TCP.FromClient)&syn != 0 && flags(r.TCP.FromServer)&syn == 0
		case "dns":
			if r.DNS.Type != "request" && r.DNS.Type != "query" {
				return event.Event{}, errOther
			}
			flow.Action, flow.Object = event.Lookup, r.DNS.Name
			if len(r.DNS.Queries) > 0 {
				flow.Object = r.DNS.Queries[0].Name
			}
		case "tls":
			flow.Action, flow.Object = event.Handshake, r.TLS.SNI
			if r.TLS.Subject != "" && r.TLS.Subject == r.TLS.Issuer {
				flow.Note = "self-signed certificate"
			}
		case "alert":
			// 3 and up are notes about protocols and policy.
			if r.Alert.Severity > 2 {
				return event.Event{}, errOther
			}
			flow.Action, flow.Note = event.Signature, short(r.Alert.Signature)
		default:
			return event.Event{}, errOther
		}
		var err error
		if at, err = time.Parse("2006-01-02T15:04:05.999999999-0700", when); err != nil {
			return event.Event{}, errors.New("the time could not be read")
		}
	case r.Origin != "":
		source, destination, flow.Port = r.Origin, r.Responder, r.Port
		switch {
		case r.State != "":
			flow.Action = event.Connection
			probe = flow.Protocol == "tcp" && (r.State == "S0" || r.State == "REJ")
		case r.Query != "":
			flow.Action, flow.Object = event.Lookup, r.Query
		case r.Cipher != "" || r.Server != "":
			flow.Action, flow.Object = event.Handshake, r.Server
			// Needs Zeek's validate-certs script. An unknown authority further
			// up a chain is not counted.
			if status := strings.ReplaceAll(r.Validation, "-", " "); status == "self signed certificate" {
				flow.Note = "self-signed certificate"
			}
		default:
			return event.Event{}, errOther
		}
		if r.At <= 0 || r.At > 1e11 {
			return event.Event{}, errors.New("the time must be in seconds. Use Zeek's JSON logs")
		}
		seconds, part := math.Modf(r.At)
		at = time.Unix(int64(seconds), int64(part*1e9))
	default:
		return event.Event{}, errOther
	}
	if flow.Action == event.Lookup {
		// Lookups of addresses' names are long and ordinary.
		flow.Object = strings.TrimSuffix(strings.ToLower(flow.Object), ".")
		if flow.Object == "" || r.QueryType == "PTR" || strings.HasSuffix(flow.Object, ".arpa") {
			return event.Event{}, errOther
		}
		if len(flow.Object) >= longName {
			flow.Note = event.LongName
			flow.Object = fingerprint(flow.Object)
		}
	}
	flow.Object = short(flow.Object)
	from, err1 := netip.ParseAddr(source)
	to, err2 := netip.ParseAddr(destination)
	if err1 != nil || err2 != nil || flow.Port < 0 || flow.Port > 65535 {
		return event.Event{}, errors.New("a source and destination address are needed")
	}
	flow.Destination = to.Unmap().WithZone("").String()
	e := event.Event{Time: at.UTC(), Kind: event.KindSensor, Source: from.Unmap().WithZone(""), Host: netlog.Network, Flow: flow}
	if probe {
		e.Kind, flow.Action = event.KindNet, "dropped"
	}
	return e, nil
}

// honeypot reads a touch on a honeypot.
func honeypot(r record) (event.Event, error) {
	source, destination, port, done, at, err := what(r)
	if errors.Is(err, errOther) {
		return event.Event{}, err
	}
	if err != nil {
		return event.Event{}, errors.New("the time could not be read")
	}
	from, err := netip.ParseAddr(source)
	if err != nil || port < 0 || port > 65535 {
		return event.Event{}, errors.New("a source address is needed")
	}
	flow := &event.Flow{Protocol: "tcp", Port: port, Action: event.Honeypot, Note: detail(done)}
	if to, err := netip.ParseAddr(destination); err == nil {
		flow.Destination = to.Unmap().WithZone("").String()
	}
	return event.Event{Time: at.UTC(), Kind: event.KindSensor, Source: from.Unmap().WithZone(""), Host: netlog.Network, Flow: flow}, nil
}

const syn = 0x02

// fingerprint replaces each long label with its start and a hash of it. Names
// stay different from each other, without keeping what they carry.
func fingerprint(name string) string {
	labels := strings.Split(name, ".")
	for i, label := range labels {
		if len(label) > longLabel {
			sum := sha256.Sum256([]byte(label))
			labels[i] = fmt.Sprintf("%s~%x", label[:6], sum[:6])
		}
	}
	return strings.Join(labels, ".")
}

// flags reads Suricata's two hex digits.
func flags(text string) (bits int) {
	for _, c := range text {
		bits = bits<<4 | max(0, strings.IndexRune("0123456789abcdef", c))
	}
	return bits
}

// short masks secrets in a text someone else chose, and cuts it.
func short(text string) string {
	text = mask.Text(text)
	if len(text) > maxName {
		text = strings.ToValidUTF8(text[:maxName], "")
	}
	return text
}
