// Package netlog reads firewall and network flow logs: the lines Linux writes
// for an iptables or nftables log rule, or one JSON object per line.
package netlog

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/syslogtime"
)

// Network is the site that every flow is filed under, because a scan crosses
// machines. Which machine logged it is kept in the flow.
const Network = "network"

// Parse reads one line, such as
//
//	Dec 24 19:13:12 web1 kernel: IN=eth0 OUT= SRC=192.0.2.1 DST=192.0.2.2 PROTO=TCP SPT=5 DPT=22 SYN
//	{"time":"2026-12-24T19:13:12Z","source":"192.0.2.1","destination":"192.0.2.2","port":22,"protocol":"tcp","action":"dropped"}
//
// Log new connections only. Replies logged as traffic would look like a scan.
func Parse(line string) (event.Event, error) {
	var l struct {
		Time        string `json:"time"`
		Source      string `json:"source"`
		Destination string `json:"destination"`
		Port        int    `json:"port"`
		Protocol    string `json:"protocol"`
		Action      string `json:"action"`
	}
	var at time.Time
	if strings.HasPrefix(line, "{") {
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			return event.Event{}, errors.New("not a JSON object")
		}
		var err error
		if at, err = time.Parse(time.RFC3339, l.Time); err != nil {
			return event.Event{}, errors.New("time must look like 2026-12-24T19:13:12Z")
		}
	} else {
		var rest string
		var ok bool
		if at, rest, ok = syslogtime.Cut(line, time.Now()); !ok {
			return event.Event{}, errors.New("does not start with a time")
		}
		fields := map[string]string{}
		for _, part := range strings.Fields(rest) {
			if name, value, ok := strings.Cut(part, "="); ok {
				if _, seen := fields[name]; !seen {
					fields[name] = value
				}
			}
		}
		l.Source, l.Destination, l.Protocol = fields["SRC"], fields["DST"], fields["PROTO"]
		l.Port, _ = strconv.Atoi(fields["DPT"])
	}
	source, err1 := netip.ParseAddr(l.Source)
	destination, err2 := netip.ParseAddr(l.Destination)
	if err1 != nil || err2 != nil {
		return event.Event{}, errors.New("a source and destination address are needed")
	}
	// Only ports are scanned for, so pings and the like are left out.
	protocol := strings.ToLower(l.Protocol)
	if (protocol != "tcp" && protocol != "udp") || l.Port < 1 || l.Port > 65535 {
		return event.Event{}, event.LeftOut("not a TCP or UDP connection to a port")
	}
	action := strings.ToLower(l.Action)
	if action != "allowed" && action != "dropped" {
		action = ""
	}
	return event.Event{Time: at.UTC(), Kind: event.KindNet, Source: source.Unmap().WithZone(""), Host: Network,
		Flow: &event.Flow{Destination: destination.Unmap().WithZone("").String(), Port: l.Port, Protocol: protocol, Action: action}}, nil
}
