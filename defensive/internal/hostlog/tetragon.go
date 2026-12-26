package hostlog

import (
	"cmp"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// Tetragon writes one JSON object to a line too. It runs as its own service
// with our policies (scripts/tetragon), and only its export file is read.

type tetragonProcess struct {
	Binary    string `json:"binary"`
	Arguments string `json:"arguments"`
	Flags     string `json:"flags"`
	UID       *int   `json:"uid"`
	User      struct {
		Name string `json:"name"`
	} `json:"user"`
}

type tetragonCall struct {
	Process tetragonProcess `json:"process"`
	Parent  tetragonProcess `json:"parent"`
	// Of a kprobe.
	Function string `json:"function_name"`
	Args     []struct {
		File *struct {
			Path string `json:"path"`
		} `json:"file_arg"`
		Sock *struct {
			Address string `json:"daddr"`
			Port    int    `json:"dport"`
		} `json:"sock_arg"`
	} `json:"args"`
}

type tetragonLine struct {
	Time   string        `json:"time"`
	Exec   *tetragonCall `json:"process_exec"`
	Kprobe *tetragonCall `json:"process_kprobe"`
}

var errUnused = errors.New("not a Tetragon event that is used")

// translate turns a Tetragon event into a line of our own form.
func (t tetragonLine) translate() (line, error) {
	call := cmp.Or(t.Exec, t.Kprobe)
	p := call.Process
	l := line{Time: t.Time, Program: p.Binary, Account: p.User.Name}
	if l.Account == "" && p.UID != nil {
		l.Account = strconv.Itoa(*p.UID)
	}
	if t.Exec != nil {
		// procFS marks what was already running when Tetragon started.
		if strings.Contains(p.Flags, "procFS") {
			return l, errUnused
		}
		l.Type, l.Parent = event.Process, call.Parent.Binary
		l.Command = strings.TrimSpace(p.Binary + " " + p.Arguments)
		return l, nil
	}
	for _, a := range call.Args {
		switch {
		case call.Function == "security_file_permission" && a.File != nil:
			l.Type, l.File = event.File, a.File.Path
			return l, nil
		case call.Function == "tcp_connect" && a.Sock != nil:
			// As with the collector, a machine talking to itself is left out.
			if to, err := netip.ParseAddr(a.Sock.Address); err == nil && to.Unmap().IsLoopback() {
				return l, errUnused
			}
			l.Type, l.Address, l.Port = event.Connect, a.Sock.Address, a.Sock.Port
			return l, nil
		}
	}
	return l, errUnused
}
