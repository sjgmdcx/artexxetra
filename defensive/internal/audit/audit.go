// Package audit turns the records of the Linux audit log into the host events
// ARTEXXETRA collects. It reads only records made by the rules from Rules,
// which it knows by their keys, so it needs no table of system call numbers.
package audit

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/mask"
)

// The keys that mark our audit rules.
const (
	keyExec    = "ax-exec"
	keyWrite   = "ax-write"
	keyConnect = "ax-connect"
)

const (
	// Limits that keep a hostile or broken log from using up memory.
	maxPending  = 1000
	maxRecords  = 200
	maxPrograms = 20_000
	maxCommand  = 4000
)

// Where an intruder sets up a way back in or takes more rights.
var sensitive = []string{
	"/etc/passwd", "/etc/sudoers", "/etc/sudoers.d/", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/",
	"/etc/crontab", "/etc/cron.d/", "/etc/cron.daily/", "/etc/cron.hourly/", "/etc/cron.weekly/", "/etc/cron.monthly/",
	"/etc/periodic/", "/var/spool/cron/", "/etc/systemd/system/", "/usr/local/lib/systemd/", "/etc/init.d/",
	"/etc/local.d/", "/etc/rc.local", "/etc/profile", "/etc/profile.d/", "/etc/ld.so.preload",
}

// Watched returns which of the files and directories worth watching are on this
// machine. A directory ends in a slash. root is the top of the file system, and
// is only different in tests. auditd refuses a rule for a directory that is not
// there, so a home that gains its first key later needs the rules loaded again.
func Watched(root string) []string {
	var found []string
	for _, name := range sensitive {
		// A file that does not exist yet can be watched if its directory does.
		at := filepath.Join(root, name)
		if !strings.HasSuffix(name, "/") {
			at = filepath.Dir(at)
		}
		if info, err := os.Stat(at); err == nil && info.IsDir() {
			found = append(found, name)
		}
	}
	homes, _ := filepath.Glob(filepath.Join(root, "home", "*", ".ssh"))
	for _, dir := range append([]string{filepath.Join(root, "root", ".ssh")}, homes...) {
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
			continue
		}
		name, err := filepath.Rel(root, dir)
		if err == nil && !strings.ContainsAny(name, " \t\r\n\"'") {
			found = append(found, "/"+filepath.ToSlash(name)+"/")
		}
	}
	return found
}

// Rules returns the audit rules the collector needs, with a watch on each web
// root for files written there, and on each of watched.
func Rules(webRoots, watched []string) (string, error) {
	var b strings.Builder
	b.WriteString("# Audit rules for the ARTEXXETRA collector. They cover 64-bit programs.\n")
	fmt.Fprintf(&b, "-a always,exit -F arch=b64 -S execve,execveat -F key=%s\n", keyExec)
	fmt.Fprintf(&b, "-a always,exit -F arch=b64 -S connect -F key=%s\n", keyConnect)
	for _, root := range webRoots {
		if !path.IsAbs(root) || strings.ContainsAny(root, " \t\r\n\"'") {
			return "", fmt.Errorf("a web root must be a full path without spaces or quotes: %q", root)
		}
		fmt.Fprintf(&b, "-a always,exit -F arch=b64 -F dir=%s -F perm=wa -F success=1 -F key=%s\n", path.Clean(root), keyWrite)
	}
	for _, name := range watched {
		field := "path"
		if strings.HasSuffix(name, "/") {
			field = "dir"
		}
		fmt.Fprintf(&b, "-a always,exit -F arch=b64 -F %s=%s -F perm=wa -F success=1 -F key=%s\n", field, path.Clean(name), keyWrite)
	}
	return b.String(), nil
}

// Line is one event in the form the server reads.
type Line struct {
	Time    string `json:"time"`
	Type    string `json:"type"`
	Program string `json:"program"`
	Parent  string `json:"parent,omitempty"`
	Command string `json:"command,omitempty"`
	File    string `json:"file,omitempty"`
	Name    string `json:"name,omitempty"`
	Address string `json:"address,omitempty"`
	Port    int    `json:"port,omitempty"`
	Account string `json:"account,omitempty"`
}

// JSON returns the line without its ending.
func (l Line) JSON() []byte {
	b, _ := json.Marshal(l) // only strings and numbers, so it can't fail
	return b
}

type record struct {
	kind   string
	fields map[string]string
}

type pending struct {
	at      time.Time
	start   int64 // where its first record begins in the log
	records []record
}

// Assembler joins the records of each event, which the log writes one a line.
type Assembler struct {
	// Parent returns the program a running process has, for one not seen
	// starting. Account returns a user's name. Either may be nil.
	Parent  func(pid int) string
	Account func(uid string) string
	// Self is a process whose own activity is left out.
	Self int

	open     map[string]*pending
	order    []string
	programs map[int]string // by process
}

// Add takes one line that begins at offset, and returns the events it completes.
func (a *Assembler) Add(text string, offset int64) []Line {
	// An enriched log repeats some fields in words, after this separator.
	text, _, _ = strings.Cut(text, "\x1d")
	kind, id, at, fields, ok := parse(text)
	if !ok {
		return nil
	}
	p := a.open[id]
	if p == nil {
		if kind != "SYSCALL" {
			return nil // of an event we are not collecting, or already finished
		}
		if a.open == nil {
			a.open = map[string]*pending{}
		}
		p = &pending{at: at, start: offset}
		a.open[id] = p
		a.order = append(a.order, id)
	}
	// These are the last records of an event.
	if kind == "PROCTITLE" || kind == "EOE" {
		return a.finish(id)
	}
	if len(p.records) < maxRecords {
		p.records = append(p.records, record{kind, fields})
	}
	if len(a.open) > maxPending {
		return a.finish(a.order[0])
	}
	return nil
}

// Flush returns the events still waiting for their last record. Use it when the
// log has been quiet, as the rest of them is not coming.
func (a *Assembler) Flush() []Line {
	var lines []Line
	for len(a.order) > 0 {
		lines = append(lines, a.finish(a.order[0])...)
	}
	return lines
}

// Waiting returns where the earliest unfinished event begins, so that reading
// can start there again after a restart.
func (a *Assembler) Waiting() (offset int64, waiting bool) {
	if len(a.order) == 0 {
		return 0, false
	}
	return a.open[a.order[0]].start, true
}

func (a *Assembler) finish(id string) []Line {
	p := a.open[id]
	delete(a.open, id)
	if i := slices.Index(a.order, id); i >= 0 {
		a.order = slices.Delete(a.order, i, i+1)
	}
	if p == nil || len(p.records) == 0 || p.records[0].kind != "SYSCALL" {
		return nil
	}
	call := p.records[0].fields
	pid, _ := strconv.Atoi(call["pid"])
	ppid, _ := strconv.Atoi(call["ppid"])
	program := decode(call["exe"])
	if program == "" || a.Self != 0 && pid == a.Self {
		return nil
	}
	line := Line{Time: p.at.UTC().Format(time.RFC3339Nano), Program: program}
	if a.Account != nil {
		line.Account = a.Account(call["uid"])
	}

	switch decode(call["key"]) {
	case keyExec:
		parent := a.programOf(ppid)
		a.remember(pid, program)
		if call["success"] != "yes" {
			return nil
		}
		line.Type, line.Parent, line.Command = event.Process, parent, command(p.records)
		return []Line{line}
	case keyWrite:
		a.remember(pid, program)
		if call["success"] != "yes" {
			return nil
		}
		line.Type = event.File
		var cwd string
		for _, r := range p.records {
			if r.kind == "CWD" {
				cwd = decode(r.fields["cwd"])
			}
		}
		var lines []Line
		for _, r := range p.records {
			if r.kind != "PATH" || r.fields["nametype"] != "CREATE" && r.fields["nametype"] != "NORMAL" {
				continue
			}
			name := decode(r.fields["name"])
			if name == "" || strings.HasSuffix(name, "/") {
				continue
			}
			if !path.IsAbs(name) {
				name = path.Join(cwd, name)
			}
			line.File = name
			lines = append(lines, line)
		}
		return lines
	case keyConnect:
		a.remember(pid, program)
		for _, r := range p.records {
			if r.kind != "SOCKADDR" {
				continue
			}
			to, ok := sockaddr(r.fields["saddr"])
			// Name lookups connect to port 0 or 65535 only to choose an address,
			// and send nothing.
			if !ok || to.Port() == 0 || to.Port() == 65535 || to.Addr().IsLoopback() || to.Addr().IsUnspecified() {
				continue
			}
			line.Type, line.Address, line.Port = event.Connect, to.Addr().String(), int(to.Port())
			return []Line{line}
		}
	}
	return nil
}

func (a *Assembler) programOf(pid int) string {
	if program, ok := a.programs[pid]; ok {
		return program
	}
	if a.Parent != nil {
		return a.Parent(pid)
	}
	return ""
}

func (a *Assembler) remember(pid int, program string) {
	if a.programs == nil || len(a.programs) >= maxPrograms {
		a.programs = map[int]string{}
	}
	a.programs[pid] = program
}

// command joins a program's arguments, quoting those with spaces. Secrets are
// masked here, so that they don't leave the machine.
func command(records []record) string {
	args := map[string]string{}
	count := 0
	for _, r := range records {
		if r.kind != "EXECVE" {
			continue
		}
		if n, err := strconv.Atoi(r.fields["argc"]); err == nil {
			count = n
		}
		for name, value := range r.fields {
			args[name] = value
		}
	}
	var b strings.Builder
	for i := 0; i < count && b.Len() < maxCommand; i++ {
		name := "a" + strconv.Itoa(i)
		value, ok := args[name]
		text := decode(value)
		if !ok {
			// A long argument is split into numbered parts.
			var parts strings.Builder
			for part := 0; parts.Len() < maxCommand; part++ {
				value, ok := args[name+"["+strconv.Itoa(part)+"]"]
				if !ok {
					break
				}
				parts.WriteString(value)
			}
			text = decode(parts.String())
		}
		if i > 0 {
			b.WriteByte(' ')
		}
		if strings.ContainsAny(text, " \t\n\"") {
			text = strconv.Quote(text)
		}
		b.WriteString(text)
	}
	s := mask.Text(b.String())
	if len(s) > maxCommand {
		s = strings.ToValidUTF8(s[:maxCommand], "")
	}
	return s
}

// parse splits a line such as
//
//	type=SYSCALL msg=audit(1766603592.123:45): pid=7 exe="/bin/sh"
func parse(text string) (kind, id string, at time.Time, fields map[string]string, ok bool) {
	// A log that passed through a dispatcher names the machine first.
	if strings.HasPrefix(text, "node=") {
		_, text, _ = strings.Cut(text, " ")
	}
	rest, found := strings.CutPrefix(text, "type=")
	if !found {
		return
	}
	kind, rest, found = strings.Cut(rest, " msg=audit(")
	if !found {
		return
	}
	stamp, rest, found := strings.Cut(rest, "):")
	if !found {
		return
	}
	seconds, serial, found := strings.Cut(stamp, ":")
	whole, fraction, _ := strings.Cut(seconds, ".")
	s, err := strconv.ParseInt(whole, 10, 64)
	ms, err2 := strconv.ParseInt(fraction, 10, 64)
	if !found || err != nil || err2 != nil {
		return
	}
	fields = map[string]string{}
	// Values never hold spaces: text that could is quoted without them, or in hex.
	// A forged field in a file name or argument is therefore inside one value.
	for _, part := range strings.Fields(rest) {
		if name, value, found := strings.Cut(part, "="); found {
			if _, seen := fields[name]; !seen {
				fields[name] = value
			}
		}
	}
	return kind, stamp + "/" + serial, time.Unix(s, ms*int64(time.Millisecond)), fields, true
}

// decode returns the text of a value, which the kernel writes in quotes, or in
// hex when it holds spaces, quotes or control characters.
func decode(value string) string {
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		return value[1 : len(value)-1]
	}
	if value == "(null)" {
		return ""
	}
	if b, err := hex.DecodeString(value); err == nil {
		return strings.ToValidUTF8(strings.ReplaceAll(string(b), "\x00", " "), "\uFFFD")
	}
	return value
}

// sockaddr reads an internet address as the kernel holds it. Other kinds, such
// as local sockets, are not network connections.
func sockaddr(value string) (netip.AddrPort, bool) {
	b, err := hex.DecodeString(value)
	if err != nil || len(b) < 8 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(b[2:4])
	switch {
	case b[0] == 2 && b[1] == 0:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), port), true
	case b[0] == 10 && b[1] == 0 && len(b) >= 24:
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])).Unmap(), port), true
	}
	return netip.AddrPort{}, false
}
