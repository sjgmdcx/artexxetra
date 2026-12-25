package audit

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/hostlog"
)

func feed(a *Assembler, log string) []Line {
	var lines []Line
	var offset int64
	for _, text := range strings.Split(strings.TrimSpace(log), "\n") {
		lines = append(lines, a.Add(text, offset)...)
		offset += int64(len(text)) + 1
	}
	return lines
}

func hexOf(s string) string { return strings.ToUpper(hex.EncodeToString([]byte(s))) }

func TestWebShellCommand(t *testing.T) {
	log := `
type=SYSCALL msg=audit(1766603592.123:45): arch=c000003e syscall=59 success=yes exit=0 ppid=700 pid=900 uid=33 comm="sh" exe="/usr/bin/dash" key="ax-exec"
type=EXECVE msg=audit(1766603592.123:45): argc=3 a0="sh" a1="-c" a2=` + hexOf("id; curl -u admin:hunter2 http://192.0.2.9/") + `
type=CWD msg=audit(1766603592.123:45): cwd="/var/www"
type=PROCTITLE msg=audit(1766603592.123:45): proctitle=7368`
	a := &Assembler{
		Parent:  func(int) string { return "/usr/sbin/php-fpm8.2" },
		Account: func(string) string { return "www-data" },
	}
	lines := feed(a, log)
	if len(lines) != 1 {
		t.Fatalf("got %d lines", len(lines))
	}
	got := lines[0]
	if got.Type != event.Process || got.Program != "/usr/bin/dash" || got.Parent != "/usr/sbin/php-fpm8.2" || got.Account != "www-data" ||
		!strings.HasPrefix(got.Command, `sh -c "id; curl`) || strings.Contains(got.Command, "hunter2") {
		t.Fatalf("got %+v", got)
	}
	// The server must be able to read what the collector writes.
	if _, err := hostlog.Parse(string(got.JSON())); err != nil {
		t.Fatal(err)
	}
}

func TestParentSeenStarting(t *testing.T) {
	a := &Assembler{}
	lines := feed(a, `
type=SYSCALL msg=audit(1766603592.000:1): success=yes ppid=1 pid=10 exe="/usr/sbin/nginx" key="ax-exec"
type=PROCTITLE msg=audit(1766603592.000:1): proctitle=00
type=SYSCALL msg=audit(1766603593.000:2): success=yes ppid=10 pid=11 exe="/bin/busybox" key="ax-exec"
type=PROCTITLE msg=audit(1766603593.000:2): proctitle=00`)
	if len(lines) != 2 || lines[1].Parent != "/usr/sbin/nginx" {
		t.Fatalf("got %+v", lines)
	}
}

func TestFileWrittenAndRenamed(t *testing.T) {
	lines := feed(&Assembler{}, `
type=SYSCALL msg=audit(1766603592.000:3): success=yes ppid=1 pid=12 exe="/usr/sbin/php-fpm" key="ax-write"
type=CWD msg=audit(1766603592.000:3): cwd="/var/www/html"
type=PATH msg=audit(1766603592.000:3): item=0 name="uploads/" nametype=PARENT
type=PATH msg=audit(1766603592.000:3): item=1 name="uploads/a.tmp" nametype=DELETE
type=PATH msg=audit(1766603592.000:3): item=2 name="uploads/a.php" nametype=CREATE
type=PROCTITLE msg=audit(1766603592.000:3): proctitle=00`)
	if len(lines) != 1 || lines[0].File != "/var/www/html/uploads/a.php" || lines[0].Type != event.File {
		t.Fatalf("got %+v", lines)
	}
}

func TestConnections(t *testing.T) {
	connect := func(saddr string) []Line {
		return feed(&Assembler{Self: 99}, `
type=SYSCALL msg=audit(1766603592.000:4): success=no exit=-115 ppid=1 pid=13 exe="/usr/sbin/php-fpm" key="ax-connect"
type=SOCKADDR msg=audit(1766603592.000:4): saddr=`+saddr+`
type=PROCTITLE msg=audit(1766603592.000:4): proctitle=00`)
	}
	got := connect("020001BBA9FEA9FE0000000000000000")
	if len(got) != 1 || got[0].Address != "169.254.169.254" || got[0].Port != 443 {
		t.Fatalf("got %+v", got)
	}
	v6 := connect("0A0001BB0000000020010DB800000000000000000000000100000000")
	if len(v6) != 1 || v6[0].Address != "2001:db8::1" {
		t.Fatalf("got %+v", v6)
	}
	for name, saddr := range map[string]string{
		"a local socket":   "01002F72756E2F782E736F636B",
		"loopback":         "020001BB7F0000010000000000000000",
		"choosing address": "02000000C00002090000000000000000",
		"nonsense":         "zz",
	} {
		if got := connect(saddr); len(got) != 0 {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestLeftOut(t *testing.T) {
	a := &Assembler{Self: 99}
	lines := feed(a, `
type=SYSCALL msg=audit(1766603592.000:5): success=yes ppid=1 pid=99 exe="/usr/bin/artexxetra-collect" key="ax-exec"
type=PROCTITLE msg=audit(1766603592.000:5): proctitle=00
type=SYSCALL msg=audit(1766603592.000:6): success=yes ppid=1 pid=14 exe="/usr/bin/cat" key="someone-elses"
type=PROCTITLE msg=audit(1766603592.000:6): proctitle=00
type=USER_LOGIN msg=audit(1766603592.000:7): pid=15 exe="/usr/sbin/sshd"
not an audit line`)
	if len(lines) != 0 {
		t.Fatalf("got %+v", lines)
	}
}

// Events whose last record is missing come out when the log goes quiet, and
// until then reading must start again from their first record.
func TestUnfinished(t *testing.T) {
	a := &Assembler{}
	if lines := a.Add(`type=SYSCALL msg=audit(1766603592.000:8): success=yes ppid=1 pid=16 exe="/usr/bin/id" key="ax-exec"`, 500); len(lines) != 0 {
		t.Fatalf("got %+v", lines)
	}
	if offset, waiting := a.Waiting(); !waiting || offset != 500 {
		t.Fatal(offset, waiting)
	}
	if lines := a.Flush(); len(lines) != 1 {
		t.Fatalf("got %+v", lines)
	}
	if _, waiting := a.Waiting(); waiting {
		t.Fatal("still waiting")
	}
}

func TestRules(t *testing.T) {
	rules, err := Rules([]string{"/var/www/"}, []string{"/etc/passwd", "/etc/cron.d/"})
	if err != nil || !strings.Contains(rules, "-F dir=/var/www -F perm=wa") {
		t.Fatal(rules, err)
	}
	for _, bad := range []string{"www", "/var/www -S all", "/a\n-D"} {
		if _, err := Rules([]string{bad}, nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestWatchedNamesOnlyWhatIsThere(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"etc/cron.d", "root/.ssh", "home/sam/.ssh", "home/odd name/.ssh"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	got := Watched(root)
	for _, want := range []string{"/etc/passwd", "/etc/cron.d/", "/root/.ssh/", "/home/sam/.ssh/"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s is not watched: %v", want, got)
		}
	}
	for _, not := range []string{"/etc/sudoers.d/", "/var/spool/cron/", "/home/odd name/.ssh/"} {
		if slices.Contains(got, not) {
			t.Errorf("%s is watched", not)
		}
	}
	rules, err := Rules(nil, got)
	if err != nil || !strings.Contains(rules, "-F path=/etc/passwd ") || !strings.Contains(rules, "-F dir=/etc/cron.d ") {
		t.Fatal(rules, err)
	}
}
