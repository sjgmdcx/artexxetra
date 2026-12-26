package hostlog

import (
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// The lines are what Tetragon 1.8 wrote on a test machine, shortened.
func TestParseTetragon(t *testing.T) {
	const exec = `{"process_exec":{"process":{"uid":33,"binary":"/usr/bin/cat","arguments":"/etc/shadow","flags":"execve rootcwd clone"},"parent":{"binary":"/usr/sbin/nginx"}},"time":"2026-12-26T12:25:16.650440520Z"}`
	const write = `{"process_kprobe":{"process":{"uid":0,"binary":"/usr/sbin/nginx","flags":"execve"},"function_name":"security_file_permission","args":[{"file_arg":{"path":"/var/www/s.php"}},{"int_arg":2}]},"time":"2026-12-26T12:25:16.6Z"}`
	const connect = `{"process_kprobe":{"process":{"uid":0,"binary":"/usr/bin/nc","flags":"execve"},"function_name":"tcp_connect","args":[{"sock_arg":{"saddr":"10.0.0.2","daddr":"10.0.0.1","dport":4444}}]},"time":"2026-12-26T12:25:16.7Z"}`
	for _, test := range []struct {
		line string
		want event.Activity
		user string
	}{
		{exec, event.Activity{Type: event.Process, Program: "/usr/bin/cat", Parent: "/usr/sbin/nginx", Command: "/usr/bin/cat /etc/shadow"}, "33"},
		{write, event.Activity{Type: event.File, Program: "/usr/sbin/nginx", Path: "/var/www/s.php"}, "0"},
		{connect, event.Activity{Type: event.Connect, Program: "/usr/bin/nc", Address: "10.0.0.1", Port: 4444}, "0"},
	} {
		e, err := Parse(test.line)
		if err != nil || e.Kind != event.KindHost || *e.Activity != test.want || e.User != test.user || e.Time.Year() != 2026 {
			t.Errorf("got %+v %+v, %v", e, e.Activity, err)
		}
	}
	for _, line := range []string{
		// Already running when Tetragon started.
		`{"process_exec":{"process":{"binary":"/sbin/init","flags":"procFS"},"parent":{}},"time":"2026-12-26T12:25:16Z"}`,
		// A connection to itself.
		`{"process_kprobe":{"process":{"binary":"/usr/bin/nc"},"function_name":"tcp_connect","args":[{"sock_arg":{"daddr":"127.0.0.1","dport":1}}]},"time":"2026-12-26T12:25:16Z"}`,
		// A function our policies don't watch.
		`{"process_kprobe":{"process":{"binary":"/usr/bin/nc"},"function_name":"sys_setuid"},"time":"2026-12-26T12:25:16Z"}`,
		`{"process_exit":{"process":{"binary":"/usr/bin/nc"}},"time":"2026-12-26T12:25:16Z"}`,
	} {
		if e, err := Parse(line); err == nil {
			t.Errorf("%s was read as %+v", line, e.Activity)
		}
	}
}
