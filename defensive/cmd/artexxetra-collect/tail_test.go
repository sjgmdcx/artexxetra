package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/audit"
)

type memory struct {
	got  strings.Builder
	down bool
}

func (m *memory) deliver(_ context.Context, batch []byte) error {
	if m.down {
		return errors.New("away")
	}
	m.got.Write(batch)
	return nil
}

func started(program string) string {
	return `type=SYSCALL msg=audit(1766603592.000:1): success=yes ppid=1 pid=10 exe="` + program + `" key="ax-exec"` + "\n" +
		"type=PROCTITLE msg=audit(1766603592.000:1): proctitle=00\n"
}

func write(t *testing.T, file, text string) {
	t.Helper()
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

func TestFollowsThroughOutageRestartAndRotation(t *testing.T) {
	dir := t.TempDir()
	log, state := filepath.Join(dir, "audit.log"), filepath.Join(dir, "state", "position")
	write(t, log, started("/before/start"))
	server := &memory{}
	open := func() *tail {
		got, err := newTail(log, state, &audit.Assembler{}, server)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	ctx := context.Background()
	follow := open()
	if err := follow.poll(ctx); err != nil {
		t.Fatal(err)
	}

	server.down = true
	write(t, log, started("/while/away"))
	if follow.poll(ctx) == nil {
		t.Fatal("no error")
	}
	server.down = false
	follow = open() // restarted before it could be delivered
	if err := follow.poll(ctx); err != nil {
		t.Fatal(err)
	}

	// Rotated while stopped, with a line still unread in the old file.
	write(t, log, started("/old/file"))
	if err := os.Rename(log, log+".1"); err != nil {
		t.Fatal(err)
	}
	write(t, log, started("/new/file"))
	follow = open()
	for range 4 {
		if err := follow.poll(ctx); err != nil {
			t.Fatal(err)
		}
	}
	got := server.got.String()
	for _, program := range []string{"/while/away", "/old/file", "/new/file"} {
		if strings.Count(got, program) != 1 {
			t.Errorf("%s delivered %d times", program, strings.Count(got, program))
		}
	}
	if strings.Contains(got, "/before/start") {
		t.Error("sent what was there before the first run")
	}
}

func TestSenderNeedsSafeSettings(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	write(t, token, "secret\n")
	if _, err := newSender("http://service:8443", token, ""); err == nil {
		t.Error("accepted an address without TLS")
	}
	if _, err := newSender("https://service:8443", token, ""); err != nil {
		t.Error(err)
	}
	if err := os.Chmod(token, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := newSender("https://service:8443", token, ""); err == nil {
		t.Error("accepted a token others can read")
	}
}
