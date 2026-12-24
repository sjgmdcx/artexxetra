package weblog

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func line(path string) string {
	return fmt.Sprintf("192.0.2.1 - - [24/Dec/2026:18:13:12 +0000] \"GET %s HTTP/1.1\" 200 1 \"-\" \"-\"\n", path)
}

type harness struct {
	*testing.T
	file  string
	store *store.Store
	*Follower
}

func newHarness(t *testing.T) *harness {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	h := &harness{T: t, file: filepath.Join(t.TempDir(), "access.log"), store: s}
	h.restart()
	return h
}

func (h *harness) restart() {
	f, err := NewFollower(h.Context(), h.store, h.file, "shop")
	if err != nil {
		h.Fatal(err)
	}
	h.Follower = f
}

func (h *harness) write(flag int, text string) {
	h.Helper()
	f, err := os.OpenFile(h.file, os.O_CREATE|os.O_WRONLY|flag, 0o600)
	if err != nil {
		h.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		h.Fatal(err)
	}
}

func (h *harness) expect(paths ...string) {
	h.Helper()
	if err := h.Poll(h.Context()); err != nil {
		h.Fatal(err)
	}
	events, err := h.store.Search(h.Context(), store.Query{Host: "shop"})
	if err != nil {
		h.Fatal(err)
	}
	var got []string
	for _, e := range events {
		got = append(got, e.Web.Path)
	}
	slices.Reverse(got)
	if !slices.Equal(got, paths) {
		h.Errorf("stored %v, want %v", got, paths)
	}
}

func TestFollow(t *testing.T) {
	h := newHarness(t)
	if err := h.Poll(t.Context()); err == nil {
		t.Error("a missing log gave no error")
	}
	h.write(os.O_APPEND, line("/1")+line("/2")[:40])
	h.expect("/1")
	h.write(os.O_APPEND, line("/2")[40:])
	h.expect("/1", "/2")

	h.restart()
	h.write(os.O_APPEND, line("/3"))
	h.expect("/1", "/2", "/3")

	// Rotation by rename, with a late line in the old file.
	old, err := os.OpenFile(h.file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if err := os.Rename(h.file, h.file+".1"); err != nil {
		t.Fatal(err)
	}
	h.expect("/1", "/2", "/3")
	old.WriteString(line("/4"))
	h.write(os.O_APPEND, line("/5"))
	h.expect("/1", "/2", "/3", "/4", "/5")

	// Rotation by copy and truncate, where the new content is already longer.
	h.write(os.O_TRUNC, line("/6")+line("/7")+line("/8"))
	h.expect("/1", "/2", "/3", "/4", "/5", "/6", "/7", "/8")

	// Replaced while the service was stopped.
	h.restart()
	h.write(os.O_TRUNC, line("/9"))
	h.expect("/1", "/2", "/3", "/4", "/5", "/6", "/7", "/8", "/9")
}

func TestFollowSkipsAndCountsBrokenLines(t *testing.T) {
	h := newHarness(t)
	h.write(os.O_APPEND, "\n\x00\xff\xfe\n"+line("/"+strings.Repeat("a", 3*maxLine))+line("/ok")+"{}\n")
	h.expect("/ok")
	logs, err := h.store.Logs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].Stored != 1 || logs[0].Skipped != 4 {
		t.Errorf("got %+v, want 1 stored and 4 skipped", logs)
	}
}
