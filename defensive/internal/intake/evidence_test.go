package intake

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All of this is made up.

func TestAnAlertAboutAMachineCollectsItsEvidence(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tokens := map[string]string{}
	for _, name := range []string{"web1", "web2"} {
		if tokens[name], err = s.AddSender(t.Context(), name); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().Add(-time.Hour)
	ran := func(a event.Activity) event.Event {
		return event.Event{Time: at, Kind: event.KindHost, Host: "web1", Activity: &a}
	}
	if err := s.Add(t.Context(), []event.Event{
		ran(event.Activity{Type: event.Process, Program: "/bin/sh", Parent: "/usr/sbin/nginx", Command: "sh -c id"}),
		ran(event.Activity{Type: event.File, Program: "/bin/sh", Path: "/var/www/html/x.php"}),
		ran(event.Activity{Type: event.File, Program: "/bin/sh", Path: "/tmp/a'; DROP TABLE files; --"}),
	}, store.Log{File: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := detect.Check(t.Context(), s, nil); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(New(Config{Store: s}))
	defer server.Close()
	call := func(method, path, machine, body string) (int, string) {
		r, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+tokens[machine])
		response, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		text, _ := io.ReadAll(response.Body)
		return response.StatusCode, string(text)
	}
	if _, got := call("GET", "/intake/evidence", "web2", ""); got != "" {
		t.Fatalf("another machine was asked: %q", got)
	}
	_, first := call("GET", "/intake/evidence", "web1", "")
	if !strings.HasPrefix(first, "collect 1\n") || !strings.Contains(first, "file 1 /var/www/html/x.php\n") || strings.Contains(first, "DROP") {
		t.Fatalf("asked %q", first)
	}
	body := `{"processes":[{"pid":"1","cmdline":"mysql --password=hunter2secret"}],"sockets":[],"files":[]}`
	if code, _ := call("POST", "/intake/evidence/1", "web2", body); code != http.StatusConflict {
		t.Error("another machine answered", code)
	}
	if code, got := call("POST", "/intake/evidence/1", "web1", body); code != http.StatusOK {
		t.Fatal(code, got)
	}
	if code, _ := call("POST", "/intake/evidence/1", "web1", body); code != http.StatusConflict {
		t.Error("an answer was replaced", code)
	}
	if _, got := call("GET", "/intake/evidence", "web1", ""); got != "" {
		t.Errorf("asked again: %q", got)
	}
	alerts, err := s.Alerts(t.Context(), 10)
	if err != nil || len(alerts) == 0 {
		t.Fatal(alerts, err)
	}
	kept, err := s.EvidenceFor(t.Context(), alerts[0].ID)
	if err != nil || len(kept) != 1 || kept[0].Found == nil {
		t.Fatal(kept, err)
	}
	if command := kept[0].Found.Processes[0].Command; strings.Contains(command, "hunter2secret") {
		t.Error("a password was kept:", command)
	}
}
