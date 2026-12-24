package applog

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
	"github.com/sjgmdcx/artexxetra/defensive/internal/weblog"
)

func TestSecretsAreNotStored(t *testing.T) {
	const token = "Zq7token9Zq7token9Zq7token9Zq7token9"
	e, err := Parse(`{"time":"2026-12-24T19:00:00Z","source":"192.0.2.1","account":"sam","action":"sign-in","result":"success",
		"password":"hunter2","token":"` + token + `","session":"` + token + `","object":"password=hunter2","path":"/reset/` + token + `?password=hunter2"}`)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hunter2", token} {
		if strings.Contains(string(stored), secret) {
			t.Errorf("%q was kept: %s", secret, stored)
		}
	}
	if len(e.App.Session) != 16 || e.User != "sam" {
		t.Errorf("got %+v %+v", e, e.App)
	}
}

func TestLinesThatCannotBeRead(t *testing.T) {
	const good = `"time":"2026-12-24T19:00:00Z","source":"192.0.2.1","action":"read","result":"success"`
	if _, err := Parse("{" + good + "}"); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		"not JSON hunter2",
		strings.Replace("{"+good+"}", "success", "hunter2", 1),
		strings.Replace("{"+good+"}", "192.0.2.1", "hunter2", 1),
		strings.Replace("{"+good+"}", "2026-12-24T19:00:00Z", "hunter2", 1),
		strings.Replace("{"+good+"}", `"read"`, `""`, 1),
	} {
		if _, err := Parse(text); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("Parse(%q) returned %v", text, err)
		}
	}
}

func TestEventsLinkToTheWebRequest(t *testing.T) {
	dir := t.TempDir()
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	follow := func(name, content string, app bool) {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := weblog.NewFollower(context.Background(), s, file, "shop")
		if err != nil {
			t.Fatal(err)
		}
		if app {
			f.Parse = Parse
		}
		if err := f.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	follow("access.log", `192.0.2.1 - - [24/Dec/2026:19:00:01 +0000] "POST /login?next=/x HTTP/1.1" 401 10 "-" "-"
192.0.2.1 - - [24/Dec/2026:19:00:30 +0000] "POST /login HTTP/1.1" 200 10 "-" "-"
192.0.2.9 - - [24/Dec/2026:19:00:02 +0000] "POST /login HTTP/1.1" 200 10 "-" "-"
`, false)
	follow("app.log", `{"time":"2026-12-24T19:00:00.4Z","source":"192.0.2.1","account":"sam","action":"sign-in","result":"failure","method":"POST","path":"/login"}
{"time":"2026-12-24T19:10:00Z","source":"192.0.2.1","account":"sam","action":"sign-in","result":"success","method":"POST","path":"/login"}
`, true)
	found, err := s.Search(context.Background(), store.Query{Kind: "app", User: "sam"})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 2 || found[0].Request != nil || found[1].Request == nil || found[1].Request.Status != 401 {
		t.Errorf("got %+v", found)
	}
}
