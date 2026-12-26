package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func alert(t *testing.T, db *store.Store, source string) {
	t.Helper()
	now := time.Now()
	d := store.Detection{Rule: "path-guessing", Source: source, First: now, Last: now, Triggered: now}
	d.Host = "shop"
	if err := db.SaveDetection(t.Context(), d, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.GroupAlerts(t.Context(), map[string]int{"path-guessing": 1}); err != nil {
		t.Fatal(err)
	}
}

func TestNothingIsLostInAnOutage(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	down := true
	var got []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		body, _ := io.ReadAll(r.Body)
		got = append(got, string(body))
	}))
	defer server.Close()
	ch := Channel{Name: "soc", Type: "webhook", URL: server.URL + "/secret-path", Wrap: "event"}

	alert(t, db, "203.0.113.1") // before the channel was added, so not sent
	if err := db.SetChannels(ctx, []string{"soc"}); err != nil {
		t.Fatal(err)
	}
	alert(t, db, "203.0.113.9")
	if err := Deliver(ctx, db, ch, ""); err == nil {
		t.Fatal("an outage was not reported")
	}
	// A restart, then the place is back.
	db.Close()
	if db, err = store.Open(dir); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if c, err := db.Channels(ctx); err != nil || len(c) != 1 || c[0].Waiting != 1 || !strings.Contains(c[0].Error, "502") {
		t.Fatalf("%+v %v", c, err)
	}
	if err := db.SetChannels(ctx, []string{"soc"}); err != nil {
		t.Fatal(err)
	}
	down = false
	for range 2 {
		if err := Deliver(ctx, db, ch, "https://artexxetra.internal/"); err != nil {
			t.Fatal(err)
		}
	}
	if len(got) != 1 {
		t.Fatalf("sent %d times: %v", len(got), got)
	}
	for _, want := range []string{`{"event":{`, `"class_uid":2004`, `"type_uid":200401`, `"severity_id":3`, `"ip":"203.0.113.9"`,
		`"uid":"T1595.003"`, `https://artexxetra.internal/defensive/investigations`} {
		if !strings.Contains(got[0], want) {
			t.Errorf("no %s in %s", want, got[0])
		}
	}
	if c, _ := db.Channels(ctx); c[0].Waiting != 0 || c[0].Error != "" || c[0].Sent == nil {
		t.Errorf("%+v", c)
	}

	// The address of a chat is its key, so an error must not carry it.
	server.Close()
	if err := ch.Send(ctx, Sample("")); err == nil || strings.Contains(err.Error(), "secret-path") {
		t.Errorf("error: %v", err)
	}
}

func TestTextFromLogsStaysText(t *testing.T) {
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = string(body)
	}))
	defer server.Close()
	m := Sample("")
	m.Source = "eve\r\nBcc: x@example.com <!channel> @here"
	if err := (Channel{Type: "chat", URL: server.URL}).Send(t.Context(), m); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, `\r`) || strings.Contains(got, "<!channel>") || strings.Contains(got, "@here") || strings.Contains(m.Title(), "\n") {
		t.Errorf("%s / %q", got, m.Title())
	}
}

func TestLoad(t *testing.T) {
	load := func(text string, mode os.FileMode) error {
		path := filepath.Join(t.TempDir(), "notify.json")
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		return err
	}
	good := `{"channels":[{"name":"a","type":"file","path":"alerts.jsonl"},{"name":"b","type":"email","server":"mail.example:587","from":"a@example.com","to":["b@example.com"]}]}`
	if err := load(good, 0o600); err != nil {
		t.Fatal(err)
	}
	if load(good, 0o644) == nil {
		t.Error("a file others can read was taken")
	}
	for _, bad := range []string{
		`{"channels":[{"name":"a","type":"webhook","url":"http://siem.example/in"}]}`,
		`{"channels":[{"name":"a","type":"email","server":"mail.example:587","from":"a@example.com","to":["b@example.com\r\nRCPT TO:<c@x>"]}]}`,
		`{"channels":[{"name":"a","type":"file","path":"x"},{"name":"a","type":"file","path":"y"}]}`,
		`{"chanels":[]}`,
	} {
		if load(bad, 0o600) == nil {
			t.Errorf("taken: %s", bad)
		}
	}
	if len(detect.Severities) != 4 {
		t.Error("OCSF severity numbers assume four levels")
	}
}
