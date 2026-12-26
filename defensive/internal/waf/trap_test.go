package waf

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/weblog"
)

// All of this is made up.

var testTraps = Traps{SettingsFile: "/backup/settings.old", SignIn: "/admin-old/login",
	Account: "svc-abc123", Password: "NOTAREALPASSWORD2345", Headers: map[string]string{"Server": "shop"}}

const form = "application/x-www-form-urlencoded"

func TestDecoysAreAnsweredAndTheApplicationNeverSeesThem(t *testing.T) {
	traps := testTraps
	s := start(t, Config{Traps: &traps})
	answer, err := http.Get(s.server.URL + traps.SettingsFile)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(answer.Body)
	answer.Body.Close()
	for _, want := range []string{traps.SignIn, traps.Account, traps.Password} {
		if !strings.Contains(string(body), want) {
			t.Errorf("the settings file lacks %q", want)
		}
	}
	if answer.Header.Get("Server") != "shop" {
		t.Error("the headers of the application were not added")
	}
	for _, c := range []struct {
		method, path, body string
		status             int
		trap               string
	}{
		{"GET", traps.SettingsFile + "?x=1", "", 200, TrapPage},
		{"GET", traps.SignIn, "", 200, TrapPage},
		{"POST", traps.SignIn, "username=admin&password=letmein", 401, TrapPage},
		// The bait opens nothing.
		{"POST", traps.SignIn, "username=" + traps.Account + "&password=" + traps.Password, 401, TrapLogin},
		{"DELETE", traps.SignIn, "", 405, TrapPage},
	} {
		status, line := s.ask(t, c.method, c.path, form, c.body)
		if status != c.status || line.Trap != c.trap || line.Status != c.status {
			t.Errorf("%s %s: status %d, log %+v", c.method, c.path, status, line)
		}
	}
	if len(s.got) != 0 {
		t.Errorf("the application saw %v", s.got)
	}
	if strings.Contains(string(s.log.Bytes()), "letmein") {
		t.Error("what was typed into the decoy was kept")
	}
}

// The rules refuse requests for backup files, which is what the bait looks like.
func TestDecoysAreAnsweredWhenBlocking(t *testing.T) {
	for _, path := range []string{"/backup/settings.old", "/.env.backup", "/config/app.env.bak", "/old/.env", "/backup/env.old"} {
		traps := testTraps
		traps.SettingsFile = path
		s := start(t, Config{Traps: &traps, Block: true})
		status, line := s.ask(t, "GET", traps.SettingsFile, "", "")
		if status != 200 || line.Firewall != "" || line.Trap != TrapPage {
			t.Fatalf("%s: status %d, log %+v", traps.SettingsFile, status, line)
		}
	}
}

func TestBaitTriedOnTheApplicationIsNoticedAndPassedOn(t *testing.T) {
	traps := testTraps
	s := start(t, Config{Traps: &traps})
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(traps.Account+":x"))
	long := strings.Repeat("a", 100<<10)
	for name, c := range map[string]struct {
		path, body string
		header     []string
	}{
		"in a form":            {"/login", "user=" + traps.Account + "&pass=x", nil},
		"in JSON":              {"/login", `{"password":"` + traps.Password + `"}`, nil},
		"in the address":       {"/login?p=" + traps.Password, "", nil},
		"in basic sign-in":     {"/private", "", []string{"Authorization", basic}},
		"before a long upload": {"/upload", traps.Password + long, nil},
	} {
		s.got = nil
		status, line := s.ask(t, "POST", c.path, form, c.body, c.header...)
		if status != 200 || line.Trap != TrapLogin {
			t.Errorf("%s: status %d, trap %q", name, status, line.Trap)
		}
		// The body arrives whole.
		if len(s.got) != 1 || !strings.Contains(s.got[0], " "+c.body+" from ") {
			t.Errorf("%s: the application did not get the body as sent", name)
		}
	}
}

func TestOrdinaryRequestsAreNotTrapped(t *testing.T) {
	traps := testTraps
	s := start(t, Config{Traps: &traps})
	for _, r := range ordinary {
		if _, line := s.ask(t, r[0], r[1], form, r[2]); line.Trap != "" {
			t.Errorf("%s %s: %q", r[0], r[1], line.Trap)
		}
	}
	for _, path := range []string{"/backup/settings.older", "/admin-old", "/admin-old/login/help"} {
		if _, line := s.ask(t, "GET", path, "", ""); line.Trap != "" {
			t.Errorf("%s: %q", path, line.Trap)
		}
	}
}

func TestTheLogSaysWhichDecoyToTheCollector(t *testing.T) {
	traps := testTraps
	s := start(t, Config{Traps: &traps})
	s.ask(t, "GET", traps.SettingsFile, "", "")
	e, err := weblog.Parse(strings.TrimSpace(string(s.log.Bytes())))
	if err != nil || e.Web.Trap != TrapPage {
		t.Errorf("got %+v %v", e.Web, err)
	}
}

func TestMadeUpDecoysReadBackAndWeakOnesAreRefused(t *testing.T) {
	first, second := NewTraps(), NewTraps()
	if first.Password == second.Password || first.Account == second.Account {
		t.Error("two installations got the same bait")
	}
	data, _ := json.Marshal(first)
	if _, err := ReadTraps(data); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Traps){
		"the whole site":   func(x *Traps) { x.SettingsFile = "/" },
		"not a path":       func(x *Traps) { x.SignIn = "login" },
		"one path twice":   func(x *Traps) { x.SignIn = x.SettingsFile },
		"a short account":  func(x *Traps) { x.Account = "admin" },
		"a short password": func(x *Traps) { x.Password = "password" },
	} {
		bad := testTraps
		change(&bad)
		data, _ := json.Marshal(bad)
		if _, err := ReadTraps(data); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
