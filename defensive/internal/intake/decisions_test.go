package intake

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func TestBlockersReadTheBlocks(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	key, err := s.AddBlocker(t.Context(), "edge")
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.AddSender(t.Context(), "web1")
	if err != nil {
		t.Fatal(err)
	}
	h := New(Config{Store: s, NeverBlock: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}})
	ask := func(method, path, header, value string) (int, string) {
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set(header, value)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	type changes struct{ New, Deleted []decision }
	stream := func(query string) (c changes, values, gone []string) {
		t.Helper()
		code, body := ask("GET", "/v1/decisions/stream"+query, "X-Api-Key", key)
		if code != http.StatusOK {
			t.Fatalf("stream: %d %s", code, body)
		}
		if err := json.Unmarshal([]byte(body), &c); err != nil {
			t.Fatal(err)
		}
		for _, d := range c.New {
			values = append(values, d.Value)
		}
		for _, d := range c.Deleted {
			gone = append(gone, d.Value)
		}
		return c, values, gone
	}

	// A sender's token does not read blocks this way, and a blocker's key sends no logs.
	for _, c := range [][3]string{{"X-Api-Key", token, "/v1/decisions/stream"}, {"X-Api-Key", "", "/v1/decisions"}, {"Authorization", "Bearer " + key, "/intake/blocklist"}} {
		if code, _ := ask("GET", c[2], c[0], c[1]); code != http.StatusUnauthorized {
			t.Errorf("%s with the wrong secret: %d", c[2], code)
		}
	}

	for _, source := range []string{"192.0.2.7", "2001:db8::/64", "198.51.100.9"} {
		if _, err := s.AddBlock(t.Context(), source, "a private note", time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	got, values, gone := stream("?startup=true")
	slices.Sort(values)
	if !slices.Equal(values, []string{"192.0.2.7", "2001:db8::/64"}) {
		t.Errorf("at the start: %v", values)
	}
	if !slices.Equal(gone, []string{"198.51.100.9"}) {
		t.Errorf("never-block address not withdrawn: %v", gone)
	}
	for _, d := range got.New {
		left, err := time.ParseDuration(d.Duration)
		if err != nil || left < 59*time.Minute || left > time.Hour || d.Type != "ban" || d.Scenario != "artexxetra/block" {
			t.Errorf("decision: %+v", d)
		}
		if want := map[string]string{"192.0.2.7": "Ip", "2001:db8::/64": "Range"}[d.Value]; d.Scope != want {
			t.Errorf("scope of %s: %s", d.Value, d.Scope)
		}
	}

	// Lifting one tells the blocker to let it back.
	blocks, err := s.Blocks(t.Context(), -1)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range blocks {
		if b.Source == "192.0.2.7" {
			if _, err := s.LiftBlock(t.Context(), b.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, _, gone := stream(""); !slices.Contains(gone, "192.0.2.7") {
		t.Errorf("after lifting: %v", gone)
	}
	// Blocked again at once, it must not be told to let it back.
	if _, err := s.AddBlock(t.Context(), "192.0.2.7", "again", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, values, gone := stream(""); !slices.Contains(values, "192.0.2.7") || slices.Contains(gone, "192.0.2.7") {
		t.Errorf("blocked again: new %v, deleted %v", values, gone)
	}

	for path, want := range map[string]bool{
		"/v1/decisions?ip=192.0.2.7": true, "/v1/decisions?ip=2001:db8::5": true,
		"/v1/decisions?ip=192.0.2.8": false, "/v1/decisions?ip=198.51.100.9": false,
	} {
		code, body := ask("GET", path, "X-Api-Key", key)
		if code != http.StatusOK || (body != "null\n") != want {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	if code, _ := ask("POST", "/v1/usage-metrics", "X-Api-Key", key); code != http.StatusCreated {
		t.Errorf("metrics: %d", code)
	}
	if all, err := s.Blockers(t.Context()); err != nil || len(all) != 1 || all[0].Asked.IsZero() {
		t.Errorf("blockers: %v %v", all, err)
	}
}

func TestBlockersAreToldOfChallenges(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	key, err := s.AddBlocker(t.Context(), "edge")
	if err != nil {
		t.Fatal(err)
	}
	h := New(Config{Store: s})
	stream := func(query string) (c struct{ New, Deleted []decision }) {
		t.Helper()
		r := httptest.NewRequest("GET", "/v1/decisions/stream"+query, nil)
		r.Header.Set("X-Api-Key", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	if _, err := s.AddChallenge(t.Context(), "192.0.2.7", "test", time.Hour); err != nil {
		t.Fatal(err)
	}
	if c := stream("?startup=true"); len(c.New) != 1 || c.New[0].Type != "captcha" || c.New[0].Scenario != "artexxetra/challenge" {
		t.Errorf("challenge: %+v", c)
	}
	// Blocking it ends the challenge, so both changes are sent.
	if _, err := s.AddBlock(t.Context(), "192.0.2.7", "test", time.Hour); err != nil {
		t.Fatal(err)
	}
	c := stream("")
	if len(c.New) != 1 || c.New[0].Type != "ban" || len(c.Deleted) != 1 || c.Deleted[0].Type != "captcha" {
		t.Errorf("after blocking: %+v", c)
	}
	// And going back the other way lifts the block where only blocks apply.
	all, err := s.Blocks(t.Context(), -1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.LiftBlock(t.Context(), all[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddChallenge(t.Context(), "192.0.2.7", "test", time.Hour); err != nil {
		t.Fatal(err)
	}
	ended := false
	for _, d := range stream("").Deleted {
		ended = ended || d.Type == "ban" && d.Value == "192.0.2.7"
	}
	if !ended {
		t.Error("the block was not withdrawn")
	}
}
