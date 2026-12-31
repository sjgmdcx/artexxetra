package artex

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScopeKind(t *testing.T) {
	good := map[string]string{
		"10.0.0.5":          "ip",
		"2001:db8::1":       "ip",
		"10.0.0.0/24":       "cidr",
		"shop.lab.example":  "subdomain",
		"SHOP.Lab.Example.": "",
	}
	for value, want := range good {
		got, err := ScopeKind(value)
		if want == "" {
			if err == nil {
				t.Errorf("ScopeKind(%q) = %q, want an error", value, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("ScopeKind(%q) = %q, %v; want %q", value, got, err, want)
		}
	}
	for _, value := range []string{"", "a b", "http://shop.lab.example", "10.0.0.0/4", "-x.example", "a;rm -rf", "shop.lab.example/path"} {
		if _, err := ScopeKind(value); err == nil {
			t.Errorf("ScopeKind(%q) succeeded, want an error", value)
		}
	}
}

func TestStartTaskSendsTheSafeSettings(t *testing.T) {
	var sent map[string]any
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &sent); err != nil {
			t.Errorf("body is not JSON: %v", err)
		}
		w.Write([]byte(`{"id":"42"}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.StartTask(t.Context(), "Lab", "Check the lab shop", 3600); err == nil {
		t.Fatal("StartTask worked without a token")
	}
	if err := c.SetToken(testToken); err != nil {
		t.Fatal(err)
	}
	id, err := c.StartTask(t.Context(), "Lab", "Check the lab shop", 3600)
	if err != nil || id != "42" {
		t.Fatalf("StartTask() = %q, %v", id, err)
	}
	if auth != "Bearer "+testToken {
		t.Errorf("Authorization = %q", auth)
	}
	if sent["turbo"] != false || sent["target_gate"] != true {
		t.Errorf("turbo and target_gate must be false and true, got %v and %v", sent["turbo"], sent["target_gate"])
	}
	if sent["timeout_seconds"] != float64(3600) || sent["goal"] != "Check the lab shop" {
		t.Errorf("timeout or goal not sent: %v", sent)
	}
}

func TestWritesHideWhatARTEXSaid(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/scope"):
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":"value password=hunter2 is not allowed"}`))
		case strings.HasSuffix(r.URL.Path, "/control"):
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	c, _ := New(srv.URL)
	c.SetToken(testToken)

	err := c.AddScope(t.Context(), "42", "10.0.0.5", "test")
	if err == nil || !strings.Contains(err.Error(), "ARTEX refused") {
		t.Fatalf("AddScope() = %v", err)
	}
	if strings.Contains(err.Error(), testToken) {
		t.Error("the error holds the token")
	}
	if err := c.Pause(t.Context(), "42"); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("Pause() = %v, want the expired-token message", err)
	}
	if err := c.Pause(t.Context(), "abc"); err == nil {
		t.Error("Pause accepted a task that is not a number")
	}
}
