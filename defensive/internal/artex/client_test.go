package artex

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewRejectsUnsafeURLs(t *testing.T) {
	for _, raw := range []string{"", "artex:8787", "file:///etc/passwd", "http://", "http://user:pass@artex", "http://artex/?token=x", "http://artex/#x"} {
		if _, err := New(raw); err == nil {
			t.Errorf("New(%q) succeeded, want an error", raw)
		}
	}
}

func TestHealthy(t *testing.T) {
	tests := map[string]struct {
		handler http.HandlerFunc
		wantErr bool
	}{
		"healthy":   {func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`{"ok":true}`)) }, false},
		"not ok":    {func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`{"ok":false}`)) }, true},
		"not JSON":  {func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`<html>`)) }, true},
		"error":     {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }, true},
		"redirects": {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) }, true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("GET /api/health", tc.handler)
			mux.HandleFunc("/elsewhere", func(http.ResponseWriter, *http.Request) { t.Error("the client followed a redirect") })
			srv := httptest.NewServer(mux)
			defer srv.Close()
			c, err := New(srv.URL + "/")
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Healthy(t.Context()); (err != nil) != tc.wantErr {
				t.Errorf("Healthy() = %v, want error: %v", err, tc.wantErr)
			}
		})
	}
}
