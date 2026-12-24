package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
)

var files = fstest.MapFS{
	"index.html":    {Data: []byte("console page")},
	"assets/app.js": {Data: []byte("script")},
}

func get(h http.Handler, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestStatus(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`{"ok":true}`)) }))
	defer up.Close()
	down := httptest.NewServer(http.NotFoundHandler())
	defer down.Close()

	for want, url := range map[string]string{"not_configured": "", "reachable": up.URL, "unreachable": down.URL} {
		t.Run(want, func(t *testing.T) {
			cfg := Config{ARTEXRelease: "v1.2.3", Console: files}
			if url != "" {
				var err error
				if cfg.ARTEX, err = artex.New(url); err != nil {
					t.Fatal(err)
				}
			}
			var got status
			if err := json.Unmarshal(get(New(cfg), "/api/status").Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Offensive.State != want || got.Offensive.Release != "v1.2.3" {
				t.Errorf("got %+v, want state %s", got.Offensive, want)
			}
		})
	}
}

func TestConsole(t *testing.T) {
	h := New(Config{Console: files})
	tests := map[string]struct {
		code int
		body string
	}{
		"/":              {200, "console page"},
		"/offensive":     {200, "console page"},
		"/assets/app.js": {200, "script"},
		"/missing.js":    {404, ""},
		"/api/unknown":   {404, ""},
	}
	for target, want := range tests {
		rec := get(h, target)
		if rec.Code != want.code || !strings.Contains(rec.Body.String(), want.body) {
			t.Errorf("GET %s = %d %q, want %d %q", target, rec.Code, rec.Body, want.code, want.body)
		}
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("GET %s has no content security policy", target)
		}
	}
}
