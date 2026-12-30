package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
	"github.com/sjgmdcx/artexxetra/defensive/internal/runner"
)

func TestArtexRunsAreOffByDefault(t *testing.T) {
	h := New(Config{Console: fstest.MapFS{}})
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodPost, "/api/artex/runs", strings.NewReader(`{}`)),
		httptest.NewRequest(http.MethodPost, "/api/artex/runs/42/stop", strings.NewReader(`{}`)),
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "-artex-runs") {
			t.Errorf("%s %s = %d %s, want 503 saying how to turn runs on", req.Method, req.URL.Path, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/artex/runs", nil))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Errorf("GET runs = %d %s, want an empty list", rec.Code, rec.Body.String())
	}
}

func TestArtexRunRefusesBadPlansBeforeARTEX(t *testing.T) {
	client, err := artex.New("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	h := New(Config{Console: fstest.MapFS{}, Runs: runner.New(client, nil)})
	for name, body := range map[string]string{
		"not JSON":      `{`,
		"no goal":       `{"targets":["10.0.0.5"]}`,
		"bad target":    `{"goal":"Check the lab shop login","targets":["http://x.example"]}`,
		"too long":      `{"goal":"Check the lab shop login","targets":["10.0.0.5"],"minutes":9999}`,
		"unknown field": `{"goal":"Check the lab shop login","targets":["10.0.0.5"],"turbo":true}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/artex/runs", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d %s, want 400", name, rec.Code, rec.Body.String())
		}
	}
	stop := httptest.NewRequest(http.MethodPost, "/api/artex/runs/abc/stop", strings.NewReader(`{}`))
	stop.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, stop)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("stop of a non-number = %d, want 400", rec.Code)
	}
}
