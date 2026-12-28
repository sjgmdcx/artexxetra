package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
	"github.com/sjgmdcx/artexxetra/defensive/internal/triage"
)

// A model can think for longer than the server waits to write other answers.
func TestASlowOpinionStillArrives(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := Config{Store: s, Triage: triage.New(s, "claude-haiku-5-5", "", nil, option.WithAPIKey("test"))}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/alerts/{id}/triage", func(w http.ResponseWriter, r *http.Request) {
		cfg.triageAlert(w, r)
		time.Sleep(300 * time.Millisecond) // past the server's limit
		_ = http.NewResponseController(w).Flush()
	})
	server := httptest.NewUnstartedServer(mux)
	server.Config.WriteTimeout = 100 * time.Millisecond
	server.Start()
	defer server.Close()
	response, err := http.Post(server.URL+"/api/alerts/1/triage", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal("the answer was cut off:", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Error(response.Status)
	}
}
