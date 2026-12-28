package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
	"github.com/sjgmdcx/artexxetra/defensive/internal/triage"
)

// All of this is made up.
func TestInvestigationProposesOnlyItsOwnStepsAndAnswersFromFacts(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var events []event.Event
	for i := range 40 {
		events = append(events, event.Event{Time: time.Now().Add(time.Duration(i-600) * time.Second), Kind: event.KindApp,
			Source: netip.MustParseAddr("203.0.113.9"), Host: "shop.example", User: "secret-name",
			App: &event.App{Action: "sign-in", Result: event.Failure}})
	}
	if err := s.Add(t.Context(), events, store.Log{File: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := detect.Check(t.Context(), s, nil); err != nil {
		t.Fatal(err)
	}
	var sent string
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sent = string(body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "m", "type": "message", "role": "assistant", "model": "stand-in",
			"content": []any{map[string]any{"type": "text", "text": `{"answer":"It did not get in.","cites":["F1"]}`}}, "stop_reason": "end_turn",
			"usage": map[string]any{"input_tokens": 1, "output_tokens": 1}})
	}))
	defer model.Close()
	cfg := Config{Store: s, Triage: triage.New(s, "claude-haiku-5-5", "", nil, option.WithBaseURL(model.URL), option.WithAPIKey("test"))}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/alerts/{id}/investigate", cfg.investigate)
	mux.HandleFunc("POST /api/alerts/{id}/propose", cfg.propose)
	mux.HandleFunc("POST /api/alerts/{id}/ask", cfg.question)
	post := func(path, body string) (int, string) {
		t.Helper()
		server := httptest.NewServer(mux)
		defer server.Close()
		response, err := http.Post(server.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		out, _ := io.ReadAll(response.Body)
		return response.StatusCode, string(out)
	}
	if code, out := post("/api/alerts/1/investigate", "{}"); code != 200 || !strings.Contains(out, "Password attack") {
		t.Fatal(code, out)
	}
	if code, out := post("/api/alerts/1/propose", `{"kind":"block","source":"198.51.100.1"}`); code != http.StatusConflict {
		t.Error("proposed what it did not find:", code, out)
	}
	if code, out := post("/api/alerts/1/propose", `{"kind":"block","source":"203.0.113.9"}`); code != 200 {
		t.Fatal(code, out)
	}
	waiting, err := s.Proposals(t.Context())
	if err != nil || len(waiting) != 1 || waiting[0].State != "waiting" || waiting[0].Proposer != investigator {
		t.Fatalf("proposals %+v, %v", waiting, err)
	}
	if blocks, _ := s.Blocks(t.Context(), 10); len(blocks) != 0 {
		t.Error("blocked without a person")
	}
	if code, out := post("/api/alerts/1/ask", `{"question":"Did it get in?"}`); code != 200 || !strings.Contains(out, "It did not get in.") {
		t.Fatal(code, out)
	}
	for _, name := range []string{"secret-name", "203.0.113.9", "shop.example"} {
		if strings.Contains(sent, name) {
			t.Errorf("the model was told %s", name)
		}
	}
	_, _, entries, _, err := s.Case(t.Context(), 1)
	kinds := ""
	for _, e := range entries {
		kinds += e.Kind + " "
	}
	if err != nil || !strings.Contains(kinds, "investigation") || !strings.Contains(kinds, "question") {
		t.Error("not on the case:", kinds, err)
	}
}
