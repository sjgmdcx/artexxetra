package intake

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func TestEnforce(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	token, err := s.AddSender(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	h := New(Config{Store: s})
	call := func(method, token, body string) (int, string) {
		r := httptest.NewRequest(method, "/intake/enforce", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	if code, _ := call("GET", "guess", ""); code != http.StatusUnauthorized {
		t.Fatalf("without a token: %d", code)
	}
	for _, source := range []string{"203.0.113.9", "203.0.113.10"} {
		if _, err := s.AddBlock(ctx, source, "why, which the machine need not hear", time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if _, got := call("GET", token, ""); !strings.Contains(got, `"source":"203.0.113.9"`) || strings.Contains(got, "why") {
		t.Fatalf("blocks: %s", got)
	}
	if code, got := call("POST", token, `[{"id":1,"state":"applied","ended":2},{"id":2,"state":"failed","detail":"no"},{"id":99,"state":"applied"}]`); code != http.StatusOK {
		t.Fatalf("report: %d %s", code, got)
	}
	if code, _ := call("POST", token, `[{"id":1,"state":"fine"}]`); code != http.StatusBadRequest {
		t.Error("an unknown state was taken")
	}
	call("POST", token, `[{"id":1,"state":"applied","ended":1}]`)
	blocks, err := s.Blocks(ctx, -1)
	if err != nil {
		t.Fatal(err)
	}
	reports, err := s.BlockReports(ctx, blocks)
	if err != nil {
		t.Fatal(err)
	}
	if r := reports[1]; len(r) != 1 || r[0].Machine != "web1" || r[0].State != "applied" || r[0].Ended != 3 || len(reports[99]) != 0 {
		t.Fatalf("reports: %+v", reports)
	}
	// Once lifted, the machine is asked to confirm it is gone, until it does.
	if _, err := s.LiftBlock(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if _, got := call("GET", token, ""); !strings.Contains(got, `"gone":[{"id":1,"source":"203.0.113.9"}]`) {
		t.Fatalf("after lifting: %s", got)
	}
	call("POST", token, `[{"id":1,"state":"removed"}]`)
	if _, got := call("GET", token, ""); !strings.Contains(got, `"gone":[]`) {
		t.Fatalf("after confirming: %s", got)
	}
}
