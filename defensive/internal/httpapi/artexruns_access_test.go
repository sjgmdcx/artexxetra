package httpapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
	"github.com/sjgmdcx/artexxetra/defensive/internal/runner"
)

// Starting and stopping ARTEX runs each need their own permission. A viewer may
// read the list and nothing more. The checks below use requests that fail before
// ARTEX is called, so no network is needed.
func TestArtexRunsNeedTheirOwnPermissions(t *testing.T) {
	p := newIdP(t)
	cfg := authedConfig(t, p, "boss@example.com")
	client, err := artex.New("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Runs = runner.New(client, nil)
	h := New(cfg)
	signIn(t, h, p, p.good("boss", "boss@example.com"))
	ann := signIn(t, h, p, p.good("ann", "ann@example.com"))
	annID := idOf(t, cfg, "ann")

	for _, role := range []string{"viewer", "operator", "responder"} {
		if err := cfg.Store.SaveRole(t.Context(), role, []string{role}); err != nil {
			t.Fatal(err)
		}
	}
	start := func(cookie string) int {
		return call(h, http.MethodPost, "/api/artex/runs", `{"goal":"x"}`, cookie, "").Code
	}
	stop := func(cookie string) int {
		return call(h, http.MethodPost, "/api/artex/runs/42/stop", `{}`, cookie, "").Code
	}

	if err := cfg.Store.SetRoles(t.Context(), annID, []string{"viewer"}); err != nil {
		t.Fatal(err)
	}
	if rec := call(h, http.MethodGet, "/api/artex/runs", "", ann, ""); rec.Code != http.StatusOK {
		t.Fatalf("a viewer reading runs got %d", rec.Code)
	}
	if got := start(ann); got != http.StatusForbidden {
		t.Errorf("a viewer starting a run got %d, want 403", got)
	}
	if got := stop(ann); got != http.StatusForbidden {
		t.Errorf("a viewer stopping a run got %d, want 403", got)
	}

	if err := cfg.Store.SetRoles(t.Context(), annID, []string{"responder"}); err != nil {
		t.Fatal(err)
	}
	if rec := call(h, http.MethodPost, "/api/session/role", `{"role":"responder"}`, ann, ""); rec.Code != http.StatusOK {
		t.Fatalf("switching role answered %d", rec.Code)
	}
	if got := start(ann); got != http.StatusForbidden {
		t.Errorf("a responder starting a run got %d, want 403", got)
	}
	if got := stop(ann); got == http.StatusForbidden {
		t.Errorf("a responder stopping a run was refused by permission")
	}

	if err := cfg.Store.SetRoles(t.Context(), annID, []string{"operator"}); err != nil {
		t.Fatal(err)
	}
	if rec := call(h, http.MethodPost, "/api/session/role", `{"role":"operator"}`, ann, ""); rec.Code != http.StatusOK {
		t.Fatalf("switching role answered %d", rec.Code)
	}
	rec := call(h, http.MethodPost, "/api/artex/runs", `{"goal":"x"}`, ann, "")
	if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "Your role") {
		t.Errorf("an operator starting a run got %d %s, want the plan refused (400) not the permission (403)", rec.Code, rec.Body.String())
	}
}
