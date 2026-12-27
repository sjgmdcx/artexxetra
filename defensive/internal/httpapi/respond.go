package httpapi

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/sjgmdcx/artexxetra/defensive/internal/block"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func (cfg Config) emergency(w http.ResponseWriter, r *http.Request) {
	stop, err := cfg.Store.Stopped(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stop": stop})
}

func (cfg Config) startStop(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason string `json:"reason"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" || len(reason) > 300 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Say why, in up to 300 characters."})
		return
	}
	cfg.switched(w, "It is already on.", func() (bool, error) { return cfg.Store.StartStop(r.Context(), reason) })
}

func (cfg Config) endStop(w http.ResponseWriter, r *http.Request) {
	var in struct{}
	if !readJSON(w, r, &in) {
		return
	}
	cfg.switched(w, "It is already off.", func() (bool, error) { return cfg.Store.EndStop(r.Context()) })
}

func (cfg Config) switched(w http.ResponseWriter, already string, do func() (bool, error)) {
	switch done, err := do(); {
	case err != nil:
		serverError(w, err)
	case !done:
		writeJSON(w, http.StatusConflict, map[string]string{"error": already})
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func (cfg Config) proposals(w http.ResponseWriter, r *http.Request) {
	all, err := cfg.Store.Proposals(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, all)
}

// decideProposal records a person's answer, and on approval does exactly what
// was proposed.
func (cfg Config) decideProposal(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Approve bool `json:"approve"`
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !readJSON(w, r, &in) {
		return
	}
	p, found, err := cfg.Store.Proposal(r.Context(), id)
	if err != nil {
		serverError(w, err)
		return
	}
	gone := func() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "It has expired or been answered."})
	}
	if !found || p.State != "waiting" {
		gone()
		return
	}
	if in.Approve {
		// What was fine when proposed may not be now.
		exact := p
		why, err := block.Check(r.Context(), cfg.Store, cfg.NeverBlock, cfg.Sites.serves, &exact)
		if err != nil {
			serverError(w, err)
			return
		}
		if why != "" {
			writeJSON(w, http.StatusConflict, map[string]string{"error": why})
			return
		}
	}
	answered, err := cfg.Store.DecideProposal(r.Context(), p, in.Approve)
	switch {
	case err != nil:
		serverError(w, err)
	case !answered:
		gone()
	case !in.Approve:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	default:
		done, err := cfg.apply(r.Context(), p)
		switch {
		case err != nil:
			serverError(w, err)
		case !done:
			writeJSON(w, http.StatusConflict, map[string]string{"error": "Approved, but it is already in force."})
		default:
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		}
	}
}

func (cfg Config) apply(ctx context.Context, p store.Proposal) (bool, error) {
	reason := p.Reason + " (proposal " + strconv.FormatInt(p.ID, 10) + ")"
	switch p.Kind {
	case store.ProposeBlock:
		return cfg.Store.AddBlock(ctx, p.Source, reason, p.Length())
	case store.ProposeChallenge:
		return cfg.Store.AddChallenge(ctx, p.Source, reason, p.Length())
	}
	return cfg.Store.Contain(ctx, store.Containment{Kind: p.Kind, Machine: p.Machine, Account: p.Account, Reason: reason}, p.Length())
}
