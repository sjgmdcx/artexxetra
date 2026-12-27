package httpapi

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/block"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func (cfg Config) blocks(w http.ResponseWriter, r *http.Request) {
	blocks, err := cfg.Store.Blocks(r.Context(), store.MaxResults)
	if err != nil {
		serverError(w, err)
		return
	}
	reports, err := cfg.Store.BlockReports(r.Context(), blocks)
	if err != nil {
		serverError(w, err)
		return
	}
	type shown struct {
		store.Block
		Active bool `json:"active"`
		// Held says why a block in force is not being sent to any machine.
		Held string `json:"held,omitempty"`
		// Machines is what each machine says it did about it.
		Machines []store.BlockReport `json:"machines,omitempty"`
	}
	guard, err := block.NewGuard(r.Context(), cfg.Store, cfg.NeverBlock)
	if err != nil {
		serverError(w, err)
		return
	}
	out := make([]shown, len(blocks))
	for i, b := range blocks {
		out[i] = shown{Block: b, Active: b.Active(time.Now()), Machines: reports[b.ID]}
		if p, err := block.Source(b.Source); err == nil && out[i].Active {
			if out[i].Held, err = guard.Never(p); err != nil {
				serverError(w, err)
				return
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// blockCheck says who else a block would affect, before anyone makes it.
func (cfg Config) blockCheck(w http.ResponseWriter, r *http.Request) {
	p, err := block.Source(r.URL.Query().Get("source"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	use, err := cfg.Store.UseOf(r.Context(), p)
	if err != nil {
		serverError(w, err)
		return
	}
	guard, err := block.NewGuard(r.Context(), cfg.Store, cfg.NeverBlock)
	if err != nil {
		serverError(w, err)
		return
	}
	refusal, err := guard.Never(p)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Source  string `json:"source"`
		Refusal string `json:"refusal"`
		store.Use
	}{block.Name(p), refusal, use})
}

func (cfg Config) addBlock(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Source  string `json:"source"`
		Minutes int    `json:"minutes"`
		Reason  string `json:"reason"`
		// Challenge asks the source to prove it is a person instead.
		Challenge bool `json:"challenge"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	reason := strings.TrimSpace(in.Reason)
	p, err := block.Source(in.Source)
	var problem string
	switch {
	case err != nil:
		problem = err.Error()
	case in.Minutes < 1 || in.Minutes > int(block.MaxLength/time.Minute):
		problem = "A block lasts from 1 minute to 30 days."
	case reason == "" || len(reason) > 300:
		problem = "Say why you are blocking it, in up to 300 characters."
	default:
		guard, err := block.NewGuard(r.Context(), cfg.Store, cfg.NeverBlock)
		if err != nil {
			serverError(w, err)
			return
		}
		if problem, err = guard.Never(p); err != nil {
			serverError(w, err)
			return
		}
	}
	if problem != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
		return
	}
	add, taken := cfg.Store.AddBlock, "It is already blocked."
	if in.Challenge {
		add, taken = cfg.Store.AddChallenge, "It is already challenged or blocked."
	}
	done, err := add(r.Context(), block.Name(p), reason, time.Duration(in.Minutes)*time.Minute)
	switch {
	case err != nil:
		serverError(w, err)
	case !done:
		writeJSON(w, http.StatusConflict, map[string]string{"error": taken})
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func (cfg Config) liftBlock(w http.ResponseWriter, r *http.Request) {
	var in struct{}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !readJSON(w, r, &in) {
		return
	}
	switch done, err := cfg.Store.LiftBlock(r.Context(), id); {
	case err != nil:
		serverError(w, err)
	case !done:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "That block is no longer in force."})
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func (cfg Config) blockList(w http.ResponseWriter, r *http.Request) {
	list, err := block.List(r.Context(), cfg.Store, cfg.NeverBlock)
	if err != nil {
		serverError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	io.WriteString(w, list)
}
