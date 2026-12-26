package httpapi

import (
	"net/http"
	"strings"
)

func (cfg Config) evidence(w http.ResponseWriter, r *http.Request) {
	id, ok := alertID(w, r)
	if !ok {
		return
	}
	found, err := cfg.Store.EvidenceFor(r.Context(), id)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, found)
}

func (cfg Config) askEvidence(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Machine string `json:"machine"`
	}
	id, ok := alertID(w, r)
	if !ok || !readJSON(w, r, &in) {
		return
	}
	asked, err := cfg.Store.AskEvidence(r.Context(), id, strings.TrimSpace(in.Machine))
	switch {
	case err != nil:
		serverError(w, err)
	case !asked:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "That alert is not about that machine."})
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
