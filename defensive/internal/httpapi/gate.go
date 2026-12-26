package httpapi

import "net/http"

func (cfg Config) heldCalls(w http.ResponseWriter, r *http.Request) {
	found, err := cfg.Store.HeldCalls(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, found)
}

func (cfg Config) decideCall(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Approve bool `json:"approve"`
	}
	id, ok := alertID(w, r)
	if !ok || !readJSON(w, r, &in) {
		return
	}
	done, err := cfg.Store.DecideCall(r.Context(), id, in.Approve)
	switch {
	case err != nil:
		serverError(w, err)
	case !done:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "That call has already been answered."})
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
