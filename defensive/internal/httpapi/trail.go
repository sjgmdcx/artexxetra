package httpapi

import "net/http"

// trail checks the whole record of actions and returns the latest of it.
func (cfg Config) trail(w http.ResponseWriter, r *http.Request) {
	t, err := cfg.Store.CheckTrail(r.Context(), 200, 0, "")
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}
