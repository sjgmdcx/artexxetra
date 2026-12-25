package httpapi

import (
	"net/http"

	"github.com/sjgmdcx/artexxetra/defensive/internal/replay"
)

func (cfg Config) fixes(w http.ResponseWriter, r *http.Request) {
	fixes, err := replay.Fixes(r.Context(), cfg.Store)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, fixes)
}
