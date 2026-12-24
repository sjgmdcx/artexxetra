package httpapi

import (
	"database/sql"
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/replay"
)

func (cfg Config) replay(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var offset *time.Duration
	if text := r.URL.Query().Get("offset"); text != "" {
		seconds, err := strconv.ParseFloat(text, 64)
		if err != nil || math.IsNaN(seconds) || math.Abs(seconds) > replay.MaxOffset.Seconds() {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "offset must be a number of seconds, up to 900 either way"})
			return
		}
		d := time.Duration(math.Round(seconds)) * time.Second
		offset = &d
	}
	out, err := replay.Build(r.Context(), cfg.Store, id, offset)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
