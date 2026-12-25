package httpapi

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
)

const maxBody = 16 << 10

// readJSON reads the body of a request that changes or computes something.
// Requiring the JSON type means no web page can send one without the browser
// asking first, which this service never allows.
func readJSON(w http.ResponseWriter, r *http.Request, into any) bool {
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if kind != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "send application/json"})
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "that request could not be read"})
		return false
	}
	return true
}

// answer writes body, or says what went wrong.
func answer(w http.ResponseWriter, body any, err error) {
	var input detect.InputError
	switch {
	case errors.As(err, &input):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": input.Message})
	case err != nil:
		serverError(w, err)
	default:
		writeJSON(w, http.StatusOK, body)
	}
}

func (cfg Config) rules(w http.ResponseWriter, r *http.Request) {
	rules, err := detect.Catalog(r.Context(), cfg.Store)
	answer(w, rules, err)
}

type ruleRequest struct {
	Rule    detect.Rule    `json:"rule"`
	Traffic detect.Traffic `json:"traffic"`
	Note    string         `json:"note"`
}

func (cfg Config) tryRule(w http.ResponseWriter, r *http.Request) {
	var in ruleRequest
	if !readJSON(w, r, &in) {
		return
	}
	result, err := detect.Try(r.Context(), cfg.Store, in.Rule, in.Traffic)
	answer(w, result, err)
}

func (cfg Config) saveRule(w http.ResponseWriter, r *http.Request) {
	var in ruleRequest
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.Note) > 200 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "keep the note under 200 characters"})
		return
	}
	id, err := detect.Save(r.Context(), cfg.Store, in.Rule, in.Traffic, in.Note)
	answer(w, map[string]string{"id": id}, err)
}

func (cfg Config) restoreRule(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Version int `json:"version"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	err := detect.Restore(r.Context(), cfg.Store, r.PathValue("id"), in.Version)
	answer(w, map[string]string{"id": r.PathValue("id")}, err)
}
