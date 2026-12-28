package httpapi

import (
	"errors"
	"net/http"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/report"
	"github.com/sjgmdcx/artexxetra/defensive/internal/triage"
)

// A report in JSON can take more room than its text.
const maxReport = 2 * report.MaxText

func (cfg Config) readReport(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Text  string `json:"text"`
		Model bool   `json:"model"`
	}
	if !readJSONUpTo(w, r, &in, maxReport) {
		return
	}
	if in.Text == "" || len(in.Text) > report.MaxText {
		badRequest(w, "Paste a report of up to 200 KB.")
		return
	}
	if in.Model && cfg.Triage == nil {
		badRequest(w, "No model is set up. Start the service with -triage-model and ANTHROPIC_API_KEY.")
		return
	}
	found := report.Extract(in.Text)
	if in.Model {
		// A model can take longer than the server gives other requests.
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(triage.Longest + 30*time.Second)); err != nil {
			serverError(w, err)
			return
		}
		var shown triage.Error
		switch err := found.Describe(r.Context(), cfg.Triage, in.Text); {
		case errors.Is(err, triage.ErrBusy):
			found.Problem = "The model is busy with something else. Try again when it has finished."
		case errors.As(err, &shown):
			found.Problem = shown.Error()
		case err != nil:
			serverError(w, err)
			return
		}
	}
	rules, err := detect.Rules(r.Context(), cfg.Store)
	if err != nil {
		serverError(w, err)
		return
	}
	found.Cover(rules)
	writeJSON(w, http.StatusOK, found)
}

func (cfg Config) keepReport(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name       string          `json:"name"`
		Indicators []report.Picked `json:"indicators"`
	}
	if !readJSONUpTo(w, r, &in, maxReport) {
		return
	}
	if err := report.Keep(r.Context(), cfg.Store, in.Name, in.Indicators); err != nil {
		badRequest(w, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"kept": len(in.Indicators)})
}

func (cfg Config) reports(w http.ResponseWriter, r *http.Request) {
	kept, err := cfg.Store.Reports(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Model   bool `json:"model"`
		Reports any  `json:"reports"`
	}{cfg.Triage != nil, kept})
}

func (cfg Config) removeReport(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	found, err := cfg.Store.RemoveReport(r.Context(), in.Name)
	switch {
	case err != nil:
		serverError(w, err)
	case !found:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "There is no report of that name."})
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"removed": true})
	}
}
