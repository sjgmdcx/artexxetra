package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/sjgmdcx/artexxetra/defensive/internal/cases"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
	"github.com/sjgmdcx/artexxetra/defensive/internal/triage"
)

const (
	maxOwner = 80
	maxNote  = 2000
)

var statuses = []string{store.StatusNew, store.StatusInvestigating, store.StatusWaiting}

func (cfg Config) alertCase(w http.ResponseWriter, r *http.Request) {
	id, ok := alertID(w, r)
	if !ok {
		return
	}
	c, found, err := cases.Get(r.Context(), cfg.Store, id)
	switch {
	case err != nil:
		serverError(w, err)
	case !found:
		http.NotFound(w, r)
	default:
		writeJSON(w, http.StatusOK, c)
	}
}

// plain reports whether text is short enough, and holds nothing but what a
// person types.
func plain(text string, most int, lines bool) bool {
	return len([]rune(text)) <= most && strings.IndexFunc(text, func(c rune) bool {
		return !unicode.IsPrint(c) && !(lines && (c == '\n' || c == '\t'))
	}) < 0
}

func badRequest(w http.ResponseWriter, message string) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": message})
}

func (cfg Config) setStatus(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Status string `json:"status"`
	}
	id, ok := alertID(w, r)
	if !ok || !readJSON(w, r, &in) {
		return
	}
	if !slices.Contains(statuses, in.Status) {
		badRequest(w, "The status must be new, investigating or waiting.")
		return
	}
	done, err := cfg.Store.SetStatus(r.Context(), id, in.Status)
	changedAlert(w, done, err)
}

func (cfg Config) setOwner(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Owner string `json:"owner"`
	}
	id, ok := alertID(w, r)
	if !ok || !readJSON(w, r, &in) {
		return
	}
	owner := strings.TrimSpace(in.Owner)
	if !plain(owner, maxOwner, false) {
		badRequest(w, "Give a name of up to 80 characters.")
		return
	}
	done, err := cfg.Store.SetOwner(r.Context(), id, owner)
	changedAlert(w, done, err)
}

func (cfg Config) addNote(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Note string `json:"note"`
	}
	id, ok := alertID(w, r)
	if !ok || !readJSON(w, r, &in) {
		return
	}
	note := strings.TrimSpace(strings.ReplaceAll(in.Note, "\r\n", "\n"))
	if note == "" || !plain(note, maxNote, true) {
		badRequest(w, "Write a note of up to 2,000 characters.")
		return
	}
	done, err := cfg.Store.AddNote(r.Context(), id, note)
	changedAlert(w, done, err)
}

// exportCase sends a case and its evidence as a file, and records its hash.
func (cfg Config) exportCase(w http.ResponseWriter, r *http.Request) {
	var in struct{}
	id, ok := alertID(w, r)
	if !ok || !readJSON(w, r, &in) {
		return
	}
	out, found, err := cases.Take(r.Context(), cfg.Store, id)
	if err != nil {
		serverError(w, err)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	file, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		serverError(w, err)
		return
	}
	sum := sha256.Sum256(file)
	if _, err := cfg.Store.Exported(r.Context(), id, hex.EncodeToString(sum[:])); err != nil {
		serverError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="alert-%d.json"`, id))
	_, _ = w.Write(file)
}

// triageAlert asks a model for its opinion on an alert.
func (cfg Config) triageAlert(w http.ResponseWriter, r *http.Request) {
	var in struct{}
	id, ok := alertID(w, r)
	if !ok || !readJSON(w, r, &in) {
		return
	}
	if cfg.Triage == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "No model is set up. Start the service with -triage-model and ANTHROPIC_API_KEY."})
		return
	}
	// A model can take longer than the server gives other requests.
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(triage.Longest + 30*time.Second)); err != nil {
		serverError(w, err)
		return
	}
	result, found, err := cfg.Triage.Ask(r.Context(), id)
	var shown triage.Error
	switch {
	case errors.Is(err, triage.ErrBusy):
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Another alert is being looked at. Try again when it is done."})
	case errors.As(err, &shown):
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": shown.Error()})
	case err != nil:
		serverError(w, err)
	case !found:
		http.NotFound(w, r)
	default:
		writeJSON(w, http.StatusOK, result)
	}
}
