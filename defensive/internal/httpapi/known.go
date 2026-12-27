package httpapi

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/block"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// maxTest is the longest one entry of the tester register lasts.
const maxTest = 90 * 24 * time.Hour

// known lists what is protected from blocking. Shared service lists can run to
// thousands of entries, so only their names and sizes are sent.
func (cfg Config) known(w http.ResponseWriter, r *http.Request) {
	all, err := cfg.Store.Known(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	lists, err := cfg.Store.SharedLists(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Entries []store.Known      `json:"entries"`
		Lists   []store.SharedList `json:"lists"`
	}{all, lists})
}

// addKnown records one of our own ranges, or an authorised test.
func (cfg Config) addKnown(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind   string     `json:"kind"`
		Source string     `json:"source"`
		Name   string     `json:"name"`
		Starts *time.Time `json:"starts"`
		Until  *time.Time `json:"until"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	now := time.Now()
	k := store.Known{Kind: in.Kind, Name: strings.TrimSpace(in.Name), Starts: now}
	if in.Starts != nil {
		k.Starts = *in.Starts
	}
	k.Until = in.Until
	p, err := block.Network(strings.TrimSpace(in.Source))
	var problem string
	switch {
	case err != nil:
		problem = err.Error()
	case k.Kind != store.KnownOwn && k.Kind != store.KnownTest:
		problem = "Say whether it is your own range or an authorised test."
	case k.Name == "" || len(k.Name) > 200:
		problem = "Say what it is, in up to 200 characters."
	case k.Kind == store.KnownTest && k.Until == nil:
		problem = "A test needs an end."
	case k.Until != nil && (!k.Until.After(k.Starts) || !k.Until.After(now)):
		problem = "It must end after it starts, and in the future."
	case k.Kind == store.KnownTest && k.Until.Sub(k.Starts) > maxTest:
		problem = "Register a test for at most 90 days at a time."
	}
	if problem != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
		return
	}
	k.Prefix = p.String()
	if err := cfg.Store.AddKnown(r.Context(), k); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (cfg Config) removeKnown(w http.ResponseWriter, r *http.Request) {
	var in struct{}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !readJSON(w, r, &in) {
		return
	}
	switch done, err := cfg.Store.RemoveKnown(r.Context(), id); {
	case err != nil:
		serverError(w, err)
	case !done:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "That entry has already gone."})
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
