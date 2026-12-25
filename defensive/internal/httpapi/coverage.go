package httpapi

import (
	"cmp"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/sjgmdcx/artexxetra/defensive/internal/attack"
	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/replay"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

type technique struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Rules []string `json:"rules"` // rules that are on and name it
	// Results come only from lab runs, the latest run first. None means untested.
	Results []store.LabResult `json:"results"`
}

type coverage struct {
	Version    string      `json:"version"` // of ATT&CK
	Techniques []technique `json:"techniques"`
}

func (cfg Config) coverage(w http.ResponseWriter, r *http.Request) {
	rules, err := detect.Rules(r.Context(), cfg.Store)
	if err != nil {
		serverError(w, err)
		return
	}
	results, err := cfg.Store.LabResults(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	out := coverage{Version: attack.Version, Techniques: []technique{}}
	place := map[string]int{}
	add := func(id string) *technique {
		i, ok := place[id]
		if !ok {
			i = len(out.Techniques)
			place[id] = i
			out.Techniques = append(out.Techniques, technique{ID: id, Name: attack.Names[id], Rules: []string{}, Results: []store.LabResult{}})
		}
		return &out.Techniques[i]
	}
	// Every technique we know of is listed, so that the gaps show.
	for id := range attack.Names {
		add(id)
	}
	for _, rule := range rules {
		if rule.Enabled && rule.Technique != "" {
			t := add(rule.Technique)
			t.Rules = append(t.Rules, rule.Name)
		}
	}
	for _, result := range results {
		t := add(result.Technique)
		t.Results = append(t.Results, result)
	}
	slices.SortFunc(out.Techniques, func(a, b technique) int { return cmp.Compare(a.ID, b.ID) })
	writeJSON(w, http.StatusOK, out)
}

var labOutcomes = []string{replay.Blocked, replay.Detected, replay.LoggedOnly, replay.Missed}

func (cfg Config) addResult(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Technique string `json:"technique"`
		Run       int64  `json:"run"`
		Outcome   string `json:"outcome"`
		Note      string `json:"note"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	note := strings.TrimSpace(in.Note)
	var problem string
	switch {
	case attack.Names[in.Technique] == "":
		problem = "Choose a technique from the list."
	case !slices.Contains(labOutcomes, in.Outcome):
		problem = "The result must be blocked, detected, logged only or missed."
	case len(note) > 300:
		problem = "Keep the note under 300 characters."
	}
	if problem == "" {
		done, err := cfg.Store.AddLabResult(r.Context(), in.Run, in.Technique, in.Outcome, note)
		if err != nil {
			serverError(w, err)
			return
		}
		if !done {
			problem = "Choose an imported lab run."
		}
	}
	if problem != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (cfg Config) removeResult(w http.ResponseWriter, r *http.Request) {
	var in struct{}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !readJSON(w, r, &in) {
		return
	}
	switch done, err := cfg.Store.RemoveLabResult(r.Context(), id); {
	case err != nil:
		serverError(w, err)
	case !done:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "That result has already been removed."})
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
