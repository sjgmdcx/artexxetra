package httpapi

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
	"github.com/sjgmdcx/artexxetra/defensive/internal/story"
)

type alert struct {
	store.Alert
	Severity string `json:"severity"`
	// Rules are the names of the rules that fired, the most severe first.
	Rules []string `json:"rules"`
	Next  string   `json:"next"` // the one step to take
}

func (cfg Config) alerts(w http.ResponseWriter, r *http.Request) {
	found, err := cfg.Store.Alerts(r.Context(), store.MaxResults)
	if err != nil {
		serverError(w, err)
		return
	}
	out, err := cfg.described(r.Context(), found)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// described adds to each alert the rules that fired and what to do.
func (cfg Config) described(ctx context.Context, found []store.Alert) ([]alert, error) {
	rules, err := detect.Rules(ctx, cfg.Store)
	if err != nil {
		return nil, err
	}
	out := make([]alert, len(found))
	for i, a := range found {
		out[i] = alert{Alert: a, Severity: detect.Severities[min(max(a.Severity, 0), len(detect.Severities)-1)], Rules: []string{}}
		fired := map[string]bool{}
		for _, d := range a.Evidence {
			fired[d.Rule] = true
		}
		// Most severe first. Rules of equal severity keep the order of the list.
		for level := len(detect.Severities) - 1; level >= 0; level-- {
			for _, rule := range rules {
				if fired[rule.ID] && rule.Severity == detect.Severities[level] {
					if len(out[i].Rules) == 0 {
						out[i].Next = rule.Next
					}
					out[i].Rules = append(out[i].Rules, rule.Name)
				}
			}
		}
	}
	return out, nil
}

// stories joins alerts that look like steps of one attack.
func (cfg Config) stories(w http.ResponseWriter, r *http.Request) {
	found, err := cfg.Store.Alerts(r.Context(), store.MaxResults)
	if err != nil {
		serverError(w, err)
		return
	}
	linked, err := story.Link(r.Context(), cfg.Store, found)
	if err != nil {
		serverError(w, err)
		return
	}
	apart, err := cfg.Store.Apart(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	alerts, err := cfg.described(r.Context(), found)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stories": linked, "alerts": alerts, "apart": append([]int64{}, slices.Sorted(maps.Keys(apart))...)})
}

func (cfg Config) setApart(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Apart bool `json:"apart"`
	}
	id, ok := alertID(w, r)
	if !ok || !readJSON(w, r, &in) {
		return
	}
	done, err := cfg.Store.SetApart(r.Context(), id, in.Apart)
	changedAlert(w, done, err)
}

func (cfg Config) closeAlert(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason string `json:"reason"`
	}
	id, ok := alertID(w, r)
	if !ok || !readJSON(w, r, &in) {
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" || len(reason) > 300 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Say why you are closing it, in up to 300 characters."})
		return
	}
	done, err := cfg.Store.CloseAlert(r.Context(), id, reason)
	changedAlert(w, done, err)
}

func (cfg Config) reopenAlert(w http.ResponseWriter, r *http.Request) {
	var in struct{}
	id, ok := alertID(w, r)
	if !ok || !readJSON(w, r, &in) {
		return
	}
	done, err := cfg.Store.ReopenAlert(r.Context(), id)
	changedAlert(w, done, err)
}

func alertID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
	}
	return id, err == nil
}

func changedAlert(w http.ResponseWriter, done bool, err error) {
	switch {
	case err != nil:
		serverError(w, err)
	case !done:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "That alert has already changed."})
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
