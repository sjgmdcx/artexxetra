package httpapi

import (
	"net/http"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// health says whether the pipeline from logs to blocks is working, and how long
// each step has taken in the last day.
func (cfg Config) health(w http.ResponseWriter, r *http.Request) {
	arrivals, err := cfg.Store.Arrivals(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	failures, err := cfg.Store.RuleFailures(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	detect, enforce, err := cfg.Store.Delays(r.Context(), time.Now().Add(-24*time.Hour))
	if err != nil {
		serverError(w, err)
		return
	}
	type log struct {
		File       string    `json:"file"`
		Host       string    `json:"host"`
		Last       time.Time `json:"last"`
		Lag        *float64  `json:"lagSeconds,omitempty"`
		Lines      int       `json:"lines"`
		Unreadable int       `json:"unreadable"`
	}
	logs := make([]log, len(arrivals))
	for i, a := range arrivals {
		logs[i] = log{File: a.File, Host: a.Host, Last: a.Last, Lines: a.Lines, Unreadable: a.Unreadable}
		if a.Lag != nil {
			seconds := a.Lag.Seconds()
			logs[i].Lag = &seconds
		}
	}
	type spread struct {
		Count   int     `json:"count"`
		Typical float64 `json:"typicalSeconds"`
		Longest float64 `json:"longestSeconds"`
	}
	of := func(s store.Spread) spread { return spread{s.Count, s.Typical.Seconds(), s.Longest.Seconds()} }
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs, "failing": failures, "detection": of(detect), "enforcement": of(enforce)})
}
