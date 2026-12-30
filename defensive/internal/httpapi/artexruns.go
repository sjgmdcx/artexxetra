package httpapi

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/sjgmdcx/artexxetra/defensive/internal/runner"
)

const runsOff = "Runs are off. Start the service with -artex-runs to allow them."

// artexRuns lists the runs this service started. It is empty when runs are off.
func (cfg Config) artexRuns(w http.ResponseWriter, _ *http.Request) {
	if cfg.Runs == nil {
		writeJSON(w, http.StatusOK, []runner.Run{})
		return
	}
	writeJSON(w, http.StatusOK, cfg.Runs.List())
}

// startArtexRun creates an ARTEX task. It never sends turbo or a gate setting
// from the console: the runner always sets them.
func (cfg Config) startArtexRun(w http.ResponseWriter, r *http.Request) {
	if cfg.Runs == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": runsOff})
		return
	}
	var in struct {
		Name    string   `json:"name"`
		Goal    string   `json:"goal"`
		Targets []string `json:"targets"`
		Minutes int      `json:"minutes"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	plan := runner.Plan{Name: in.Name, Goal: in.Goal, Targets: in.Targets, Minutes: in.Minutes}
	if err := runner.Check(&plan); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	run, err := cfg.Runs.Start(r.Context(), plan)
	switch {
	case errors.Is(err, runner.ErrBusy):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case err != nil:
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "run": run})
	default:
		writeJSON(w, http.StatusOK, run)
	}
}

// stopArtexRun pauses a run this service started.
func (cfg Config) stopArtexRun(w http.ResponseWriter, r *http.Request) {
	if cfg.Runs == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": runsOff})
		return
	}
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 63)
	if err != nil || id == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the run must be a number"})
		return
	}
	if err := cfg.Runs.Stop(r.Context(), strconv.FormatUint(id, 10)); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
