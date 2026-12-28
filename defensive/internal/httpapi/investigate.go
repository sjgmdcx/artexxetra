package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/block"
	"github.com/sjgmdcx/artexxetra/defensive/internal/investigate"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
	"github.com/sjgmdcx/artexxetra/defensive/internal/triage"
)

// investigator is who proposals from an investigation come from.
const investigator = "investigation"

func (cfg Config) investigate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(huntLongest)); err != nil {
		serverError(w, err)
		return
	}
	report, found, err := investigate.Run(r.Context(), cfg.Store, id)
	switch {
	case err != nil:
		serverError(w, err)
		return
	case !found:
		http.NotFound(w, r)
		return
	}
	if _, err := cfg.Store.Investigated(r.Context(), id, report.Note()); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		investigate.Report
		Model bool `json:"model"` // a question can be asked
	}{report, cfg.Triage != nil})
}

// propose puts one of an investigation's steps in front of a person. The step is
// worked out again, so that nothing else can be proposed this way.
func (cfg Config) propose(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var in investigate.Step
	if !readJSON(w, r, &in) {
		return
	}
	report, found, err := investigate.Run(r.Context(), cfg.Store, id)
	switch {
	case err != nil:
		serverError(w, err)
		return
	case !found:
		http.NotFound(w, r)
		return
	}
	i := slices.IndexFunc(report.Steps, func(s investigate.Step) bool {
		return s.Kind != "" && s.Kind == in.Kind && s.Source == in.Source && s.Machine == in.Machine
	})
	if i < 0 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "That is no longer a step to take. Investigate again."})
		return
	}
	step := report.Steps[i]
	p := store.Proposal{Kind: step.Kind, Source: step.Source, Machine: step.Machine, Seconds: step.Seconds,
		Reason: fmt.Sprintf("Investigation of alert %d. %s", id, report.Summary), Proposer: investigator}
	why, err := block.Check(r.Context(), cfg.Store, cfg.NeverBlock, cfg.Sites.serves, &p)
	if err != nil {
		serverError(w, err)
		return
	}
	if why != "" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": why})
		return
	}
	_, taken, err := cfg.Store.Propose(r.Context(), p)
	switch {
	case err != nil:
		serverError(w, err)
	case !taken:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "Too many are waiting. Answer some on Response approvals first."})
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// question asks the model about an alert, with what an investigation counted.
func (cfg Config) question(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var in struct {
		Question string `json:"question"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Question = strings.TrimSpace(in.Question)
	if in.Question == "" || len(in.Question) > triage.MaxQuestion {
		badRequest(w, fmt.Sprintf("Ask a question of up to %d characters.", triage.MaxQuestion))
		return
	}
	if cfg.Triage == nil {
		badRequest(w, "No model is set up. Start the service with -triage-model and ANTHROPIC_API_KEY.")
		return
	}
	// A model can take longer than the server gives other requests.
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(triage.Longest + huntLongest)); err != nil {
		serverError(w, err)
		return
	}
	more, err := cfg.counted(r.Context(), id)
	if err != nil {
		serverError(w, err)
		return
	}
	reply, found, err := cfg.Triage.Question(r.Context(), id, in.Question, more)
	var shown triage.Error
	switch {
	case errors.Is(err, triage.ErrBusy):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "The model is busy with something else. Try again when it has finished."})
	case errors.As(err, &shown):
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": shown.Error()})
	case err != nil:
		serverError(w, err)
	case !found:
		http.NotFound(w, r)
	default:
		writeJSON(w, http.StatusOK, reply)
	}
}

// counted gives an investigation's answers without any name from a log.
func (cfg Config) counted(ctx context.Context, id int64) ([]string, error) {
	report, found, err := investigate.Run(ctx, cfg.Store, id)
	if err != nil || !found {
		return nil, err
	}
	out := []string{fmt.Sprintf("A search of the stored events followed the %q playbook. Its verdict is %s.", report.Playbook, report.Verdict)}
	for _, c := range report.Checks {
		out = append(out, fmt.Sprintf("%s %s, count %d.", c.Question, c.Answer, c.Count))
	}
	return append(out, report.Gaps...), nil
}
