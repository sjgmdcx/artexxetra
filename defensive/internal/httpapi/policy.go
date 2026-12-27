package httpapi

import (
	"net/http"
	"slices"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/respond"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func (cfg Config) policy(w http.ResponseWriter, r *http.Request) {
	policies, err := cfg.Store.Policies(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	decisions, err := cfg.Store.Decisions(r.Context(), 100)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": policies, "decisions": decisions,
		"limit": cfg.autoLimit(), "dryRunHours": cfg.DryRun.Hours()})
}

func (cfg Config) autoLimit() int {
	if cfg.AutoLimit == 0 {
		return respond.DefaultLimit
	}
	return cfg.AutoLimit
}

func (cfg Config) setPolicy(w http.ResponseWriter, r *http.Request) {
	var in store.Policy
	if !readJSON(w, r, &in) {
		return
	}
	rules, err := detect.Rules(r.Context(), cfg.Store)
	if err != nil {
		serverError(w, err)
		return
	}
	policies, err := cfg.Store.Policies(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	var was store.Policy
	if i := slices.IndexFunc(policies, func(p store.Policy) bool { return p.Rule == in.Rule }); i >= 0 {
		was = policies[i]
	}
	var problem string
	switch {
	case !slices.ContainsFunc(rules, func(rule detect.Rule) bool { return rule.ID == in.Rule }):
		problem = "Choose a rule."
	case !slices.Contains([]string{store.PolicyNotify, store.PolicyDry, store.PolicyAsk, store.PolicyAct}, in.Mode):
		problem = "Choose what it should do."
	case in.Minutes < 1 || in.Minutes > respond.MaxMinutes:
		problem = "An automatic block lasts from 1 minute to 24 hours."
	case in.Mode != store.PolicyAct || was.Mode == store.PolicyAct:
	case was.Mode != store.PolicyDry || time.Since(was.Since) < cfg.DryRun:
		problem = "Give it a dry run of " + cfg.DryRun.String() + " first, then read what it would have blocked."
	}
	if problem != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
		return
	}
	if err := cfg.Store.SetPolicy(r.Context(), in); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
