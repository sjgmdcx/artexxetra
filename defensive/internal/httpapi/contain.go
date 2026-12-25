package httpapi

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/block"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func (cfg Config) containments(w http.ResponseWriter, r *http.Request) {
	all, err := cfg.Store.Containments(r.Context(), store.MaxResults)
	if err != nil {
		serverError(w, err)
		return
	}
	machines, err := cfg.Store.SenderNames(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	type shown struct {
		store.Containment
		Active bool `json:"active"`
	}
	out := make([]shown, len(all))
	for i, c := range all {
		out[i] = shown{c, c.Active(time.Now())}
	}
	writeJSON(w, http.StatusOK, map[string]any{"containments": out, "machines": machines})
}

type containRequest struct {
	Kind    string `json:"kind"`
	Machine string `json:"machine"`
	Account string `json:"account"`
}

// effect says what a containment would do, or why it can't be made.
func (cfg Config) effect(ctx context.Context, in containRequest) (lines []string, refusal string, err error) {
	machines, err := cfg.Store.SenderNames(ctx)
	if err != nil {
		return nil, "", err
	}
	known := slices.Contains(machines, in.Machine)
	switch {
	case in.Kind != store.IsolateMachine && in.Kind != store.LockAccount:
		return nil, "Choose a machine or an account.", nil
	case in.Kind == store.IsolateMachine && !known:
		return nil, "Choose a machine that sends us logs. Only those can be told to cut themselves off.", nil
	case in.Kind == store.IsolateMachine && in.Account != "":
		return nil, "Isolating a machine takes no account.", nil
	case in.Kind == store.LockAccount && !block.AccountName.MatchString(in.Account):
		return nil, "Give the account's name, without spaces.", nil
	case in.Kind == store.LockAccount && in.Account == "root":
		return nil, "root is never locked. Isolate the machine instead.", nil
	case in.Kind == store.LockAccount && !known && !cfg.Sites.serves(in.Machine):
		return nil, "Choose a machine that sends us logs, or a site one serves.", nil
	}
	sites := cfg.Sites.Of(in.Machine)
	if in.Kind == store.LockAccount && !known {
		sites = []string{in.Machine}
	}
	seen, err := cfg.Store.EffectOf(ctx, sites, in.Account)
	if err != nil {
		return nil, "", err
	}
	count := strconv.Itoa
	if in.Kind == store.IsolateMachine {
		return []string{
			in.Machine + " will talk to nothing but the addresses it is set to keep.",
			"It serves " + strings.Join(sites, ", ") + ". Web requests in the last hour: " + count(seen.Requests) + ". Accounts that signed in during the last day: " + count(seen.Accounts) + ".",
			"If ARTEXXETRA runs on it, do not isolate it.",
		}, "", nil
	}
	lines = []string{"The account " + in.Account + " will be refused on " + in.Machine + "."}
	if len(seen.Places) > 0 {
		lines = append(lines, "In the last day it signed in from "+strings.Join(seen.Places, ", ")+".")
	} else {
		lines = append(lines, "We saw no sign-in by it in the last day.")
	}
	return append(lines, "Sessions that are already open stay open. An application must read the list and apply it."), "", nil
}

func (cfg Config) containCheck(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	lines, refusal, err := cfg.effect(r.Context(), containRequest{q.Get("kind"), q.Get("machine"), q.Get("account")})
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"effect": append([]string{}, lines...), "refusal": refusal})
}

func (cfg Config) contain(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind    string `json:"kind"`
		Machine string `json:"machine"`
		Account string `json:"account"`
		Minutes int    `json:"minutes"`
		Reason  string `json:"reason"`
		Confirm bool   `json:"confirm"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	_, problem, err := cfg.effect(r.Context(), containRequest{in.Kind, in.Machine, in.Account})
	if err != nil {
		serverError(w, err)
		return
	}
	reason := strings.TrimSpace(in.Reason)
	switch {
	case problem != "":
	case !in.Confirm:
		problem = "Confirm that you have read what it will do."
	case in.Minutes < 1 || in.Minutes > int(block.MaxContain/time.Minute):
		problem = "It lasts from 1 minute to 7 days."
	case reason == "" || len(reason) > 300:
		problem = "Say why, in up to 300 characters."
	}
	if problem != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
		return
	}
	done, err := cfg.Store.Contain(r.Context(), store.Containment{Kind: in.Kind, Machine: in.Machine, Account: in.Account, Reason: reason},
		time.Duration(in.Minutes)*time.Minute)
	switch {
	case err != nil:
		serverError(w, err)
	case !done:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "That is already in force."})
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func (cfg Config) release(w http.ResponseWriter, r *http.Request) {
	var in struct{}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !readJSON(w, r, &in) {
		return
	}
	switch done, err := cfg.Store.Release(r.Context(), id); {
	case err != nil:
		serverError(w, err)
	case !done:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "That is no longer in force."})
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
