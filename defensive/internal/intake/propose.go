package intake

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"

	"github.com/sjgmdcx/artexxetra/defensive/internal/block"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// propose takes one exact response that another tool suggests. Nothing happens
// unless a person approves it at the console before it expires.
func (cfg Config) propose(w http.ResponseWriter, r *http.Request, sender string) {
	var in struct {
		Kind    string `json:"kind"`
		Source  string `json:"source"`
		Machine string `json:"machine"`
		Account string `json:"account"`
		Minutes int    `json:"minutes"`
		Reason  string `json:"reason"`
	}
	strict := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	strict.DisallowUnknownFields()
	if err := strict.Decode(&in); err != nil {
		refuse(w, http.StatusBadRequest, "send kind, source or machine and account, minutes and reason as JSON")
		return
	}
	p := store.Proposal{Kind: in.Kind, Source: in.Source, Machine: in.Machine, Account: in.Account,
		Seconds: block.Seconds(in.Minutes), Reason: in.Reason, Proposer: sender}
	serves := func(site string) bool {
		for _, sites := range cfg.Sites {
			if slices.Contains(sites, site) {
				return true
			}
		}
		return false
	}
	why, err := block.Check(r.Context(), cfg.Store, cfg.NeverBlock, serves, &p)
	var id int64
	var taken bool
	if err == nil && why == "" {
		id, taken, err = cfg.Store.Propose(store.By(r.Context(), "sender "+sender), p)
	}
	switch {
	case err != nil:
		slog.Error("could not take a proposal", "from", sender, "error", err)
		refuse(w, http.StatusInternalServerError, "try again later")
	case why != "":
		refuse(w, http.StatusBadRequest, why)
	case !taken:
		refuse(w, http.StatusTooManyRequests, "you have too many proposals waiting")
	default:
		answer(w, http.StatusOK, map[string]int64{"id": id})
	}
}

// stopped answers "stopped" or "running".
func (cfg Config) stopped(w http.ResponseWriter, r *http.Request, _ string) {
	stop, err := cfg.Store.Stopped(r.Context())
	if err != nil {
		slog.Error("could not read the emergency stop", "error", err)
		refuse(w, http.StatusInternalServerError, "try again later")
		return
	}
	state := "running\n"
	if stop != nil {
		state = "stopped\n"
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	io.WriteString(w, state)
}
