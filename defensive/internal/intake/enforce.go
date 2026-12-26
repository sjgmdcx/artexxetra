package intake

import (
	"encoding/json"
	"log/slog"
	"math"
	"net/http"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/enforce"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// toEnforce tells a machine what to block, and which of the blocks it holds
// have ended, for it to confirm they are gone.
func (cfg Config) toEnforce(w http.ResponseWriter, r *http.Request, sender string) {
	now := time.Now()
	apply, _, err := cfg.current(r, now)
	var held []store.Block
	if err == nil {
		held, err = cfg.Store.HeldBy(r.Context(), sender)
	}
	if err != nil {
		slog.Error("could not list the blocks", "error", err)
		refuse(w, http.StatusInternalServerError, "try again later")
		return
	}
	out := enforce.List{Blocks: []enforce.Block{}, Gone: []enforce.Block{}}
	active := map[int64]bool{}
	for _, b := range apply {
		if b.Challenge {
			continue // a firewall can't ask anyone to prove anything
		}
		active[b.ID] = true
		out.Blocks = append(out.Blocks, enforce.Block{ID: b.ID, Source: b.Source, Seconds: int(math.Ceil(b.Until.Sub(now).Seconds()))})
	}
	for _, b := range held {
		if !active[b.ID] {
			out.Gone = append(out.Gone, enforce.Block{ID: b.ID, Source: b.Source})
		}
	}
	answer(w, http.StatusOK, out)
}

// enforced records what a machine did.
func (cfg Config) enforced(w http.ResponseWriter, r *http.Request, sender string) {
	var in []enforce.Report
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&in); err != nil {
		refuse(w, http.StatusBadRequest, "send the reports as JSON of up to 1 MiB")
		return
	}
	var reports []store.BlockReport
	for _, one := range in {
		if one.State != store.BlockApplied && one.State != store.BlockFailed && one.State != store.BlockRemoved {
			refuse(w, http.StatusBadRequest, "a state is applied, failed or removed")
			return
		}
		detail := []rune(one.Detail)
		reports = append(reports, store.BlockReport{Block: one.ID, State: one.State,
			Detail: string(detail[:min(len(detail), 300)]), Ended: max(min(one.Ended, 1_000_000), 0)})
	}
	if err := cfg.Store.ReportBlocks(r.Context(), sender, reports); err != nil {
		slog.Error("could not record the blocks applied", "from", sender, "error", err)
		refuse(w, http.StatusInternalServerError, "try again later")
		return
	}
	answer(w, http.StatusOK, map[string]bool{"ok": true})
}
