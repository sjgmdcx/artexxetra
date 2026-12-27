package intake

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/identity"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// identities tells a connector what to contain, and which of those it acted on
// are over, for it to undo.
func (cfg Config) identities(w http.ResponseWriter, r *http.Request, sender string) {
	all, err := cfg.Store.Containments(r.Context(), -1)
	var stop *store.Stop
	if err == nil {
		stop, err = cfg.Store.Stopped(r.Context())
	}
	var reports map[int64][]store.ContainmentReport
	if err == nil {
		reports, err = cfg.Store.ContainmentReports(r.Context())
	}
	if err != nil {
		slog.Error("could not list the contained identities", "error", err)
		refuse(w, http.StatusInternalServerError, "try again later")
		return
	}
	out := identity.List{Apply: []identity.Entry{}, Gone: []identity.Entry{}}
	now := time.Now()
	for _, c := range all {
		if c.Machine != sender || !identity.Is(c.Kind) {
			continue
		}
		e := identity.Entry{ID: c.ID, Kind: c.Kind, Target: c.Account}
		acted := slices.ContainsFunc(reports[c.ID], func(r store.ContainmentReport) bool {
			return r.Machine == sender && r.State != store.BlockRemoved
		})
		switch {
		case stop == nil && c.Active(now):
			out.Apply = append(out.Apply, e)
		case acted:
			out.Gone = append(out.Gone, e)
		}
	}
	answer(w, http.StatusOK, out)
}

// identified records what a connector did.
func (cfg Config) identified(w http.ResponseWriter, r *http.Request, sender string) {
	var in []identity.Report
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&in); err != nil {
		refuse(w, http.StatusBadRequest, "send the reports as JSON of up to 1 MiB")
		return
	}
	var reports []store.ContainmentReport
	for _, one := range in {
		if one.State != store.BlockApplied && one.State != store.BlockFailed && one.State != store.BlockRemoved {
			refuse(w, http.StatusBadRequest, "a state is applied, failed or removed")
			return
		}
		detail := []rune(one.Detail)
		reports = append(reports, store.ContainmentReport{Containment: one.ID, State: one.State, Detail: string(detail[:min(len(detail), 300)])})
	}
	if err := cfg.Store.ReportContainments(r.Context(), sender, reports); err != nil {
		slog.Error("could not record what was contained", "from", sender, "error", err)
		refuse(w, http.StatusInternalServerError, "try again later")
		return
	}
	answer(w, http.StatusOK, map[string]bool{"ok": true})
}
