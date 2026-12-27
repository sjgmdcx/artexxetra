package intake

// Blocks are served the way CrowdSec's local API serves its decisions, so that
// CrowdSec's own blockers ("bouncers") can enforce them unchanged. Only the
// part those blockers use is served. CrowdSec is MIT licensed; none of its code
// is here.

import (
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/block"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// overlap is how far back a list of changes reaches beyond the last one, so
// that a block made while that one was being written is not lost. Hearing of a
// block or its end twice does no harm.
const overlap = 2 * time.Second

type decision struct {
	ID       int64  `json:"id"`
	Origin   string `json:"origin"`
	Type     string `json:"type"`
	Scope    string `json:"scope"` // Ip or Range
	Value    string `json:"value"`
	Duration string `json:"duration"` // left to run, as Go writes a duration
	// Scenario is what CrowdSec calls the reason. Ours is not sent, because
	// what a person wrote there is no business of the machine that blocks.
	Scenario string `json:"scenario"`
}

func asDecision(b store.Block, now time.Time) decision {
	scope := "Ip"
	if strings.Contains(b.Source, "/") {
		scope = "Range"
	}
	// CrowdSec calls a challenge a captcha. Blockers leave out the types they
	// can't apply.
	kind, scenario := "ban", "artexxetra/block"
	if b.Challenge {
		kind, scenario = "captcha", "artexxetra/challenge"
	}
	left := max(b.Until.Sub(now), 0).Round(time.Second)
	return decision{ID: b.ID, Origin: "artexxetra", Type: kind, Scope: scope, Value: b.Source,
		Duration: left.String(), Scenario: scenario}
}

// blocker runs next for the blocker whose key the request carries.
func (cfg Config) blocker(next func(http.ResponseWriter, *http.Request, store.Blocker)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var found store.Blocker
		var ok bool
		if key := r.Header.Get("X-Api-Key"); key != "" {
			var err error
			if found, ok, err = cfg.Store.Blocker(r.Context(), key); err != nil {
				failed(w, "could not check a blocker", err)
				return
			}
		}
		if !ok {
			refuse(w, http.StatusUnauthorized, "send a blocker's key")
			return
		}
		next(w, r, found)
	}
}

// current returns the blocks in force, apart from those that must never be
// blocked, which it returns second.
func (cfg Config) current(r *http.Request, now time.Time) (apply, never []store.Block, err error) {
	blocks, err := cfg.Store.Blocks(r.Context(), -1)
	if err != nil {
		return nil, nil, err
	}
	guard, err := block.NewGuard(r.Context(), cfg.Store, cfg.NeverBlock)
	if err != nil {
		return nil, nil, err
	}
	for _, b := range blocks {
		p, err := block.Source(b.Source)
		if err != nil || !b.Active(now) {
			continue
		}
		why, err := guard.Never(p)
		switch {
		case err != nil:
			return nil, nil, err
		case why != "":
			never = append(never, b)
		default:
			apply = append(apply, b)
		}
	}
	return apply, never, nil
}

// stream answers what has changed since the blocker last asked, or everything
// in force when it says it is starting.
func (cfg Config) stream(w http.ResponseWriter, r *http.Request, from store.Blocker) {
	// A HEAD request only tests the key, and must not count as having asked.
	if r.Method == http.MethodHead {
		return
	}
	now := time.Now()
	apply, never, err := cfg.current(r, now)
	if err != nil {
		failed(w, "could not list the blocks", err)
		return
	}
	since := time.Time{}
	if r.URL.Query().Get("startup") != "true" && !from.Asked.IsZero() {
		since = from.Asked.Add(-overlap)
	}
	// Blocks held back until now are sent again, though they are not new.
	released := false
	if !since.IsZero() {
		if released, err = cfg.Store.Released(r.Context(), since); err != nil {
			failed(w, "could not tell what was released", err)
			return
		}
	}
	added, deleted := []decision{}, []decision{}
	ended := never
	if !since.IsZero() {
		gone, err := cfg.Store.EndedSince(r.Context(), since)
		if err != nil {
			failed(w, "could not list the ended blocks", err)
			return
		}
		ended = append(ended, gone...)
	}
	for _, b := range ended {
		// One that has since been blocked again stays blocked. A challenge and a
		// block are told apart, as not every blocker applies both.
		if !slices.ContainsFunc(apply, func(a store.Block) bool { return a.Source == b.Source && a.Challenge == b.Challenge }) {
			b.Until = now
			deleted = append(deleted, asDecision(b, now))
		}
	}
	for _, b := range apply {
		if released || !b.Created.Before(since) {
			added = append(added, asDecision(b, now))
		}
	}
	// Recorded before answering: if the answer is lost, the blocker asks again
	// within the overlap, or starts again and is told everything.
	if err := cfg.Store.BlockerAsked(r.Context(), from.Name, now); err != nil {
		slog.Warn("could not record that a blocker asked", "blocker", from.Name, "error", err)
	}
	answer(w, http.StatusOK, map[string][]decision{"new": added, "deleted": deleted})
}

// decisions answers whether one address is blocked, for a blocker that asks
// about each visitor. As CrowdSec does, it answers null when it is not.
func (cfg Config) decisions(w http.ResponseWriter, r *http.Request, from store.Blocker) {
	var ip netip.Addr
	if text := r.URL.Query().Get("ip"); text != "" {
		var err error
		if ip, err = netip.ParseAddr(text); err != nil {
			refuse(w, http.StatusBadRequest, "ip is not an address")
			return
		}
		ip = ip.Unmap()
	}
	now := time.Now()
	apply, _, err := cfg.current(r, now)
	if err != nil {
		failed(w, "could not list the blocks", err)
		return
	}
	var out []decision
	for _, b := range apply {
		if p, err := block.Source(b.Source); err == nil && (!ip.IsValid() || p.Contains(ip)) {
			out = append(out, asDecision(b, now))
		}
	}
	if r.Method != http.MethodHead {
		if err := cfg.Store.BlockerAsked(r.Context(), from.Name, now); err != nil {
			slog.Warn("could not record that a blocker asked", "blocker", from.Name, "error", err)
		}
	}
	answer(w, http.StatusOK, out)
}

func failed(w http.ResponseWriter, what string, err error) {
	slog.Error(what, "error", err)
	refuse(w, http.StatusInternalServerError, "try again later")
}
