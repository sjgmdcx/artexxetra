// Package httpapi serves the ARTEXXETRA API and the built React console.
package httpapi

import (
	"encoding/json"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
	"github.com/sjgmdcx/artexxetra/defensive/internal/runner"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
	"github.com/sjgmdcx/artexxetra/defensive/internal/triage"
)

// Config holds what the server needs. ARTEX is nil when no instance is configured.
type Config struct {
	ARTEX        *artex.Client
	ARTEXRelease string
	Console      fs.FS
	Store        *store.Store
	NeverBlock   []netip.Prefix  // added to the addresses that are never blocked
	Sites        Sites           // the sites each machine serves
	AutoLimit    int             // blocks an hour made without a person, or 0 for the default
	DryRun       time.Duration   // how long a rule is tried before it may block by itself
	Triage       *triage.Triage  // asks a model about alerts, or nil when not set up
	Runs         *runner.Manager // starts ARTEX tasks from the console, or nil when that is off
}

// Sites are the sites each machine serves. A machine with none listed serves the
// site with its own name.
type Sites map[string][]string

// Of returns a machine's sites.
func (s Sites) Of(machine string) []string {
	if sites, ok := s[machine]; ok {
		return sites
	}
	return []string{machine}
}

func (s Sites) serves(site string) bool {
	for _, sites := range s {
		if slices.Contains(sites, site) {
			return true
		}
	}
	return false
}

type offensiveStatus struct {
	State   string `json:"state"` // not_configured, reachable or unreachable
	Release string `json:"release"`
	URL     string `json:"url,omitempty"`
	Runs    bool   `json:"runs"` // runs can be started from the console
}

type status struct {
	Offensive offensiveStatus `json:"offensive"`
}

// New returns the handler for the whole application.
func New(cfg Config) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", cfg.status)
	mux.HandleFunc("GET /api/events", cfg.events)
	mux.HandleFunc("GET /api/logs", cfg.logs)
	mux.HandleFunc("GET /api/runs", cfg.runs)
	mux.HandleFunc("GET /api/artex/runs", cfg.artexRuns)
	mux.HandleFunc("POST /api/artex/runs", cfg.startArtexRun)
	mux.HandleFunc("POST /api/artex/runs/{id}/stop", cfg.stopArtexRun)
	mux.HandleFunc("GET /api/fixes", cfg.fixes)
	mux.HandleFunc("POST /api/hunt", cfg.runHunt)
	mux.HandleFunc("GET /api/reports", cfg.reports)
	mux.HandleFunc("POST /api/reports", cfg.keepReport)
	mux.HandleFunc("POST /api/reports/read", cfg.readReport)
	mux.HandleFunc("POST /api/reports/remove", cfg.removeReport)
	mux.HandleFunc("GET /api/runs/{id}/replay", cfg.replay)
	mux.HandleFunc("GET /api/detections", cfg.detections)
	mux.HandleFunc("GET /api/alerts", cfg.alerts)
	mux.HandleFunc("GET /api/health", cfg.health)
	mux.HandleFunc("GET /api/trail", cfg.trail)
	mux.HandleFunc("GET /api/notifications", cfg.notifications)
	mux.HandleFunc("POST /api/alerts/{id}/close", cfg.closeAlert)
	mux.HandleFunc("POST /api/alerts/{id}/reopen", cfg.reopenAlert)
	mux.HandleFunc("GET /api/alerts/{id}/case", cfg.alertCase)
	mux.HandleFunc("POST /api/alerts/{id}/status", cfg.setStatus)
	mux.HandleFunc("POST /api/alerts/{id}/owner", cfg.setOwner)
	mux.HandleFunc("POST /api/alerts/{id}/notes", cfg.addNote)
	mux.HandleFunc("POST /api/alerts/{id}/export", cfg.exportCase)
	mux.HandleFunc("POST /api/alerts/{id}/triage", cfg.triageAlert)
	mux.HandleFunc("POST /api/alerts/{id}/investigate", cfg.investigate)
	mux.HandleFunc("POST /api/alerts/{id}/propose", cfg.propose)
	mux.HandleFunc("POST /api/alerts/{id}/ask", cfg.question)
	mux.HandleFunc("GET /api/alerts/{id}/evidence", cfg.evidence)
	mux.HandleFunc("POST /api/alerts/{id}/evidence", cfg.askEvidence)
	mux.HandleFunc("GET /api/gate", cfg.heldCalls)
	mux.HandleFunc("POST /api/gate/{id}", cfg.decideCall)
	mux.HandleFunc("GET /api/stories", cfg.stories)
	mux.HandleFunc("POST /api/alerts/{id}/apart", cfg.setApart)
	mux.HandleFunc("GET /api/rules", cfg.rules)
	mux.HandleFunc("POST /api/rules", cfg.saveRule)
	mux.HandleFunc("POST /api/rules/test", cfg.tryRule)
	mux.HandleFunc("POST /api/rules/sigma/test", cfg.trySigma)
	mux.HandleFunc("POST /api/rules/sigma", cfg.importSigma)
	mux.HandleFunc("POST /api/rules/{id}/restore", cfg.restoreRule)
	mux.HandleFunc("GET /api/coverage", cfg.coverage)
	mux.HandleFunc("POST /api/coverage", cfg.addResult)
	mux.HandleFunc("POST /api/coverage/{id}/remove", cfg.removeResult)
	mux.HandleFunc("GET /api/contain", cfg.containments)
	mux.HandleFunc("GET /api/contain/check", cfg.containCheck)
	mux.HandleFunc("POST /api/contain", cfg.contain)
	mux.HandleFunc("POST /api/contain/{id}/release", cfg.release)
	mux.HandleFunc("GET /api/blocks", cfg.blocks)
	mux.HandleFunc("GET /api/blocks/check", cfg.blockCheck)
	mux.HandleFunc("GET /api/blocks/list", cfg.blockList)
	mux.HandleFunc("POST /api/blocks", cfg.addBlock)
	mux.HandleFunc("POST /api/blocks/{id}/lift", cfg.liftBlock)
	mux.HandleFunc("GET /api/known", cfg.known)
	mux.HandleFunc("POST /api/known", cfg.addKnown)
	mux.HandleFunc("POST /api/known/{id}/remove", cfg.removeKnown)
	mux.HandleFunc("GET /api/stop", cfg.emergency)
	mux.HandleFunc("POST /api/stop", cfg.startStop)
	mux.HandleFunc("POST /api/stop/end", cfg.endStop)
	mux.HandleFunc("GET /api/proposals", cfg.proposals)
	mux.HandleFunc("POST /api/proposals/{id}", cfg.decideProposal)
	mux.HandleFunc("GET /api/policy", cfg.policy)
	mux.HandleFunc("POST /api/policy", cfg.setPolicy)
	mux.HandleFunc("GET /api/", http.NotFound)
	mux.Handle("GET /", console(cfg.Console))
	// Refuses changes that a browser says were started by another site.
	return securityHeaders(localNamesOnly(http.NewCrossOriginProtection().Handler(asConsole(mux))))
}

// asConsole records what is done here as done at the console. Nobody signs in
// yet, so it can't say by whom.
func asConsole(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(store.By(r.Context(), "console, nobody signed in")))
	})
}

func (cfg Config) status(w http.ResponseWriter, r *http.Request) {
	out := status{Offensive: offensiveStatus{State: "not_configured", Release: cfg.ARTEXRelease}}
	if cfg.ARTEX != nil {
		out.Offensive.URL = cfg.ARTEX.URL()
		out.Offensive.State = "reachable"
		out.Offensive.Runs = cfg.Runs != nil
		if err := cfg.ARTEX.Healthy(r.Context()); err != nil {
			slog.Warn("ARTEX is not reachable", "error", err)
			out.Offensive.State = "unreachable"
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func writeJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		slog.Warn("could not write a response", "error", err)
	}
}

// console serves built files, and index.html for the console's own page addresses.
func console(files fs.FS) http.Handler {
	server := http.FileServerFS(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name != "" && path.Ext(name) == "" {
			r = r.Clone(r.Context())
			r.URL.Path = "/"
		}
		server.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// localNamesOnly stops a web page from reading the API by pointing its own domain
// name at this machine. There is no login yet, so on a local connection only the
// local names are accepted.
func localNamesOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		if local != nil && isLoopback(local.String()) && !isLoopback(r.Host) {
			http.Error(w, "Open ARTEXXETRA at localhost or 127.0.0.1", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isLoopback(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = strings.Trim(hostport, "[]")
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}
