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

	"github.com/sjgmdcx/artexxetra/defensive/internal/access"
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
	Auth         *Auth           // signs people in, or nil for the console on this machine alone
	HostNames    []string        // web addresses besides the local names that may reach the service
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
	for _, r := range routeTable(cfg) {
		mux.Handle(r.pattern, cfg.guard(r.perm, r.handle))
	}
	if cfg.Auth != nil {
		mux.HandleFunc("GET /auth/login", cfg.Auth.login)
		mux.HandleFunc("GET /auth/callback", cfg.callback)
		mux.HandleFunc("POST /auth/logout", cfg.logout)
		mux.HandleFunc("POST /auth/factor/passkey/begin", cfg.passkeySignInBegin)
		mux.HandleFunc("POST /auth/factor/passkey/finish", cfg.passkeySignInFinish)
		mux.HandleFunc("POST /auth/factor/app", cfg.appSignIn)
	}
	mux.HandleFunc("GET /api/", http.NotFound)
	mux.Handle("GET /", console(cfg.Console))
	// Refuses changes that a browser says were started by another site.
	return securityHeaders(hostNames(cfg.HostNames, http.NewCrossOriginProtection().Handler(cfg.authenticate(mux))))
}

// route is one address the API answers, the permission it needs and what answers it.
// An empty permission means any signed-in person.
type route struct {
	pattern string
	perm    string
	handle  http.HandlerFunc
}

// routeTable lists every API route with the permission that guards it. Every
// route needs one, which a test checks.
func routeTable(cfg Config) []route {
	return []route{
		{"GET /api/status", access.HealthRead, cfg.status},
		{"GET /api/health", access.HealthRead, cfg.health},
		{"GET /api/session", access.Open, cfg.session},
		{"POST /api/session/role", "", cfg.assumeRole},
		{"GET /api/events", access.EventsRead, cfg.events},
		{"GET /api/logs", access.EventsRead, cfg.logs},
		{"GET /api/runs", access.RunsRead, cfg.runs},
		{"GET /api/artex/runs", access.RunsRead, cfg.artexRuns},
		{"POST /api/artex/runs", access.RunsStart, cfg.startArtexRun},
		{"POST /api/artex/runs/{id}/stop", access.RunsStop, cfg.stopArtexRun},
		{"GET /api/runs/{id}/replay", access.RunsRead, cfg.replay},
		{"GET /api/fixes", access.CoverageRead, cfg.fixes},
		{"POST /api/hunt", access.HuntRun, cfg.runHunt},
		{"GET /api/reports", access.ReportsRead, cfg.reports},
		{"POST /api/reports", access.ReportsWrite, cfg.keepReport},
		{"POST /api/reports/read", access.ReportsRead, cfg.readReport},
		{"POST /api/reports/remove", access.ReportsWrite, cfg.removeReport},
		{"GET /api/detections", access.RulesRead, cfg.detections},
		{"GET /api/alerts", access.AlertsRead, cfg.alerts},
		{"GET /api/trail", access.TrailRead, cfg.trail},
		{"GET /api/notifications", access.NotificationsRead, cfg.notifications},
		{"POST /api/alerts/{id}/close", access.AlertsWrite, cfg.closeAlert},
		{"POST /api/alerts/{id}/reopen", access.AlertsWrite, cfg.reopenAlert},
		{"GET /api/alerts/{id}/case", access.AlertsRead, cfg.alertCase},
		{"POST /api/alerts/{id}/status", access.AlertsWrite, cfg.setStatus},
		{"POST /api/alerts/{id}/owner", access.AlertsWrite, cfg.setOwner},
		{"POST /api/alerts/{id}/notes", access.AlertsWrite, cfg.addNote},
		{"POST /api/alerts/{id}/export", access.AlertsWrite, cfg.exportCase},
		{"POST /api/alerts/{id}/triage", access.AlertsWrite, cfg.triageAlert},
		{"POST /api/alerts/{id}/investigate", access.AlertsWrite, cfg.investigate},
		{"POST /api/alerts/{id}/propose", access.AlertsWrite, cfg.propose},
		{"POST /api/alerts/{id}/ask", access.AlertsWrite, cfg.question},
		{"GET /api/alerts/{id}/evidence", access.AlertsRead, cfg.evidence},
		{"POST /api/alerts/{id}/evidence", access.AlertsWrite, cfg.askEvidence},
		{"GET /api/gate", access.ApprovalsRead, cfg.heldCalls},
		{"POST /api/gate/{id}", access.ApprovalsDecide, cfg.decideCall},
		{"GET /api/stories", access.AlertsRead, cfg.stories},
		{"POST /api/alerts/{id}/apart", access.AlertsWrite, cfg.setApart},
		{"GET /api/rules", access.RulesRead, cfg.rules},
		{"POST /api/rules", access.RulesWrite, cfg.saveRule},
		{"POST /api/rules/test", access.RulesWrite, cfg.tryRule},
		{"POST /api/rules/sigma/test", access.RulesWrite, cfg.trySigma},
		{"POST /api/rules/sigma", access.RulesWrite, cfg.importSigma},
		{"POST /api/rules/{id}/restore", access.RulesWrite, cfg.restoreRule},
		{"GET /api/coverage", access.CoverageRead, cfg.coverage},
		{"POST /api/coverage", access.CoverageWrite, cfg.addResult},
		{"POST /api/coverage/{id}/remove", access.CoverageWrite, cfg.removeResult},
		{"GET /api/contain", access.ContainRead, cfg.containments},
		{"GET /api/contain/check", access.ContainRead, cfg.containCheck},
		{"POST /api/contain", access.ContainWrite, cfg.contain},
		{"POST /api/contain/{id}/release", access.ContainWrite, cfg.release},
		{"GET /api/blocks", access.BlockRead, cfg.blocks},
		{"GET /api/blocks/check", access.BlockRead, cfg.blockCheck},
		{"GET /api/blocks/list", access.BlockList, cfg.blockList},
		{"POST /api/blocks", access.BlockCreate, cfg.addBlock},
		{"POST /api/blocks/{id}/lift", access.BlockLift, cfg.liftBlock},
		{"GET /api/known", access.KnownRead, cfg.known},
		{"POST /api/known", access.KnownWrite, cfg.addKnown},
		{"POST /api/known/{id}/remove", access.KnownWrite, cfg.removeKnown},
		{"GET /api/stop", access.StopRead, cfg.emergency},
		{"POST /api/stop", access.StopWrite, cfg.startStop},
		{"POST /api/stop/end", access.StopWrite, cfg.endStop},
		{"GET /api/proposals", access.ApprovalsRead, cfg.proposals},
		{"POST /api/proposals/{id}", access.ApprovalsDecide, cfg.decideProposal},
		{"GET /api/policy", access.PolicyRead, cfg.policy},
		{"POST /api/policy", access.PolicyWrite, cfg.setPolicy},
		{"GET /api/access", access.UsersManage, cfg.accessList},
		{"GET /api/access/sign-in", access.UsersManage, cfg.signInSettings},
		{"POST /api/access/users/{id}/factors/reset", access.UsersManage, cfg.resetFactors},
		// Your own second factors. These check the session themselves, because a person
		// who must still add or give one has no permission yet.
		{"GET /api/account/factors", access.Open, cfg.withSignIn(cfg.accountFactors)},
		{"POST /api/account/factors/passkey/begin", access.Open, cfg.withSignIn(cfg.passkeyEnrolBegin)},
		{"POST /api/account/factors/passkey/finish", access.Open, cfg.withSignIn(cfg.passkeyEnrolFinish)},
		{"POST /api/account/factors/totp/begin", access.Open, cfg.withSignIn(cfg.appEnrolBegin)},
		{"POST /api/account/factors/totp/confirm", access.Open, cfg.withSignIn(cfg.appEnrolConfirm)},
		{"POST /api/account/factors/{id}/remove", access.Open, cfg.withSignIn(cfg.removeFactor)},
		{"POST /api/access/users/{id}/roles", access.UsersManage, cfg.setUserRoles},
		{"POST /api/access/users/{id}/groups", access.UsersManage, cfg.setUserGroups},
		{"POST /api/access/users/{id}/disabled", access.UsersManage, cfg.setUserDisabled},
		{"POST /api/access/users/{id}/remove", access.UsersManage, cfg.removeUser},
		{"POST /api/access/roles", access.UsersManage, cfg.saveRole},
		{"POST /api/access/roles/{name}/remove", access.UsersManage, cfg.removeRole},
		{"POST /api/access/groups", access.UsersManage, cfg.saveGroup},
		{"POST /api/access/groups/{name}/remove", access.UsersManage, cfg.removeGroup},
	}
}

// hostNames refuses requests for a web address that is not one of the names this
// service is meant to be reached by. The local names always work. Without this, a
// web page could point its own name at this service and read it.
func hostNames(names []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		checked := len(names) > 0 || local != nil && isLoopback(local.String())
		if checked && !isLoopback(r.Host) && !slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(hostOnly(r.Host), n) }) {
			http.Error(w, "Open ARTEXXETRA at one of the addresses it was set up for.", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func hostOnly(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return strings.Trim(hostport, "[]")
}

func (cfg Config) status(w http.ResponseWriter, r *http.Request) {
	out := status{Offensive: offensiveStatus{State: "not_configured", Release: cfg.ARTEXRelease, Runs: cfg.Runs != nil}}
	if cfg.ARTEX != nil {
		out.Offensive.URL = cfg.ARTEX.URL()
		out.Offensive.State = "reachable"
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
