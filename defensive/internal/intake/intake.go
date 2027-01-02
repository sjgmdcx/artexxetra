// Package intake receives logs from other machines. It is served on its own
// address, over TLS only, apart from the console, which has no login yet.
package intake

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/adlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/applog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/block"
	"github.com/sjgmdcx/artexxetra/defensive/internal/cloudlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/dblog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/devicelog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/dnslog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/entralog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/hostlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/netlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/sensorlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/sshlog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
	"github.com/sjgmdcx/artexxetra/defensive/internal/weblog"
)

const (
	maxBody = 1 << 20
	maxLine = 64 << 10
)

// Config says who may send what.
type Config struct {
	Store *store.Store
	// Sites are the sites each machine serves, and so may send web and
	// application logs for.
	Sites      map[string][]string
	NeverBlock []netip.Prefix
}

// New returns the handler for other machines. Every request must carry a
// sender's token, or for the CrowdSec paths a blocker's key.
func New(cfg Config) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /intake/host", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
		cfg.receive(w, r, sender+" (host)", sender, hostlog.Parse)
	}))
	for kind, parse := range map[string]func(string) (event.Event, error){"web": weblog.Parse, "app": applog.Parse} {
		mux.HandleFunc("POST /intake/"+kind+"/{site}", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
			site := r.PathValue("site")
			if !slices.Contains(cfg.Sites[sender], site) {
				refuse(w, http.StatusForbidden, "this sender does not serve that site. Start the service with -serves "+sender+"=SITE")
				return
			}
			cfg.receive(w, r, sender+" ("+kind+" "+site+")", site, parse)
		}))
	}
	mux.HandleFunc("POST /intake/dns", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
		cfg.receive(w, r, sender+" (dns)", sender, dnslog.Parse)
	}))
	mux.HandleFunc("POST /intake/ssh", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
		cfg.receive(w, r, sender+" (ssh)", sender, sshlog.Parse)
	}))
	mux.HandleFunc("POST /intake/cloud", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
		cfg.receive(w, r, sender+" (cloud)", sender, cloudlog.Parse)
	}))
	mux.HandleFunc("POST /intake/ad", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
		cfg.receive(w, r, sender+" (ad)", sender, adlog.Parse)
	}))
	mux.HandleFunc("POST /intake/m365", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
		cfg.receive(w, r, sender+" (m365)", sender, entralog.Parse)
	}))
	mux.HandleFunc("POST /intake/k8s", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
		cfg.receive(w, r, sender+" (k8s)", sender, cloudlog.ParseKubernetes)
	}))
	mux.HandleFunc("POST /intake/azure", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
		cfg.receive(w, r, sender+" (azure)", sender, cloudlog.ParseAzure)
	}))
	mux.HandleFunc("POST /intake/gcp", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
		cfg.receive(w, r, sender+" (gcp)", sender, cloudlog.ParseGCP)
	}))
	mux.HandleFunc("POST /intake/db", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
		cfg.receive(w, r, sender+" (db)", sender, dblog.Parse)
	}))
	mux.HandleFunc("POST /intake/device", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
		cfg.receive(w, r, sender+" (device)", sender, devicelog.Parse)
	}))
	// A firewall's log covers connections to many places, so it is filed under
	// the network, with no site to check.
	mux.HandleFunc("POST /intake/net", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
		cfg.receive(w, r, sender+" (net)", netlog.Network, netlog.Parse)
	}))
	// A network sensor sees many machines, as a firewall does.
	mux.HandleFunc("POST /intake/sensor", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
		cfg.receive(w, r, sender+" (sensor)", netlog.Network, sensorlog.Parse)
	}))
	// What this machine should cut off, for scripts/apply-containment.sh.
	mux.HandleFunc("GET /intake/containment", cfg.as(func(w http.ResponseWriter, r *http.Request, sender string) {
		list, err := block.Containments(r.Context(), cfg.Store, sender, cfg.Sites[sender])
		if err != nil {
			slog.Error("could not list the containments", "error", err)
			refuse(w, http.StatusInternalServerError, "try again later")
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, list)
	}))
	// What this machine should report about itself, for
	// scripts/collect-evidence.sh, and what it found.
	mux.HandleFunc("GET /intake/evidence", cfg.as(cfg.wanted))
	mux.HandleFunc("POST /intake/evidence/{id}", cfg.as(cfg.found))
	// The same list for artexxetra-enforce, which reports what it did.
	mux.HandleFunc("GET /intake/enforce", cfg.as(cfg.toEnforce))
	mux.HandleFunc("POST /intake/enforce", cfg.as(cfg.enforced))
	// Identities to revoke or disable, for artexxetra-identity or an
	// application, which reports what it did.
	mux.HandleFunc("GET /intake/identity", cfg.as(cfg.identities))
	mux.HandleFunc("POST /intake/identity", cfg.as(cfg.identified))
	// A response that waits for a person to approve it. See propose.go.
	mux.HandleFunc("POST /intake/propose", cfg.as(cfg.propose))
	// Whether the emergency stop is on, for artexxetra-waf.
	mux.HandleFunc("GET /intake/stop", cfg.as(cfg.stopped))
	// The list of sources to refuse, for a machine's firewall to apply.
	mux.HandleFunc("GET /intake/blocklist", cfg.as(func(w http.ResponseWriter, r *http.Request, _ string) {
		list, err := block.List(r.Context(), cfg.Store, cfg.NeverBlock)
		if err != nil {
			slog.Error("could not list the blocks", "error", err)
			refuse(w, http.StatusInternalServerError, "try again later")
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, list)
	}))
	// The same blocks, for CrowdSec's blockers. See decisions.go.
	mux.HandleFunc("GET /v1/decisions/stream", cfg.blocker(cfg.stream))
	mux.HandleFunc("GET /v1/decisions", cfg.blocker(cfg.decisions))
	// Blockers send counts of what they refused. We don't keep them yet, and
	// say they arrived so that the blocker does not report an error.
	mux.HandleFunc("POST /v1/usage-metrics", cfg.blocker(func(w http.ResponseWriter, _ *http.Request, _ store.Blocker) {
		w.WriteHeader(http.StatusCreated)
	}))
	return mux
}

// as runs next for the sender whose token the request carries.
func (cfg Config) as(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		sender := ""
		if ok && token != "" {
			var err error
			if sender, err = cfg.Store.Sender(r.Context(), token); err != nil {
				slog.Error("could not check a sender", "error", err)
				refuse(w, http.StatusInternalServerError, "try again later")
				return
			}
		}
		if sender == "" {
			w.Header().Set("WWW-Authenticate", "Bearer")
			refuse(w, http.StatusUnauthorized, "send a sender's token")
			return
		}
		next(w, r, sender)
	}
}

// receive stores a body of log lines, or none of it, so a sender can send a
// failed batch again. Lines that can't be read are counted and left out.
func (cfg Config) receive(w http.ResponseWriter, r *http.Request, from, host string, parse func(string) (event.Event, error)) {
	lines := bufio.NewScanner(http.MaxBytesReader(w, r.Body, maxBody))
	lines.Buffer(make([]byte, 4096), maxLine)
	var events []event.Event
	skipped, unreadable, problem := 0, 0, ""
	var newest time.Time
	for lines.Scan() {
		text := strings.TrimSpace(lines.Text())
		if text == "" {
			continue
		}
		e, err := parse(text)
		if err != nil {
			skipped++
			if !errors.Is(err, event.ErrLeftOut) {
				unreadable++
			}
			problem = err.Error()
			continue
		}
		e.Host = host
		if e.Time.After(newest) {
			newest = e.Time
		}
		events = append(events, e)
	}
	if err := lines.Err(); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) || errors.Is(err, bufio.ErrTooLong) {
			refuse(w, http.StatusRequestEntityTooLarge, "send at most 1 MiB at a time, in lines of up to 64 KiB")
			return
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			slog.Warn("could not read a batch of logs", "from", from, "error", err)
		}
		refuse(w, http.StatusBadRequest, "the body could not be read")
		return
	}
	if err := cfg.Store.Receive(r.Context(), events, from, host, skipped); err != nil {
		slog.Error("could not store received logs", "from", from, "error", err)
		refuse(w, http.StatusInternalServerError, "try again later")
		return
	}
	// The events are kept, so a failure here must not make the sender repeat them.
	if err := cfg.Store.Arrived(r.Context(), from, len(events)+skipped, unreadable, newest); err != nil {
		slog.Warn("could not record when a log arrived", "from", from, "error", err)
	}
	answer(w, http.StatusOK, map[string]any{"stored": len(events), "skipped": skipped, "problem": problem})
}

func refuse(w http.ResponseWriter, code int, why string) {
	answer(w, code, map[string]string{"error": why})
}

func answer(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		slog.Warn("could not write a response", "error", err)
	}
}
