package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/sjgmdcx/artexxetra/defensive/internal/access"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

const (
	sessionCookie = "artexxetra_session"
	sessionLength = 8 * time.Hour
	loginLength   = 10 * time.Minute
)

// SignIn is how people sign in: one OpenID Connect provider, set by its issuer and
// client. Google works with its own issuer. An organisation points it at its own.
type SignIn struct {
	Issuer       string // for example https://accounts.google.com
	ClientID     string
	ClientSecret string // optional for a public client
	RedirectURL  string // this service's /auth/callback address, as the provider sees it
	FirstAdmin   string // an email address made administrator the first time it signs in, once
}

// Auth signs people in and keeps their sessions.
type Auth struct {
	oauth      oauth2.Config
	verifier   *oidc.IDTokenVerifier
	issuer     string
	firstAdmin string

	mu       sync.Mutex
	logins   map[string]login   // by state, until the provider answers
	sessions map[string]session // by the hash of the cookie
}

type login struct {
	nonce, verifier string
	until           time.Time
}

type session struct {
	identity int64
	role     string // the role the person has assumed
	until    time.Time
}

// NewAuth finds the provider's settings. It needs the provider to be reachable.
func NewAuth(ctx context.Context, in SignIn) (*Auth, error) {
	if in.Issuer == "" || in.ClientID == "" || in.RedirectURL == "" {
		return nil, errors.New("sign-in needs an issuer, a client ID and a redirect address")
	}
	provider, err := oidc.NewProvider(ctx, in.Issuer)
	if err != nil {
		return nil, fmt.Errorf("could not reach the sign-in provider %s: %w", in.Issuer, err)
	}
	return &Auth{
		oauth: oauth2.Config{
			ClientID:     in.ClientID,
			ClientSecret: in.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  in.RedirectURL,
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		},
		verifier:   provider.Verifier(&oidc.Config{ClientID: in.ClientID}),
		issuer:     in.Issuer,
		firstAdmin: strings.ToLower(strings.TrimSpace(in.FirstAdmin)),
		logins:     map[string]login{},
		sessions:   map[string]session{},
	}, nil
}

// login starts a sign-in with a new state, nonce and PKCE verifier.
func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	a.mu.Lock()
	now := time.Now()
	for k, v := range a.logins {
		if now.After(v.until) {
			delete(a.logins, k)
		}
	}
	a.logins[state] = login{nonce: nonce, verifier: verifier, until: now.Add(loginLength)}
	a.mu.Unlock()
	http.Redirect(w, r, a.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

// callback finishes a sign-in: it checks the answer from the provider, records the
// person and starts a session. The provider's token is never kept.
func (cfg Config) callback(w http.ResponseWriter, r *http.Request) {
	a := cfg.Auth
	a.mu.Lock()
	pending, ok := a.logins[r.URL.Query().Get("state")]
	delete(a.logins, r.URL.Query().Get("state"))
	a.mu.Unlock()
	if !ok || time.Now().After(pending.until) {
		http.Error(w, "That sign-in expired or was not started here. Start again.", http.StatusBadRequest)
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		http.Error(w, "The sign-in provider did not sign you in.", http.StatusForbidden)
		return
	}
	ctx := r.Context()
	token, err := a.oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(pending.verifier))
	if err != nil {
		slog.Warn("sign-in code was refused", "error", err)
		http.Error(w, "The sign-in provider did not accept the answer. Start again.", http.StatusBadGateway)
		return
	}
	raw, _ := token.Extra("id_token").(string)
	idToken, err := a.verifier.Verify(ctx, raw)
	if err != nil {
		// Wrong issuer, wrong audience, bad signature or an expired token all land here.
		slog.Warn("sign-in token was refused", "error", err)
		http.Error(w, "The sign-in token was not accepted.", http.StatusForbidden)
		return
	}
	if idToken.Nonce != pending.nonce {
		http.Error(w, "The sign-in token was not for this sign-in.", http.StatusForbidden)
		return
	}
	var claims struct {
		Name          string `json:"name"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := idToken.Claims(&claims); err != nil {
		http.Error(w, "The sign-in token could not be read.", http.StatusForbidden)
		return
	}
	name := claims.Name
	if name == "" {
		name = claims.Email
	}
	who, err := cfg.Store.Touch(ctx, idToken.Issuer, idToken.Subject, name, claims.Email)
	if err != nil {
		serverError(w, err)
		return
	}
	if err := cfg.firstAdministrator(ctx, who, claims.Email, claims.EmailVerified); err != nil {
		serverError(w, err)
		return
	}
	id := rand.Text()
	a.mu.Lock()
	now := time.Now()
	for k, s := range a.sessions {
		if now.After(s.until) {
			delete(a.sessions, k)
		}
	}
	sum := sha256.Sum256([]byte(id))
	a.sessions[string(sum[:])] = session{identity: who.ID, until: now.Add(sessionLength)}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: !isLoopbackHost(r.Host), Expires: now.Add(sessionLength),
	})
	http.Redirect(w, r, "/", http.StatusFound)
}

// firstAdministrator gives the administrator role to the one person named at
// start-up, the first time they sign in and only while nobody is an administrator.
func (cfg Config) firstAdministrator(ctx context.Context, who store.Identity, email string, verified bool) error {
	first := cfg.Auth.firstAdmin
	if first == "" || !verified || !strings.EqualFold(email, first) || len(who.Roles) > 0 {
		return nil
	}
	if has, err := cfg.Store.HasAdministrator(ctx); err != nil || has {
		return err
	}
	return cfg.Store.SetRoles(ctx, who.ID, []string{"administrator"})
}

// logout ends the session.
func (cfg Config) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		sum := sha256.Sum256([]byte(c.Value))
		cfg.Auth.mu.Lock()
		delete(cfg.Auth.sessions, string(sum[:]))
		cfg.Auth.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/", http.StatusFound)
}

// current returns the person a request is from, and whether a session lasts.
// A session is refused once its person is disabled or removed, or when its
// role was taken away, so changes take effect on the next request.
func (cfg Config) current(ctx context.Context, r *http.Request) (*session, store.Identity, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, store.Identity{}, false
	}
	sum := sha256.Sum256([]byte(c.Value))
	a := cfg.Auth
	a.mu.Lock()
	s, ok := a.sessions[string(sum[:])]
	a.mu.Unlock()
	if !ok || time.Now().After(s.until) {
		return nil, store.Identity{}, false
	}
	who, err := cfg.Store.Identity(ctx, s.identity)
	if err != nil || who.Disabled {
		return nil, store.Identity{}, false
	}
	return &s, who, true
}

// setRole makes one of the person's roles the one in use.
func (cfg Config) setRole(r *http.Request, role string) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(c.Value))
	cfg.Auth.mu.Lock()
	defer cfg.Auth.mu.Unlock()
	s, ok := cfg.Auth.sessions[string(sum[:])]
	if !ok {
		return false
	}
	s.role = role
	cfg.Auth.sessions[string(sum[:])] = s
	return true
}

// isLoopbackHost is true for the local names and addresses, which need no https.
func isLoopbackHost(hostport string) bool { return isLoopback(hostport) }

// whoami describes the person a request is from, for the console.
type whoami struct {
	SignedIn    bool     `json:"signedIn"`
	Local       bool     `json:"local,omitempty"`
	Waiting     bool     `json:"waiting,omitempty"`
	SignInURL   string   `json:"signInURL,omitempty"`
	Name        string   `json:"name,omitempty"`
	Email       string   `json:"email,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	Role        string   `json:"role,omitempty"`
	Roles       []string `json:"roles"`
	Permissions []string `json:"permissions"`
}

// principal is who a request acts for. Permissions are those of the role in use only.
type principal struct {
	actor       string
	identity    store.Identity
	role        string
	machine     string
	permissions map[string]bool
	local       bool
	signedIn    bool
}

type principalKey struct{}

func principalFrom(ctx context.Context) principal {
	p, _ := ctx.Value(principalKey{}).(principal)
	return p
}

// authenticate works out who a request is from, and records their actions as theirs.
func (cfg Config) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		p := principal{actor: "nobody signed in", permissions: map[string]bool{}}
		if cfg.Auth == nil {
			p.actor = "console, sign-in not set up"
		}
		switch {
		case cfg.Auth == nil:
			// Without sign-in the service listens on this machine only, so the
			// person at the console may do anything, as before.
			p.local = true
			p.permissions = allPermissions()
		case bearer(r) != "":
			name, err := cfg.Store.MachineToken(ctx, bearer(r))
			if err != nil {
				serverError(w, err)
				return
			}
			if name != "" {
				p.machine = name
				p.actor = "machine " + name
				p.permissions = access.Grants("machine")
			}
		default:
			if s, who, ok := cfg.current(ctx, r); ok {
				p.signedIn = true
				p.identity = who
				p.actor = fmt.Sprintf("%s (%s %s)", who.Name, who.Issuer, who.Subject)
				roles, _, err := cfg.Store.EffectivePolicies(ctx, who.ID)
				if err != nil {
					serverError(w, err)
					return
				}
				p.role = s.role
				if !contains(roles, p.role) && len(roles) > 0 {
					p.role = roles[0]
					cfg.setRole(r, p.role)
				}
				if p.role != "" {
					policies, err := cfg.Store.RolePolicies(ctx, p.role)
					if err != nil {
						serverError(w, err)
						return
					}
					p.permissions = access.Grants(policies...)
					p.actor += ", role " + p.role
				}
			}
		}
		ctx = context.WithValue(ctx, principalKey{}, p)
		next.ServeHTTP(w, r.WithContext(store.By(ctx, p.actor)))
	})
}

// guard lets a request through only when its person holds the permission. An
// empty permission means any signed-in person.
func (cfg Config) guard(perm string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if perm == access.Open {
			next(w, r)
			return
		}
		p := principalFrom(r.Context())
		if !p.local && !p.signedIn && p.machine == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Sign in to use ARTEXXETRA."})
			return
		}
		if perm == "" {
			next(w, r)
			return
		}
		if p.permissions[perm] {
			next(w, r)
			return
		}
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Your role does not allow this. Ask an administrator."})
	}
}

// session answers who the person is, and what they may do with the role in use.
func (cfg Config) session(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	out := whoami{Roles: []string{}, Permissions: []string{}}
	switch {
	case p.local:
		out.SignedIn, out.Local = true, true
		out.Permissions = append(out.Permissions, access.Permissions...)
	case p.signedIn:
		out.SignedIn = true
		out.Name, out.Email, out.Issuer = p.identity.Name, p.identity.Email, p.identity.Issuer
		out.Role = p.role
		out.Roles = p.identity.Effective
		if out.Roles == nil {
			out.Roles = []string{}
		}
		out.Waiting = p.role == ""
		for _, perm := range access.Permissions {
			if p.permissions[perm] {
				out.Permissions = append(out.Permissions, perm)
			}
		}
	default:
		if cfg.Auth != nil {
			out.SignInURL = "/auth/login"
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// assumeRole makes one of the person's roles the one in use. The console then
// asks again who it is, so the permissions shown are the new role's.
func (cfg Config) assumeRole(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	var in struct {
		Role string `json:"role"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if p.local || !p.signedIn || !contains(p.identity.Effective, in.Role) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "That role is not one of yours."})
		return
	}
	cfg.setRole(r, in.Role)
	writeJSON(w, http.StatusOK, map[string]string{"role": in.Role})
}

func bearer(r *http.Request) string {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, prefix) {
		return ""
	}
	return strings.TrimSpace(h[len(prefix):])
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func allPermissions() map[string]bool {
	out := map[string]bool{}
	for _, p := range access.Permissions {
		out[p] = true
	}
	return out
}
