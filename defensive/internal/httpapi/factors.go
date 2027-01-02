package httpapi

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/sjgmdcx/artexxetra/defensive/internal/factor"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Second factors: a passkey (WebAuthn) or an authenticator app (TOTP) that a person
// adds to their sign-in. A person with one is asked for it after the provider has
// signed them in, before a session counts as signed in. With RequireFactor every
// person must add one first. Codes and passkey challenges live in memory only.

const (
	appLabel       = "Authenticator app"
	maxWrongCodes  = 5
	challengeLife  = 5 * time.Minute
	defaultKeyName = "Passkey"
)

// challenge is one passkey or app step in progress, held for the session it belongs to.
type challenge struct {
	kind    string // "login", "register" or "totp"
	session webauthn.SessionData
	label   string
	secret  []byte
	until   time.Time
}

// factorUser is a person as the webauthn library sees them: their passkeys, with the
// factor each one is kept under.
type factorUser struct {
	id    int64
	name  string
	creds []webauthn.Credential
}

type passkeyEntry struct {
	factor int64
	cred   webauthn.Credential
}

func (u factorUser) WebAuthnID() []byte {
	id := make([]byte, 8)
	binary.BigEndian.PutUint64(id, uint64(u.id))
	return id
}

func (u factorUser) WebAuthnName() string        { return u.name }
func (u factorUser) WebAuthnDisplayName() string { return u.name }

func (u factorUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// loadPasskeys reads a person's passkeys from the store.
func (cfg Config) loadPasskeys(ctx context.Context, who store.Identity) (factorUser, []passkeyEntry, error) {
	stored, err := cfg.Store.Passkeys(ctx, who.ID)
	if err != nil {
		return factorUser{}, nil, err
	}
	user := factorUser{id: who.ID, name: who.Email}
	if user.name == "" {
		user.name = who.Name
	}
	var entries []passkeyEntry
	for _, p := range stored {
		var c webauthn.Credential
		if err := json.Unmarshal(p.Credential, &c); err != nil {
			return factorUser{}, nil, err
		}
		entries = append(entries, passkeyEntry{factor: p.Factor, cred: c})
		user.creds = append(user.creds, c)
	}
	return user, entries, nil
}

func (cfg Config) putChallenge(key string, ch challenge) {
	cfg.Auth.mu.Lock()
	defer cfg.Auth.mu.Unlock()
	now := time.Now()
	for k, v := range cfg.Auth.challenges {
		if now.After(v.until) {
			delete(cfg.Auth.challenges, k)
		}
	}
	ch.until = now.Add(challengeLife)
	cfg.Auth.challenges[key] = ch
}

// takeChallenge returns the challenge of the given kind and removes it, so that
// each one can be answered once.
func (cfg Config) takeChallenge(key, kind string) (challenge, bool) {
	cfg.Auth.mu.Lock()
	defer cfg.Auth.mu.Unlock()
	ch, ok := cfg.Auth.challenges[key]
	delete(cfg.Auth.challenges, key)
	return ch, ok && ch.kind == kind && time.Now().Before(ch.until)
}

// endSession signs the person out of this browser, for example after too many wrong codes.
func (cfg Config) endSession(r *http.Request) {
	key, ok := sessionKey(r)
	if !ok {
		return
	}
	cfg.Auth.mu.Lock()
	defer cfg.Auth.mu.Unlock()
	delete(cfg.Auth.sessions, key)
	delete(cfg.Auth.challenges, key)
}

// enrolling returns the session of a person who may add a second factor: signed in,
// or required to add one first.
func (cfg Config) enrolling(ctx context.Context, r *http.Request) (*session, store.Identity, bool) {
	s, who, ok := cfg.pending(ctx, r)
	if !ok || (s.step != "" && s.step != "enrol") {
		return nil, store.Identity{}, false
	}
	return s, who, true
}

// withSignIn refuses these routes when sign-in is not set up, where there are no factors.
func (cfg Config) withSignIn(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg.Auth == nil {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

// cookieKey is the session key of a request, or empty when it has no session.
func cookieKey(r *http.Request) string {
	k, _ := sessionKey(r)
	return k
}

// --- Signing in with a second factor ---

// passkeySignInBegin starts a passkey check for a person the provider has signed in.
func (cfg Config) passkeySignInBegin(w http.ResponseWriter, r *http.Request) {
	s, who, ok := cfg.pending(r.Context(), r)
	if !ok || s.step != "verify" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Sign in again."})
		return
	}
	user, entries, err := cfg.loadPasskeys(r.Context(), who)
	if err != nil {
		serverError(w, err)
		return
	}
	if len(entries) == 0 {
		badRequest(w, "There is no passkey on this sign-in.")
		return
	}
	assertion, sd, err := cfg.Auth.webauthn.BeginLogin(user)
	if err != nil {
		serverError(w, err)
		return
	}
	cfg.putChallenge(cookieKey(r), challenge{kind: "login", session: *sd})
	writeJSON(w, http.StatusOK, assertion)
}

// passkeySignInFinish checks the passkey's answer and, if it is right, signs the person in.
func (cfg Config) passkeySignInFinish(w http.ResponseWriter, r *http.Request) {
	s, who, ok := cfg.pending(r.Context(), r)
	if !ok || s.step != "verify" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Sign in again."})
		return
	}
	ch, ok := cfg.takeChallenge(cookieKey(r), "login")
	if !ok {
		badRequest(w, "That check expired. Try again.")
		return
	}
	user, entries, err := cfg.loadPasskeys(r.Context(), who)
	if err != nil {
		serverError(w, err)
		return
	}
	cred, err := cfg.Auth.webauthn.FinishLogin(user, ch.session, r)
	if err != nil {
		cfg.wrongAnswer(w, r, "That passkey was not accepted.")
		return
	}
	for _, e := range entries {
		if !bytes.Equal(e.cred.ID, cred.ID) {
			continue
		}
		data, err := json.Marshal(cred)
		if err != nil {
			serverError(w, err)
			return
		}
		if err := cfg.Store.UpdatePasskey(r.Context(), e.factor, data); err != nil {
			serverError(w, err)
			return
		}
		cfg.updateSession(r, func(s *session) { s.step, s.attempts = "", 0 })
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	cfg.wrongAnswer(w, r, "That passkey was not accepted.")
}

// appSignIn checks an authenticator app code for a person the provider has signed in.
func (cfg Config) appSignIn(w http.ResponseWriter, r *http.Request) {
	s, who, ok := cfg.pending(r.Context(), r)
	if !ok || s.step != "verify" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Sign in again."})
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if s.attempts >= maxWrongCodes {
		cfg.endSession(r)
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Too many wrong codes. Sign in again."})
		return
	}
	id, secret, _, err := cfg.Store.TOTP(r.Context(), who.ID)
	if err != nil {
		serverError(w, err)
		return
	}
	if id == 0 {
		badRequest(w, "There is no authenticator app on this sign-in.")
		return
	}
	step, matched := factor.Verify(secret, in.Code, time.Now())
	if !matched {
		cfg.wrongAnswer(w, r, "That code is not right.")
		return
	}
	// A code works once: the step it came from must be later than any used before.
	used, err := cfg.Store.UseTOTPStep(r.Context(), id, step)
	if err != nil {
		serverError(w, err)
		return
	}
	if !used {
		cfg.wrongAnswer(w, r, "That code was already used. Wait for the next one.")
		return
	}
	cfg.updateSession(r, func(s *session) { s.step, s.attempts = "", 0 })
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// wrongAnswer counts a wrong answer and says so.
func (cfg Config) wrongAnswer(w http.ResponseWriter, r *http.Request, message string) {
	cfg.updateSession(r, func(s *session) { s.attempts++ })
	writeJSON(w, http.StatusForbidden, map[string]string{"error": message})
}

// --- Managing your own second factors ---

// factorsView is what the account screen shows.
type factorsView struct {
	Factors       []store.Factor `json:"factors"`
	RequireFactor bool           `json:"requireFactor"`
	Step          string         `json:"step,omitempty"`
}

func (cfg Config) accountFactors(w http.ResponseWriter, r *http.Request) {
	s, who, ok := cfg.enrolling(r.Context(), r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Sign in to use ARTEXXETRA."})
		return
	}
	cfg.writeFactors(w, r, who, s.step)
}

func (cfg Config) writeFactors(w http.ResponseWriter, r *http.Request, who store.Identity, step string) {
	list, err := cfg.Store.Factors(r.Context(), who.ID)
	if err != nil {
		serverError(w, err)
		return
	}
	if list == nil {
		list = []store.Factor{}
	}
	writeJSON(w, http.StatusOK, factorsView{Factors: list, RequireFactor: cfg.Auth.requireFactor, Step: step})
}

// afterEnrolling moves a person who was required to add a factor on to signed in.
func (cfg Config) afterEnrolling(r *http.Request) {
	cfg.updateSession(r, func(s *session) {
		if s.step == "enrol" {
			s.step = ""
		}
	})
}

func (cfg Config) passkeyEnrolBegin(w http.ResponseWriter, r *http.Request) {
	_, who, ok := cfg.enrolling(r.Context(), r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Sign in to use ARTEXXETRA."})
		return
	}
	var in struct {
		Label string `json:"label"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	label := strings.TrimSpace(in.Label)
	if label == "" {
		label = defaultKeyName
	}
	if len(label) > 40 {
		badRequest(w, "Name the passkey in 40 characters or fewer.")
		return
	}
	user, entries, err := cfg.loadPasskeys(r.Context(), who)
	if err != nil {
		serverError(w, err)
		return
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(entries))
	for _, e := range entries {
		exclude = append(exclude, e.cred.Descriptor())
	}
	creation, sd, err := cfg.Auth.webauthn.BeginRegistration(user, webauthn.WithExclusions(exclude))
	if err != nil {
		serverError(w, err)
		return
	}
	cfg.putChallenge(cookieKey(r), challenge{kind: "register", session: *sd, label: label})
	writeJSON(w, http.StatusOK, creation)
}

func (cfg Config) passkeyEnrolFinish(w http.ResponseWriter, r *http.Request) {
	_, who, ok := cfg.enrolling(r.Context(), r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Sign in to use ARTEXXETRA."})
		return
	}
	ch, ok := cfg.takeChallenge(cookieKey(r), "register")
	if !ok {
		badRequest(w, "That passkey set-up expired. Start again.")
		return
	}
	user, _, err := cfg.loadPasskeys(r.Context(), who)
	if err != nil {
		serverError(w, err)
		return
	}
	cred, err := cfg.Auth.webauthn.FinishRegistration(user, ch.session, r)
	if err != nil {
		badRequest(w, "That passkey could not be added. Try again.")
		return
	}
	data, err := json.Marshal(cred)
	if err != nil {
		serverError(w, err)
		return
	}
	if err := cfg.Store.AddPasskey(r.Context(), who.ID, ch.label, data); err != nil {
		storeError(w, err)
		return
	}
	cfg.afterEnrolling(r)
	cfg.writeFactors(w, r, who, "")
}

// appEnrolBegin makes a new secret for an authenticator app. It is kept only in
// memory until the person proves the app has it.
func (cfg Config) appEnrolBegin(w http.ResponseWriter, r *http.Request) {
	_, who, ok := cfg.enrolling(r.Context(), r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Sign in to use ARTEXXETRA."})
		return
	}
	secret, err := factor.NewSecret()
	if err != nil {
		serverError(w, err)
		return
	}
	cfg.putChallenge(cookieKey(r), challenge{kind: "totp", secret: secret})
	account := who.Email
	if account == "" {
		account = who.Name
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"secret": factor.Encode(secret),
		"uri":    factor.URI("ARTEXXETRA", account, secret),
	})
}

// appEnrolConfirm saves the authenticator app once a code from it is right.
func (cfg Config) appEnrolConfirm(w http.ResponseWriter, r *http.Request) {
	_, who, ok := cfg.enrolling(r.Context(), r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Sign in to use ARTEXXETRA."})
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	ch, ok := cfg.takeChallenge(cookieKey(r), "totp")
	if !ok {
		badRequest(w, "That set-up expired. Start again.")
		return
	}
	step, matched := factor.Verify(ch.secret, in.Code, time.Now())
	if !matched {
		// Keep the secret so the person can try again with the same app.
		cfg.putChallenge(cookieKey(r), ch)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "That code is not right. Check the clock on your phone and try again."})
		return
	}
	if err := cfg.Store.SaveTOTP(r.Context(), who.ID, appLabel, ch.secret); err != nil {
		storeError(w, err)
		return
	}
	id, _, _, err := cfg.Store.TOTP(r.Context(), who.ID)
	if err != nil {
		serverError(w, err)
		return
	}
	if _, err := cfg.Store.UseTOTPStep(r.Context(), id, step); err != nil {
		serverError(w, err)
		return
	}
	cfg.afterEnrolling(r)
	cfg.writeFactors(w, r, who, "")
}

// removeFactor removes one of your own factors. It needs a full sign-in, and with
// RequireFactor the last one cannot go.
func (cfg Config) removeFactor(w http.ResponseWriter, r *http.Request) {
	_, who, ok := cfg.current(r.Context(), r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Sign in to use ARTEXXETRA."})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "that second factor is not there any more"})
		return
	}
	list, err := cfg.Store.Factors(r.Context(), who.ID)
	if err != nil {
		serverError(w, err)
		return
	}
	if cfg.Auth.requireFactor && len(list) <= 1 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "Everyone must keep a second factor. Add another before you remove this one."})
		return
	}
	if err := cfg.Store.RemoveFactor(r.Context(), who.ID, id); err != nil {
		storeError(w, err)
		return
	}
	cfg.writeFactors(w, r, who, "")
}

// resetFactors removes every second factor of a person, for someone who has lost
// their devices. Only an administrator may do this, and it is recorded.
func (cfg Config) resetFactors(w http.ResponseWriter, r *http.Request) {
	id, ok := identityID(w, r)
	if !ok {
		return
	}
	done(w, cfg.Store.RemoveFactors(r.Context(), id))
}
