package waf

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
)

// What a request did with the decoys, as written to the log.
const (
	TrapPage  = "page"  // asked for a decoy address
	TrapLogin = "login" // sent the bait account or password
)

// How much of a body is searched for the bait.
const baitSearch = 64 << 10

// Traps are addresses that no real user has a reason to ask for. The firewall
// answers them itself, so the application never sees them. One is a settings
// file that leads to a sign-in page and names an account for it. The account
// does not exist and the sign-in always fails, so the bait opens nothing.
type Traps struct {
	SettingsFile string `json:"settingsFile"` // such as /backup/settings.old
	SignIn       string `json:"signIn"`       // such as /admin-old/login
	Account      string `json:"account"`
	Password     string `json:"password"`
	// Headers are added to decoy answers, so that they look like the
	// application's own.
	Headers map[string]string `json:"headers,omitempty"`
}

// NewTraps makes up decoys, different each time, so that one installation does
// not give away another's.
func NewTraps() Traps {
	pick := func(from ...string) string {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(from))))
		if err != nil {
			panic(err) // the system has no randomness
		}
		return from[n.Int64()]
	}
	return Traps{
		SettingsFile: pick("/backup/settings.old", "/.env.backup", "/config/app.env.bak", "/old/.env", "/backup/env.old"),
		SignIn:       pick("/admin-old/login", "/admin/legacy/login", "/manage-old/login", "/staff/login-old", "/backoffice/login"),
		Account:      "svc-" + strings.ToLower(rand.Text()[:6]),
		Password:     rand.Text()[:20],
	}
}

// ReadTraps reads decoys as NewTraps writes them in JSON.
func ReadTraps(data []byte) (*Traps, error) {
	var t Traps
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&t); err != nil {
		return nil, fmt.Errorf("read the decoys: %w", err)
	}
	return &t, t.check()
}

func (t *Traps) check() error {
	for _, path := range []string{t.SettingsFile, t.SignIn} {
		if !strings.HasPrefix(path, "/") || path == "/" || strings.ContainsAny(path, "?# \r\n") {
			return errors.New("settingsFile and signIn must each be a path such as /backup/settings.old")
		}
	}
	switch {
	case t.SettingsFile == t.SignIn:
		return errors.New("settingsFile and signIn must differ")
	// Short ones would turn up in ordinary requests.
	case len(t.Account) < 8 || len(t.Password) < 12:
		return errors.New("the account needs 8 characters and the password 12, made up so that no real request holds them")
	case strings.ContainsAny(t.Account+t.Password, "\r\n\"<>&%+ "):
		return errors.New("use letters, digits and dashes in the account and password")
	}
	return nil
}

// touched says what a request does with the decoys. It reads the start of the
// body and puts it back.
func (t *Traps) touched(r *http.Request) string {
	if t == nil {
		return ""
	}
	if t.baited(r) {
		return TrapLogin
	}
	if r.URL.Path == t.SettingsFile || r.URL.Path == t.SignIn {
		return TrapPage
	}
	return ""
}

// baited reports whether a request carries the bait account or password, to any
// address: someone read the settings file and is trying what it says.
func (t *Traps) baited(r *http.Request) bool {
	has := func(text string) bool {
		return strings.Contains(text, t.Account) || strings.Contains(text, t.Password)
	}
	address := r.RequestURI
	if plain, err := url.QueryUnescape(address); err == nil {
		address = plain
	}
	if has(address) {
		return true
	}
	for _, values := range r.Header {
		for _, v := range values {
			if scheme, coded, ok := strings.Cut(v, " "); ok && strings.EqualFold(scheme, "Basic") {
				if plain, err := base64.StdEncoding.DecodeString(strings.TrimSpace(coded)); err == nil {
					v = string(plain)
				}
			}
			if has(v) {
				return true
			}
		}
	}
	if r.Body == nil || r.Body == http.NoBody {
		return false
	}
	// A failed read fails again for whoever reads next, so it is not handled here.
	head, _ := io.ReadAll(io.LimitReader(r.Body, baitSearch))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), r.Body), r.Body}
	return has(string(head))
}

const signInPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>Sign in</title></head>
<body><h1>Sign in</h1>%s<form method="post">
<p><label>User name <input name="username" autocomplete="off"></label></p>
<p><label>Password <input name="password" type="password" autocomplete="off"></label></p>
<p><button>Sign in</button></p></form></body></html>
`

// serve answers a decoy address, and reports whether it was one. What is typed
// into the sign-in page is neither kept nor shown.
func (t *Traps) serve(w http.ResponseWriter, r *http.Request) bool {
	if t == nil || r.URL.Path != t.SettingsFile && r.URL.Path != t.SignIn {
		return false
	}
	for name, value := range t.Headers {
		w.Header().Set(name, value)
	}
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case r.URL.Path == t.SettingsFile && read:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "APP_ENV=production\nADMIN_URL=%s\nADMIN_USER=%s\nADMIN_PASSWORD=%s\n", t.SignIn, t.Account, t.Password)
	case r.URL.Path == t.SignIn && read:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, signInPage, "")
	case r.URL.Path == t.SignIn && r.Method == http.MethodPost:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, signInPage, "<p>Wrong user name or password.</p>")
	default:
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
	return true
}
