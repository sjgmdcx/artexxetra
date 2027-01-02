package httpapi

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/access"
)

// idp is a fake OpenID Connect provider. It signs whatever claims a test gives it.
type idp struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	claims map[string]any
}

func newIdP(t *testing.T) *idp {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &idp{key: key}
	mux := http.NewServeMux()
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                p.srv.URL,
			"authorization_endpoint":                p.srv.URL + "/authorize",
			"token_endpoint":                        p.srv.URL + "/token",
			"jwks_uri":                              p.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(p.key.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1})
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig", "n": n, "e": e}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "unused", "token_type": "Bearer", "expires_in": 3600, "id_token": p.sign(p.claims, p.key)})
	})
	return p
}

// sign makes an RS256 token from claims, signed with key.
func (p *idp) sign(claims map[string]any, key *rsa.PrivateKey) string {
	head, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	body, _ := json.Marshal(claims)
	signed := base64.RawURLEncoding.EncodeToString(head) + "." + base64.RawURLEncoding.EncodeToString(body)
	sum := sha256.Sum256([]byte(signed))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// good returns claims a correct provider would give for this client.
func (p *idp) good(sub, email string) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": p.srv.URL, "sub": sub, "aud": "artexxetra-console", "exp": now.Add(time.Hour).Unix(), "iat": now.Unix(),
		"name": "Person " + sub, "email": email, "email_verified": true,
	}
}

func authedConfig(t *testing.T, idp *idp, firstAdmin string) Config {
	t.Helper()
	a, err := NewAuth(t.Context(), SignIn{Issuer: idp.srv.URL, ClientID: "artexxetra-console", RedirectURL: "https://console.example/auth/callback", FirstAdmin: firstAdmin})
	if err != nil {
		t.Fatal(err)
	}
	return Config{Store: newStore(t), Auth: a, Console: files}
}

// call sends a request with an optional session cookie and bearer token.
func call(h http.Handler, method, target, body, cookie, bearer string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// signIn runs the sign-in flow against the fake provider and returns the session cookie.
func signIn(t *testing.T, h http.Handler, p *idp, claims map[string]any) string {
	t.Helper()
	start := call(h, http.MethodGet, "/auth/login", "", "", "")
	if start.Code != http.StatusFound {
		t.Fatalf("login answered %d", start.Code)
	}
	u, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	claims["nonce"] = u.Query().Get("nonce")
	p.claims = claims
	back := call(h, http.MethodGet, "/auth/callback?code=code&state="+u.Query().Get("state"), "", "", "")
	if back.Code != http.StatusFound {
		t.Fatalf("callback answered %d: %s", back.Code, back.Body.String())
	}
	for _, c := range back.Result().Cookies() {
		if c.Name == sessionCookie {
			return c.Value
		}
	}
	t.Fatal("the callback set no session")
	return ""
}

// idOf finds a person's identity number from the console's user list.
func idOf(t *testing.T, cfg Config, subject string) int64 {
	t.Helper()
	users, err := cfg.Store.Identities(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if u.Subject == subject {
			return u.ID
		}
	}
	t.Fatalf("no person %s", subject)
	return 0
}

func TestANewPersonSignsInButCanDoNothingUntilGivenARole(t *testing.T) {
	p := newIdP(t)
	cfg := authedConfig(t, p, "")
	h := New(cfg)
	cookie := signIn(t, h, p, p.good("ann", "ann@example.com"))

	if rec := call(h, http.MethodGet, "/api/session", "", cookie, ""); !strings.Contains(rec.Body.String(), `"waiting":true`) {
		t.Fatalf("a new person's session says %s", rec.Body.String())
	}
	if rec := call(h, http.MethodGet, "/api/alerts", "", cookie, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("a new person reached alerts with %d", rec.Code)
	}
	if rec := call(h, http.MethodGet, "/api/access", "", cookie, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("a new person reached the Users section with %d", rec.Code)
	}
}

func TestAnAnonymousRequestIsRefusedAndTheConsoleLearnsWhereToSignIn(t *testing.T) {
	p := newIdP(t)
	h := New(authedConfig(t, p, ""))
	if rec := call(h, http.MethodGet, "/api/alerts", "", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous request answered %d", rec.Code)
	}
	rec := call(h, http.MethodGet, "/api/session", "", "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"signInURL":"/auth/login"`) {
		t.Fatalf("anonymous session answered %d: %s", rec.Code, rec.Body.String())
	}
}

func TestTokensThatAreNotForThisClientOrNotGenuineAreRefused(t *testing.T) {
	cases := map[string]func(p *idp) map[string]any{
		"wrong audience": func(p *idp) map[string]any { c := p.good("x", "x@example.com"); c["aud"] = "someone-else"; return c },
		"expired": func(p *idp) map[string]any {
			c := p.good("x", "x@example.com")
			c["exp"] = time.Now().Add(-time.Hour).Unix()
			return c
		},
		"wrong issuer": func(p *idp) map[string]any {
			c := p.good("x", "x@example.com")
			c["iss"] = "https://evil.example"
			return c
		},
	}
	for name, claims := range cases {
		t.Run(name, func(t *testing.T) {
			p := newIdP(t)
			cfg := authedConfig(t, p, "")
			h := New(cfg)
			start := call(h, http.MethodGet, "/auth/login", "", "", "")
			u, _ := url.Parse(start.Header().Get("Location"))
			c := claims(p)
			c["nonce"] = u.Query().Get("nonce")
			p.claims = c
			rec := call(h, http.MethodGet, "/auth/callback?code=code&state="+u.Query().Get("state"), "", "", "")
			if rec.Code == http.StatusFound {
				t.Fatal("a token that should be refused was accepted")
			}
			if users, _ := cfg.Store.Identities(t.Context()); len(users) != 0 {
				t.Fatalf("a refused token still recorded %d people", len(users))
			}
		})
	}
	t.Run("bad signature", func(t *testing.T) {
		p := newIdP(t)
		other, _ := rsa.GenerateKey(rand.Reader, 2048)
		h := New(authedConfig(t, p, ""))
		start := call(h, http.MethodGet, "/auth/login", "", "", "")
		u, _ := url.Parse(start.Header().Get("Location"))
		c := p.good("x", "x@example.com")
		c["nonce"] = u.Query().Get("nonce")
		p.claims = c
		// The provider signs with its key, but the token we receive is re-signed with another.
		forged := p.sign(c, other)
		p.claims = map[string]any{"forged": forged}
		rec := call(h, http.MethodGet, "/auth/callback?code=code&state="+u.Query().Get("state"), "", "", "")
		if rec.Code == http.StatusFound {
			t.Fatal("a token with a bad signature was accepted")
		}
	})
}

func TestASignInCanOnlyBeFinishedOnce(t *testing.T) {
	p := newIdP(t)
	h := New(authedConfig(t, p, ""))
	start := call(h, http.MethodGet, "/auth/login", "", "", "")
	u, _ := url.Parse(start.Header().Get("Location"))
	c := p.good("x", "x@example.com")
	c["nonce"] = u.Query().Get("nonce")
	p.claims = c
	target := "/auth/callback?code=code&state=" + u.Query().Get("state")
	if rec := call(h, http.MethodGet, target, "", "", ""); rec.Code != http.StatusFound {
		t.Fatalf("first answer %d", rec.Code)
	}
	if rec := call(h, http.MethodGet, target, "", "", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("replayed state answered %d", rec.Code)
	}
}

func TestTheFirstAdministratorIsNamedAtStartUp(t *testing.T) {
	p := newIdP(t)
	cfg := authedConfig(t, p, "Boss@Example.com")
	h := New(cfg)
	boss := signIn(t, h, p, p.good("boss", "boss@example.com"))
	if rec := call(h, http.MethodGet, "/api/access", "", boss, ""); rec.Code != http.StatusOK {
		t.Fatalf("the named administrator reached the Users section with %d", rec.Code)
	}
	// Once someone is an administrator, the name at start-up gives nothing more.
	other := signIn(t, h, p, p.good("other", "boss@example.com"))
	if rec := call(h, http.MethodGet, "/api/access", "", other, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("a second person with the same address was made administrator (%d)", rec.Code)
	}
}

func TestARoleDecidesWhatAPersonMayDoAndDisabledPeopleAreRefusedAtOnce(t *testing.T) {
	p := newIdP(t)
	cfg := authedConfig(t, p, "boss@example.com")
	h := New(cfg)
	boss := signIn(t, h, p, p.good("boss", "boss@example.com"))
	ann := signIn(t, h, p, p.good("ann", "ann@example.com"))
	annID := idOf(t, cfg, "ann")

	if err := cfg.Store.SaveRole(t.Context(), "viewer", []string{"viewer"}); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Store.SetRoles(t.Context(), annID, []string{"viewer"}); err != nil {
		t.Fatal(err)
	}
	if rec := call(h, http.MethodGet, "/api/alerts", "", ann, ""); rec.Code != http.StatusOK {
		t.Fatalf("a viewer reading alerts got %d", rec.Code)
	}
	if rec := call(h, http.MethodPost, "/api/alerts/1/close", `{}`, ann, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("a viewer closing an alert got %d", rec.Code)
	}

	if err := cfg.Store.SaveRole(t.Context(), "Analysts", []string{"analyst"}); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Store.SetRoles(t.Context(), annID, []string{"viewer", "Analysts"}); err != nil {
		t.Fatal(err)
	}
	// Ann holds two roles and uses one at a time. Her session still uses viewer until she switches.
	if rec := call(h, http.MethodPost, "/api/alerts/1/close", `{}`, ann, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("a viewer's session closed an alert with %d", rec.Code)
	}
	if rec := call(h, http.MethodPost, "/api/session/role", `{"role":"Analysts"}`, ann, ""); rec.Code != http.StatusOK {
		t.Fatalf("switching to a role she holds answered %d", rec.Code)
	}
	if rec := call(h, http.MethodPost, "/api/alerts/1/close", `{}`, ann, ""); rec.Code == http.StatusForbidden {
		t.Fatal("an analyst's permission was refused")
	}
	if rec := call(h, http.MethodPost, "/api/session/role", `{"role":"administrator"}`, ann, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("assuming a role she does not hold answered %d", rec.Code)
	}

	if err := cfg.Store.SetDisabled(t.Context(), annID, true); err != nil {
		t.Fatal(err)
	}
	if rec := call(h, http.MethodGet, "/api/alerts", "", ann, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a disabled person's next request answered %d", rec.Code)
	}
	_ = boss
}

func TestAMachineTokenReadsTheBlockListAndNothingElse(t *testing.T) {
	p := newIdP(t)
	cfg := authedConfig(t, p, "")
	h := New(cfg)
	token, err := cfg.Store.AddMachineToken(t.Context(), "web1")
	if err != nil {
		t.Fatal(err)
	}
	if rec := call(h, http.MethodGet, "/api/blocks/list", "", "", token); rec.Code != http.StatusOK {
		t.Fatalf("the firewall's token read the block list with %d", rec.Code)
	}
	if rec := call(h, http.MethodGet, "/api/alerts", "", "", token); rec.Code != http.StatusForbidden {
		t.Fatalf("the firewall's token read alerts with %d", rec.Code)
	}
	if rec := call(h, http.MethodGet, "/api/blocks/list", "", "", "guess"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong token answered %d", rec.Code)
	}
}

func TestSignInSettingsShowTheProviderButNeverTheSecret(t *testing.T) {
	p := newIdP(t)
	cfg := authedConfig(t, p, "boss@example.com")
	cfg.Auth.oauth.ClientSecret = "super-secret-value"
	cfg.HostNames = []string{"console.example", "example.com"}
	h := New(cfg)
	boss := signIn(t, h, p, p.good("boss", "boss@example.com"))
	rec := call(h, http.MethodGet, "/api/access/sign-in", "", boss, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("administrator reached sign-in settings with %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "super-secret-value") {
		t.Fatal("the client secret was shown")
	}
	if !strings.Contains(body, `"clientSecret":true`) || !strings.Contains(body, `"issuer":"`+p.srv.URL+`"`) {
		t.Fatalf("settings say %s", body)
	}
	ann := signIn(t, h, p, p.good("ann", "ann@example.com"))
	if rec := call(h, http.MethodGet, "/api/access/sign-in", "", ann, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("a person without the permission reached sign-in settings with %d", rec.Code)
	}
}

func TestEveryRouteNeedsAPermissionThatExists(t *testing.T) {
	for _, r := range routeTable(Config{}) {
		switch r.perm {
		case access.Open:
		case "":
			if r.pattern != "POST /api/session/role" {
				t.Errorf("%s needs no permission, only a signed-in person", r.pattern)
			}
		default:
			if !access.Known(r.perm) {
				t.Errorf("%s needs %q, which is not a permission", r.pattern, r.perm)
			}
		}
	}
}

func TestWithoutSignInTheConsoleOnThisMachineKeepsItsAccess(t *testing.T) {
	cfg := Config{Store: newStore(t), Console: files}
	h := New(cfg)
	if rec := call(h, http.MethodGet, "/api/alerts", "", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("local console answered %d", rec.Code)
	}
	if rec := call(h, http.MethodGet, "/api/session", "", "", ""); !strings.Contains(rec.Body.String(), `"local":true`) {
		t.Fatalf("local session says %s", rec.Body.String())
	}
}

func TestOnlyNamedHostsMayReachTheService(t *testing.T) {
	cfg := Config{Store: newStore(t), Console: files, HostNames: []string{"console.example"}}
	h := New(cfg)
	for host, want := range map[string]int{"console.example": http.StatusOK, "localhost:8080": http.StatusOK, "attacker.example": http.StatusForbidden} {
		req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("host %s answered %d, want %d", host, rec.Code, want)
		}
	}
}
