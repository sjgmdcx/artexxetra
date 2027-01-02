package httpapi

import (
	"encoding/base32"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/factor"
)

// enrolApp adds an authenticator app to the signed-in session and returns its secret.
func enrolApp(t *testing.T, h http.Handler, cookie string) []byte {
	t.Helper()
	begin := call(h, http.MethodPost, "/api/account/factors/totp/begin", "", cookie, "")
	if begin.Code != http.StatusOK {
		t.Fatalf("app set-up began with %d: %s", begin.Code, begin.Body.String())
	}
	var out struct{ Secret string }
	if err := json.Unmarshal(begin.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code := factor.Code(secret, factor.Step(time.Now()))
	if rec := call(h, http.MethodPost, "/api/account/factors/totp/confirm", `{"code":"`+code+`"}`, cookie, ""); rec.Code != http.StatusOK {
		t.Fatalf("app set-up was not confirmed: %d %s", rec.Code, rec.Body.String())
	}
	return secret
}

func TestAnAppCodeIsAskedForOnSignInAndWorksOnce(t *testing.T) {
	p := newIdP(t)
	cfg := authedConfig(t, p, "")
	h := New(cfg)
	first := signIn(t, h, p, p.good("ann", "ann@example.com"))
	secret := enrolApp(t, h, first)

	// The next sign-in stops at the second factor. Nothing in the console is open yet.
	next := signIn(t, h, p, p.good("ann", "ann@example.com"))
	if rec := call(h, http.MethodGet, "/api/session", "", next, ""); !strings.Contains(rec.Body.String(), `"step":"verify"`) || strings.Contains(rec.Body.String(), `"signedIn":true`) {
		t.Fatalf("a person with an app was signed in without a code: %s", rec.Body.String())
	}
	if rec := call(h, http.MethodGet, "/api/alerts", "", next, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("the console opened before the second factor (%d)", rec.Code)
	}
	if rec := call(h, http.MethodPost, "/auth/factor/app", `{"code":"000000"}`, next, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("a wrong code was accepted (%d)", rec.Code)
	}
	// The set-up used this step's code, so the sign-in takes the next one.
	code := factor.Code(secret, factor.Step(time.Now())+1)
	if rec := call(h, http.MethodPost, "/auth/factor/app", `{"code":"`+code+`"}`, next, ""); rec.Code != http.StatusOK {
		t.Fatalf("the right code was refused (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := call(h, http.MethodGet, "/api/session", "", next, ""); strings.Contains(rec.Body.String(), `"step"`) || !strings.Contains(rec.Body.String(), `"signedIn":true`) {
		t.Fatalf("after the code the person is still asked for one: %s", rec.Body.String())
	}

	// The same code, used in another sign-in in the same step, is refused.
	again := signIn(t, h, p, p.good("ann", "ann@example.com"))
	if rec := call(h, http.MethodPost, "/auth/factor/app", `{"code":"`+code+`"}`, again, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("a used code was accepted twice (%d)", rec.Code)
	}
}

func TestTooManyWrongCodesEndTheSignIn(t *testing.T) {
	p := newIdP(t)
	h := New(authedConfig(t, p, ""))
	first := signIn(t, h, p, p.good("bo", "bo@example.com"))
	enrolApp(t, h, first)
	next := signIn(t, h, p, p.good("bo", "bo@example.com"))
	for i := 0; i < maxWrongCodes; i++ {
		call(h, http.MethodPost, "/auth/factor/app", `{"code":"111111"}`, next, "")
	}
	if rec := call(h, http.MethodPost, "/auth/factor/app", `{"code":"111111"}`, next, ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("a session kept guessing after %d wrong codes (%d)", maxWrongCodes, rec.Code)
	}
	if rec := call(h, http.MethodGet, "/api/session", "", next, ""); strings.Contains(rec.Body.String(), `"step"`) {
		t.Fatalf("the ended sign-in still answers: %s", rec.Body.String())
	}
}

func TestWithRequiredFactorEveryoneAddsOneBeforeTheConsole(t *testing.T) {
	p := newIdP(t)
	cfg := authedConfig(t, p, "")
	cfg.Auth.requireFactor = true
	h := New(cfg)
	cookie := signIn(t, h, p, p.good("cy", "cy@example.com"))
	if rec := call(h, http.MethodGet, "/api/session", "", cookie, ""); !strings.Contains(rec.Body.String(), `"step":"enrol"`) {
		t.Fatalf("a new person was not asked to add a factor: %s", rec.Body.String())
	}
	if rec := call(h, http.MethodGet, "/api/alerts", "", cookie, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("the console opened before a factor was added (%d)", rec.Code)
	}
	enrolApp(t, h, cookie)
	// A new person has no role yet, so the console is open but empty, not refused for sign-in.
	if rec := call(h, http.MethodGet, "/api/session", "", cookie, ""); strings.Contains(rec.Body.String(), `"step"`) || !strings.Contains(rec.Body.String(), `"signedIn":true`) {
		t.Fatalf("after adding a factor the person is still asked for one: %s", rec.Body.String())
	}
	if rec := call(h, http.MethodGet, "/api/alerts", "", cookie, ""); rec.Code == http.StatusUnauthorized {
		t.Fatalf("after adding a factor the person is still signed out")
	}
	// The last factor cannot be removed while one is required.
	list := call(h, http.MethodGet, "/api/account/factors", "", cookie, "")
	var view struct {
		Factors []struct {
			ID int64 `json:"id"`
		} `json:"factors"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &view); err != nil || len(view.Factors) != 1 {
		t.Fatalf("factors: %s", list.Body.String())
	}
	id := view.Factors[0].ID
	if rec := call(h, http.MethodPost, "/api/account/factors/"+itoa(id)+"/remove", "", cookie, ""); rec.Code != http.StatusConflict {
		t.Fatalf("the last required factor was removed (%d)", rec.Code)
	}
}

func TestAnAdministratorCanResetFactorsForSomeoneWhoLostThem(t *testing.T) {
	p := newIdP(t)
	cfg := authedConfig(t, p, "boss@example.com")
	h := New(cfg)
	boss := signIn(t, h, p, p.good("boss", "boss@example.com"))
	ann := signIn(t, h, p, p.good("ann", "ann@example.com"))
	enrolApp(t, h, ann)
	annID := idOf(t, cfg, "ann")
	if rec := call(h, http.MethodPost, "/api/access/users/"+itoa(annID)+"/factors/reset", "", ann, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("a person without the permission reset factors (%d)", rec.Code)
	}
	if rec := call(h, http.MethodPost, "/api/access/users/"+itoa(annID)+"/factors/reset", "", boss, ""); rec.Code != http.StatusOK {
		t.Fatalf("the administrator could not reset factors (%d)", rec.Code)
	}
	if has, _ := cfg.Store.HasFactors(t.Context(), annID); has {
		t.Fatal("factors survived a reset")
	}
}

func TestPasskeysAreRefusedWithoutAChallengeOrAFactor(t *testing.T) {
	p := newIdP(t)
	h := New(authedConfig(t, p, ""))
	cookie := signIn(t, h, p, p.good("dee", "dee@example.com"))
	if rec := call(h, http.MethodPost, "/auth/factor/passkey/finish", `{}`, cookie, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a signed-in session used the sign-in passkey step (%d)", rec.Code)
	}
	if rec := call(h, http.MethodPost, "/api/account/factors/passkey/finish", `{}`, cookie, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("a passkey finished without a challenge (%d)", rec.Code)
	}
	if rec := call(h, http.MethodPost, "/api/account/factors/passkey/begin", `{"label":"`+strings.Repeat("x", 41)+`"}`, cookie, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("a long passkey name was accepted (%d)", rec.Code)
	}
}

func TestSecondFactorRoutesAreOffWithoutSignIn(t *testing.T) {
	h := New(Config{Store: newStore(t), Console: files})
	if rec := call(h, http.MethodGet, "/api/account/factors", "", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("local console answered %d for second factors", rec.Code)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
