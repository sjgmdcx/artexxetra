package intake

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func TestASenderMustProveWhoItIs(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	token, err := s.AddSender(t.Context(), "web1")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(New(Config{Store: s, Sites: map[string][]string{"web1": {"shop.example"}}}))
	defer server.Close()
	send := func(path, token, body string) int {
		r, err := http.NewRequest("POST", server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		response, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return response.StatusCode
	}
	// The line claims another machine, which is ignored.
	line := `{"time":"2026-12-24T19:13:12Z","type":"process","program":"/bin/sh","host":"db1"}` + "\nrubbish\n"
	web := `192.0.2.1 - - [24/Dec/2026:19:13:12 +0000] "GET / HTTP/1.1" 200 5 "-" "-"`
	for path, tests := range map[string][]struct {
		token, body string
		want        int
	}{
		"/intake/host":             {{"", line, 401}, {"wrong", line, 401}, {token, line, 200}, {token, strings.Repeat("x", 2<<20), 413}},
		"/intake/web/shop.example": {{token, web, 200}},
		"/intake/web/bank.example": {{token, web, 403}},
	} {
		for _, c := range tests {
			if got := send(path, c.token, c.body); got != c.want {
				t.Errorf("%s with token %t: %d, want %d", path, c.token == token, got, c.want)
			}
		}
	}
	events, err := s.Search(t.Context(), store.Query{})
	if err != nil || len(events) != 2 {
		t.Fatal(len(events), err)
	}
	for _, e := range events {
		if e.Kind == "host" && (e.Host != "web1" || e.Source.IsValid() || e.Activity.Program != "/bin/sh") {
			t.Errorf("stored as %+v", e)
		}
	}
	if done, err := s.RemoveSender(t.Context(), "web1"); !done || err != nil {
		t.Fatal(done, err)
	}
	if got := send("/intake/host", token, line); got != 401 {
		t.Error("a removed sender could still send:", got)
	}
}
