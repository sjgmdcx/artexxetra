package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/block"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func TestContainNeedsConfirmationAndCanBeUndone(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.AddSender(t.Context(), "web1"); err != nil {
		t.Fatal(err)
	}
	sites := Sites{"web1": {"shop.example"}}
	handler := New(Config{Store: db, Sites: sites})
	post := func(path, body string) (int, string) {
		r := httptest.NewRequest(http.MethodPost, "http://localhost"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	list := func() string {
		text, err := block.Containments(t.Context(), db, "web1", sites["web1"])
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	body := func(extra string) string { return `{"minutes":60,"reason":"shell seen",` + extra + `}` }
	for name, bad := range map[string]string{
		"not confirmed":   body(`"kind":"machine","machine":"web1"`),
		"unknown machine": body(`"kind":"machine","machine":"web9","confirm":true`),
		"root":            body(`"kind":"account","machine":"web1","account":"root","confirm":true`),
		"an option":       body(`"kind":"account","machine":"web1","account":"-x","confirm":true`),
	} {
		if code, answer := post("/api/contain", bad); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, code, answer)
		}
	}
	if list() != "" {
		t.Fatal("something was contained")
	}
	for _, good := range []string{body(`"kind":"machine","machine":"web1","confirm":true`), body(`"kind":"account","machine":"shop.example","account":"sam","confirm":true`)} {
		if code, answer := post("/api/contain", good); code != http.StatusOK {
			t.Fatal(code, answer)
		}
	}
	if got := list(); !strings.Contains(got, "isolate 3600") || !strings.Contains(got, "lock sam 3600") {
		t.Fatalf("got %q", got)
	}
	for _, id := range []string{"1", "2"} {
		if code, answer := post("/api/contain/"+id+"/release", "{}"); code != http.StatusOK {
			t.Fatal(code, answer)
		}
	}
	if list() != "" {
		t.Fatal("still contained")
	}
	if all, err := db.Containments(t.Context(), -1); err != nil || len(all) != 2 || all[0].Lifted == nil {
		t.Fatal("no record", all, err)
	}
}
