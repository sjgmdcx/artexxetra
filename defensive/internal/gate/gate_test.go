package gate

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All of this is made up.

func gate(t *testing.T) (Gate, func(body string) int) {
	t.Helper()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	g := Gate{Store: s, Policy: Policy{Default: Allow, Tools: []Entry{{"delete_*", Deny}, {"send_email", Hold}}}}
	return g, func(body string) int {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		r.Header.Set("X-Agent-Address", "10.0.0.9")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w.Code
	}
}

func toolCall(tool, arguments string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + arguments + `}}`
}

func TestDecidesAndRecordsToolCalls(t *testing.T) {
	g, send := gate(t)
	for body, want := range map[string]int{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`:                                200,
		toolCall("read_file", `{"path":"notes.txt"}`):                                   200,
		toolCall("read_file", `{"path":"\/etc\/shadow"}`):                               403,
		toolCall("delete_record", `{"id":"1"}`):                                         403,
		"[" + toolCall("read_file", `{}`) + "," + toolCall("delete_record", `{}`) + "]": 403,
		// Things another program might read differently.
		`{"method":"tools/call","Method":"ping","params":{"name":"delete_record"}}`: 403,
		`{"method":"ping","params":{},"params":{"name":"x"}}`:                       403,
		toolCall("read_file", `{}`) + toolCall("delete_record", `{}`):               403,
		"not json": 403,
		"":         403,
	} {
		if got := send(body); got != want {
			t.Errorf("%s: %d, want %d", body, got, want)
		}
	}
	events, err := g.Store.Search(t.Context(), store.Query{})
	if err != nil || len(events) != 5 {
		t.Fatal(len(events), err)
	}
}

func TestAHeldCallNeedsAPersonAndAnApprovalWorksOnce(t *testing.T) {
	g, send := gate(t)
	email := toolCall("send_email", `{"to":"a@example.com","password":"password=hunter2secret"}`)
	if send(email) != 403 || send(email) != 403 {
		t.Fatal("a held call went ahead")
	}
	held, err := g.Store.HeldCalls(t.Context())
	if err != nil || len(held) != 1 || strings.Contains(held[0].Arguments, "hunter2secret") {
		t.Fatal(held, err)
	}
	if ok, err := g.Store.DecideCall(t.Context(), held[0].ID, true); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if send(toolCall("send_email", `{"to":"b@example.com"}`)) != 403 {
		t.Error("the approval covered a different call")
	}
	if send(email) != 200 {
		t.Error("the approved call was refused")
	}
	if send(email) != 403 {
		t.Error("the approval worked twice")
	}
}

func TestAPolicyWithAMistakeIsRefused(t *testing.T) {
	for _, text := range []string{`{}`, `{"default":"alow"}`, `{"default":"allow","tools":[{"name":"x","action":"block"}]}`, `{"default":"deny","tool":[]}`} {
		file := filepath.Join(t.TempDir(), "p.json")
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(file); err == nil {
			t.Error("accepted", text)
		}
	}
	if Local("0.0.0.0:8090") || Local(":8090") || !Local("127.0.0.1:8090") {
		t.Error("wrong idea of what is local")
	}
}
