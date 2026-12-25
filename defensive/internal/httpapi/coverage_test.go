package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
	"github.com/sjgmdcx/artexxetra/defensive/internal/attack"
	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func TestEveryRuleNamesAKnownTechnique(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rules, err := detect.Rules(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.Technique != "" && attack.Names[r.Technique] == "" {
			t.Errorf("%s: %s has no name. Run scripts/attack-names.sh %s", r.ID, r.Technique, r.Technique)
		}
	}
}

func TestCoverageComesOnlyFromLabRuns(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := New(Config{Store: s})
	call := func(method, path, body string) (int, string) {
		r := httptest.NewRequest(method, "http://localhost"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	read := func(id string) technique {
		_, body := call("GET", "/api/coverage", "")
		var c coverage
		if err := json.Unmarshal([]byte(body), &c); err != nil {
			t.Fatal(err)
		}
		for _, one := range c.Techniques {
			if one.ID == id {
				return one
			}
		}
		t.Fatalf("%s is not listed", id)
		return technique{}
	}

	// A rule exists, which on its own is not a result.
	if got := read("T1595.003"); len(got.Rules) == 0 || len(got.Results) != 0 {
		t.Fatalf("before any run: %+v", got)
	}
	record := `{"technique":"T1595.003","run":1,"outcome":"missed","note":""}`
	if code, _ := call("POST", "/api/coverage", record); code != http.StatusBadRequest {
		t.Fatalf("a result without a run was accepted: %d", code)
	}
	if err := s.SaveRun(t.Context(), &artex.Run{TaskID: "7", Name: "lab", Started: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"technique":"T0000","run":1,"outcome":"missed","note":""}`,
		`{"technique":"T1595.003","run":1,"outcome":"fine","note":""}`,
	} {
		if code, _ := call("POST", "/api/coverage", bad); code != http.StatusBadRequest {
			t.Errorf("accepted %s", bad)
		}
	}
	if code, body := call("POST", "/api/coverage", record); code != http.StatusOK {
		t.Fatal(code, body)
	}
	got := read("T1595.003")
	if len(got.Results) != 1 || got.Results[0].Outcome != "missed" || got.Results[0].Task != "7" {
		t.Fatalf("after: %+v", got.Results)
	}
	if code, _ := call("POST", "/api/coverage/1/remove", `{}`); code != http.StatusOK || len(read("T1595.003").Results) != 0 {
		t.Fatal("the result was not removed")
	}
}
