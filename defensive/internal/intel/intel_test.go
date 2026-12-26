package intel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// testdata/misp.json was exported by misp-stix from a made-up MISP event.
func TestReadsAMISPExport(t *testing.T) {
	file, err := os.Open("testdata/misp.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	f, err := Read(file)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, i := range f.Indicators {
		got = append(got, i.Value+" "+strconv.Itoa(i.Port))
		if !i.Until.After(i.From) {
			t.Errorf("%s never applies", i.Value)
		}
	}
	slices.Sort(got)
	want := []string{"198.51.100.7/32 0", "2001:db8::5/128 0", "203.0.113.0/24 0", "203.0.113.50/32 0", "203.0.113.60/32 443", "bad.example 0", "c2.bad.example 0"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
	if f.Skipped != 2 { // the URL, and the domain that must also resolve to an address
		t.Errorf("left out %d", f.Skipped)
	}
}

func TestPatternsThatAskForMoreAreLeftOut(t *testing.T) {
	for pattern, want := range map[string]int{
		"[ipv4-addr:value = '203.0.113.1'] OR [domain-name:value = 'Bad.Example.']":               2,
		"[ipv4-addr:value = '203.0.113.1' OR ipv4-addr:value = '203.0.113.2']":                    2,
		"[ipv4-addr:value ISSUBSET '203.0.113.0/24']":                                             1,
		"[ipv4-addr:value = '203.0.113.1'] AND [domain-name:value = 'bad.example']":               0,
		"[ipv4-addr:value = '203.0.113.1'] FOLLOWEDBY [ipv4-addr:value = '203.0.113.2']":          0,
		"[ipv4-addr:value = '203.0.113.1'] REPEATS 5 TIMES":                                       0,
		"[domain-name:value = 'bad.example' AND url:value = 'http://bad.example/']":               0,
		"[ipv4-addr:value != '203.0.113.1']":                                                      0,
		"[ipv4-addr:value = '10.0.0.1']":                                                          0,
		"[ipv4-addr:value = '0.0.0.0/0']":                                                         0,
		"[domain-name:value = 'com']":                                                             0,
		"[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b785']": 0,
		"nonsense": 0,
	} {
		if got := parsePattern(pattern); len(got) != want {
			t.Errorf("%s: %v", pattern, got)
		}
	}
}

func bundle(t *testing.T, objects ...map[string]any) Feed {
	t.Helper()
	data, err := json.Marshal(map[string]any{"type": "bundle", "objects": objects})
	if err != nil {
		t.Fatal(err)
	}
	f, err := Read(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestNewestVersionWinsAndEndsAreSet(t *testing.T) {
	object := func(modified string, revoked bool) map[string]any {
		return map[string]any{"type": "indicator", "id": "indicator--1", "pattern_type": "stix",
			"pattern": "[ipv4-addr:value = '203.0.113.1']", "modified": modified, "revoked": revoked}
	}
	old, newer := object("2026-01-01T00:00:00Z", false), object("2026-02-01T00:00:00Z", true)
	for _, objects := range [][]map[string]any{{old, newer}, {newer, old}} {
		if f := bundle(t, objects...); len(f.Indicators) != 0 || len(f.Replaced) != 1 {
			t.Errorf("a withdrawn indicator was kept: %+v", f)
		}
	}
	f := bundle(t, old)
	if want := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(Lifetime); !f.Indicators[0].Until.Equal(want) {
		t.Errorf("ends %v", f.Indicators[0].Until)
	}
}

func TestFetchesPagesAndAsksOnlyForWhatIsNew(t *testing.T) {
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" || r.URL.Path != "/root/collections/1/objects/" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		asked = append(asked, r.URL.Query().Get("added_after")+"/"+r.URL.Query().Get("next"))
		w.Header().Set("X-TAXII-Date-Added-Last", "2026-01-02T00:00:00Z")
		more := r.URL.Query().Get("next") == ""
		page := "1"
		if !more {
			page = "2"
		}
		json.NewEncoder(w).Encode(map[string]any{"more": more, "next": "p2", "objects": []any{map[string]any{
			"type": "indicator", "id": "indicator--" + page, "pattern": "[domain-name:value = 'bad" + page + ".example']"}}})
	}))
	defer server.Close()
	c, err := NewCollection(server.URL + "/root/collections/1")
	if err != nil {
		t.Fatal(err)
	}
	c.Token = "secret"
	for range 2 {
		f, keep, err := c.Fetch(context.Background())
		if err != nil || len(f.Indicators) != 2 {
			t.Fatal(f, err)
		}
		keep()
	}
	want := []string{"/", "/p2", "2026-01-02T00:00:00Z/", "2026-01-02T00:00:00Z/p2"}
	if !slices.Equal(asked, want) {
		t.Errorf("asked %v", asked)
	}
}

func TestRefusesAnAddressThatWouldSendSecretsInTheClear(t *testing.T) {
	for _, address := range []string{"http://opencti.example/root/collections/1/", "https://u:p@opencti.example/root/collections/1/", "https://opencti.example/root/"} {
		if _, err := NewCollection(address); err == nil {
			t.Error("accepted", address)
		}
	}
}
