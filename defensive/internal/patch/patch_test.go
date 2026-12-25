package patch

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// All of this is made up.

type answers func(*http.Request) (*http.Response, error)

func (a answers) RoundTrip(r *http.Request) (*http.Response, error) { return a(r) }

func TestInstalled(t *testing.T) {
	got, err := Installed(strings.NewReader("nginx-mod-stream-1.24.0-r3 x86_64 {nginx} (BSD-2-Clause) [installed]\nnginx-1.24.0-r3 x86_64 {nginx} (BSD-2-Clause) [installed]\nopenssl 3.0.11-1~deb12u2\n"))
	if err != nil || len(got) != 2 || got[0] != (Package{"nginx", "1.24.0-r3"}) || got[1] != (Package{"openssl", "3.0.11-1~deb12u2"}) {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"", "one two three", "nginx"} {
		if _, err := Installed(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestRank(t *testing.T) {
	record := func(id, cve, name, fixed string) string {
		if fixed != "" {
			fixed = `{"fixed":"` + fixed + `"}`
		}
		return `{"id":"` + id + `","upstream":["` + cve + `"],"affected":[{"package":{"name":"` + name + `","ecosystem":"Alpine:v3.24"},"ranges":[{"events":[{"introduced":"0"}` +
			map[bool]string{true: "," + fixed}[fixed != ""] + `]}]}]}`
	}
	s := &Source{&http.Client{Transport: answers(func(r *http.Request) (*http.Response, error) {
		var body string
		switch {
		case r.URL.Host == "www.cisa.gov":
			body = `{"vulnerabilities":[{"cveID":"CVE-2026-0003"}]}`
		case r.URL.Path == "/v1/querybatch":
			body = `{"results":[{"vulns":[{"id":"A"}]},{"vulns":[{"id":"B"},{"id":"C"}]},{},{"vulns":[{"id":"D"}]}]}`
		default:
			body = map[string]string{
				"/v1/vulns/A": record("A", "CVE-2026-0001", "curl", "2.0-r0"),
				"/v1/vulns/B": record("B", "CVE-2026-0002", "nginx", "1.1-r0"),
				"/v1/vulns/C": record("C", "CVE-2026-0003", "nginx", "1.2-r0"),
				"/v1/vulns/D": record("D", "CVE-2026-0004", "openssh", ""),
			}[r.URL.Path]
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	items, warnings, err := s.Rank(t.Context(), "Alpine:v3.24",
		[]Package{{"curl", "1"}, {"nginx", "1"}, {"busybox", "1"}, {"openssh", "1"}}, []string{"nginx", "openssh"})
	if err != nil || len(warnings) != 0 || len(items) != 3 {
		t.Fatal(items, warnings, err)
	}
	for i, want := range []struct {
		name, cve, fixed string
		rank             int
	}{{"nginx", "CVE-2026-0003", "1.2-r0", 1}, {"curl", "CVE-2026-0001", "2.0-r0", 4}, {"openssh", "CVE-2026-0004", "", 5}} {
		got := items[i]
		if got.Name != want.name || got.CVE != want.cve || got.Fixed != want.fixed || got.Rank != want.rank || got.Why == "" {
			t.Errorf("place %d: %+v", i+1, got)
		}
	}
}
