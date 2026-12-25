package exposure

import (
	"context"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// All of this is made up.

type answers func(*http.Request) (*http.Response, error)

func (a answers) RoundTrip(r *http.Request) (*http.Response, error) { return a(r) }

type names map[string][2]string // name to CNAME and address

func (n names) LookupCNAME(_ context.Context, name string) (string, error) { return n[name][0], nil }

func (n names) LookupHost(_ context.Context, name string) ([]string, error) {
	if address := n[name][1]; address != "" {
		return []string{address}, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func TestCheckFindsWhatShows(t *testing.T) {
	asked := map[string]bool{}
	c := New()
	c.Resolver = names{
		"example.com.":      {"example.com.", "192.0.2.1"},
		"old.example.com.":  {"gone.provider.test.", ""},
		"shop.example.com.": {"shops.provider.test.", "192.0.2.2"},
		"www.example.com.":  {"www.example.com.", "192.0.2.3"},
	}
	c.HTTP.Transport = answers(func(r *http.Request) (*http.Response, error) {
		asked[r.URL.Host] = true
		body, status := "<html>Not here</html>", 200
		switch {
		case r.URL.Host == "crt.sh":
			body = `[{"name_value":"*.example.com\nold.example.com"},{"name_value":"shop.example.com\nwww.example.com\nevil.test\nexample.com.evil.test"}]`
		case r.URL.Host == "www.example.com" && r.URL.Path == "/.env":
			body = "APP_KEY=made-up\n"
		case r.URL.Path != "/.git/config": // a site that answers 200 to everything
			status = 404
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})
	findings, warnings := c.Check(t.Context(), []string{"example.com"})
	var got []string
	for _, f := range findings {
		got = append(got, f.Kind+" "+f.Name)
		if strings.Contains(f.Detail, "made-up") {
			t.Error("kept what a file holds")
		}
	}
	want := []string{"name example.com", "name old.example.com", "dangling old.example.com", "name shop.example.com", "name www.example.com", "file www.example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if asked["shop.example.com"] || asked["evil.test"] || len(warnings) != 1 {
		t.Errorf("asked %v, warned %v", asked, warnings)
	}
	if fresh := Since(findings[:5], findings); len(fresh) != 1 || fresh[0].Kind != File {
		t.Errorf("new: %v", fresh)
	}
}

func TestDomain(t *testing.T) {
	for _, bad := range []string{"", "localhost", "a b.com", "example.com/x", "192.0.2.1"} {
		if _, err := Domain(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
