package detect

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All traffic here is constructed.

func (tr *traffic) request(at time.Duration, source, method, path, query string, status int) {
	tr.events = append(tr.events, event.Event{Time: start.Add(at.Truncate(time.Second)), Kind: event.KindWeb, Source: netip.MustParseAddr(source),
		Host: "shop", Web: &event.Web{Method: method, Path: path, Query: query, Status: status}})
}

// by returns the detections of one rule.
func (tr *traffic) by(t *testing.T, rule string) []store.Detection {
	t.Helper()
	return slices.DeleteFunc(tr.detections(t), func(d store.Detection) bool { return d.Rule != rule })
}

func TestAPIMappingIsDetected(t *testing.T) {
	var tr traffic
	for i, path := range []string{"/openapi.json", "/swagger.json", "/V3/api-docs", "/api/swagger-ui.html"} {
		tr.request(time.Duration(i)*time.Second, "192.0.2.1", "GET", path, "", 404)
	}
	tr.request(9*time.Second, "192.0.2.1", "GET", "/graphql", "query=%7B__schema%7Btypes%7Bname%7D%7D%7D", 200)
	if got := tr.by(t, apiDocuments); len(got) != 1 || got[0].Count != 5 {
		t.Errorf("documents: got %+v", got)
	}

	tr = traffic{}
	for i := range 3 {
		for k, method := range []string{"PUT", "DELETE", "PATCH"} {
			tr.request(time.Duration(i*3+k)*time.Second, "192.0.2.1", method, fmt.Sprintf("/api/thing%d", i), "", 405)
		}
	}
	if got := tr.by(t, apiMethods); len(got) != 1 || got[0].Count != 9 {
		t.Errorf("methods: got %+v", got)
	}
}

func TestNormalAPIUseStaysQuiet(t *testing.T) {
	var tr traffic
	// A developer and a tool that read the documents, which are there.
	for i := range 200 {
		for k, path := range []string{"/swagger-ui.html", "/v3/api-docs", "/v3/api-docs/swagger-config", "/openapi.json", "/swagger.json"} {
			tr.request(time.Duration(i*10+k)*time.Second, "192.0.2.1", "GET", path, "", []int{200, 304}[i%2])
		}
	}
	// A browser app: preflights, every method on a record, and one mistake repeated.
	for i := range 300 {
		for k, method := range []string{"OPTIONS", "GET", "PUT", "PATCH", "DELETE"} {
			tr.request(time.Duration(i*5+k)*time.Second, "192.0.2.2", method, fmt.Sprintf("/api/orders/%d", i), "", 200)
		}
		tr.request(time.Duration(i)*time.Second, "192.0.2.2", "POST", fmt.Sprintf("/api/reports/%d", i), "", 405)
		tr.request(time.Duration(i)*time.Second, "192.0.2.3", "OPTIONS", fmt.Sprintf("/api/x%d", i%3), "", 405)
	}
	if got := tr.detections(t); len(got) != 0 {
		t.Errorf("got %+v, want no detections", got)
	}
}
