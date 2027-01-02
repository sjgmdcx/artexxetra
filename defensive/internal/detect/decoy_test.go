package detect

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All of this is made up.

// withDecoys saves the three decoy rules as a person would, then checks the traffic.
func withDecoys(t *testing.T, tr *traffic) []store.Detection {
	t.Helper()
	s := newStore(t)
	names := map[string]string{decoyFile: "/backup/settings.old", decoyAccount: "svc-archive", decoyRecord: "order/900001", decoyKey: "AKIAEXAMPLECANARY0001", decoyTool: "export_all_secrets"}
	for id, name := range names {
		r, _ := builtin(id)
		r.Decoys, r.Exempt = []string{name}, []string{"198.51.100.0/24", "backup"}
		if _, err := Save(t.Context(), s, r, Traffic{}, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Add(t.Context(), tr.events, store.Log{File: "x"}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := Check(t.Context(), s, nil); err != nil {
			t.Fatal(err)
		}
	}
	found, err := s.Detections(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestUsingADecoyIsDetected(t *testing.T) {
	var tr traffic
	tr.add(0, "192.0.2.1", "/backup/settings.old", 200, "")
	tr.signIn(time.Minute, "192.0.2.2", "SVC-Archive", event.Failure)
	tr.use(2*time.Minute, "192.0.2.3", "sam", "order/900001", event.Denied)
	tr.events = append(tr.events, event.Event{Time: start.Add(4 * time.Minute), Kind: event.KindApp, Source: netip.MustParseAddr("192.0.2.5"), Host: "mcp", User: "agent",
		App: &event.App{Action: "tool", Path: "export_all_secrets", Result: event.Success}})
	tr.events = append(tr.events, event.Event{Time: start.Add(3 * time.Minute), Kind: event.KindCloud, Source: netip.MustParseAddr("192.0.2.4"), Host: "prod", User: "ci-bot",
		Cloud: &event.Cloud{Action: "s3:ListBucket", Result: event.Success, KeyID: "AKIAEXAMPLECANARY0001"}})
	got := map[string]store.Detection{}
	for _, d := range withDecoys(t, &tr) {
		got[d.Rule] = d
	}
	for rule, source := range map[string]string{decoyFile: "192.0.2.1", decoyAccount: "192.0.2.2", decoyRecord: "192.0.2.3", decoyKey: "192.0.2.4", decoyTool: "192.0.2.5"} {
		if d := got[rule]; d.Source != source || len(d.Examples) != 1 || len(d.Found) != 0 {
			t.Errorf("%s: %+v", rule, d)
		}
	}
}

func TestOrdinaryUseAndListedCrawlersStayQuiet(t *testing.T) {
	var tr traffic
	tr.add(0, "192.0.2.1", "/backup/settings.older", 404, "")
	tr.add(time.Second, "198.51.100.7", "/backup/settings.old", 200, "") // a listed crawler
	tr.signIn(time.Minute, "192.0.2.2", "sam", event.Success)
	tr.use(2*time.Minute, "192.0.2.2", "sam", "order/17", event.Success)
	tr.use(3*time.Minute, "192.0.2.4", "backup", "order/900001", event.Success) // a listed account
	if got := withDecoys(t, &tr); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}
