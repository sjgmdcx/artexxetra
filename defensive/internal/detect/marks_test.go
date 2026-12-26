package detect

import (
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All of this is made up.

func marksIn(t *testing.T, tr *traffic) map[string]store.Detection {
	t.Helper()
	s := newStore(t)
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
	got := map[string]store.Detection{}
	for _, d := range found {
		if (Rule{Kind: d.Rule}).isMark() {
			if _, twice := got[d.Rule]; twice {
				t.Errorf("%s found twice", d.Rule)
			}
			got[d.Rule] = d
		}
	}
	return got
}

func TestKnownARTEXMarksAreDetected(t *testing.T) {
	var tr traffic
	tr.add(0, "192.0.2.1", "/", 200, "")
	tr.events[0].Web.UserAgent = "Mozilla/5.0 (ARTEX-recon)"
	tr.add(time.Second, "192.0.2.2", "/upload/Pwn7.ASPX", 200, "")
	tr.add(2*time.Second, "192.0.2.2", "/%61rtx_s5.php", 404, "")
	tr.signIn(time.Minute, "192.0.2.3", "xArtexProbe1", event.Success)
	got := marksIn(t, &tr)
	if d := got[markAgent]; d.Source != "192.0.2.1" || len(d.Examples) != 1 {
		t.Errorf("User-Agent: %+v", d)
	}
	if d := got[markFile]; d.Source != "192.0.2.2" || len(d.Examples) != 2 || len(d.Found) != 1 {
		t.Errorf("file: %+v", d)
	}
	if d := got[markAccount]; d.Source != "192.0.2.3" || len(d.Found) != 1 {
		t.Errorf("account: %+v", d)
	}
}

func TestTheCheckAfterABanIsDetected(t *testing.T) {
	var tr traffic
	tr.add(0, "192.0.2.4", "/", 403, "")
	tr.events[0].Web.UserAgent = "artex-health-check"
	tr.add(time.Second, "192.0.2.5", "/health", 200, "")
	tr.events[1].Web.UserAgent = "kube-probe/1.33"
	got := marksIn(t, &tr)
	if d := got[markAgent]; d.Source != "192.0.2.4" || len(got) != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestOrdinaryNamesCarryNoMark(t *testing.T) {
	var tr traffic
	for i, path := range []string{"/downloads/pwn.html", "/artex-probes.html", "/js/z1219.js", "/blog/artex", "/own.aspx"} {
		tr.add(time.Duration(i)*time.Second, "192.0.2.1", path, 200, "")
		tr.events[i].Web.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/140.0"
	}
	tr.signIn(time.Minute, "192.0.2.2", "qa_prober", event.Success)
	tr.signIn(2*time.Minute, "192.0.2.2", "alex", event.Success)
	if got := marksIn(t, &tr); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestMarksOfOtherToolsAreDetected(t *testing.T) {
	var tr traffic
	tr.add(0, "192.0.2.4", "/", 200, "")
	tr.events[0].Web.UserAgent = "norma/0.4"
	tr.add(time.Second, "192.0.2.5", "/search", 200, "")
	tr.events[1].Web.Query = "q=%3ChexstrikeXSSTest123%3E"
	got := marksIn(t, &tr)
	if got[markAgent].Source != "192.0.2.4" || got[markText].Source != "192.0.2.5" {
		t.Errorf("got %+v", got)
	}
}

func TestAMarkFollowedByMoreInTheBracketsIsDetected(t *testing.T) {
	var tr traffic
	tr.add(0, "192.0.2.1", "/", 200, "")
	tr.events[0].Web.UserAgent = "Mozilla/5.0 (spa-api-recon spider)" // from Splunk's recording
	if _, ok := marksIn(t, &tr)[markAgent]; !ok {
		t.Error("not detected")
	}
}
