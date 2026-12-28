package cases

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

func TestCase(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := store.By(t.Context(), "tester")
	at := time.Now().Add(-10 * time.Minute)
	source := netip.MustParseAddr("192.0.2.66")
	var events []event.Event
	for i, path := range strings.Fields("/.env /.git/config /admin /backup.zip /wp-admin /phpinfo.php /config.php /db.sql /server-status /.aws/credentials /old /test /api/debug /console /actuator /dump.sql /secret /private /tmp /logs /swagger /graphql /.htpasswd /web.config /id_rsa /shell.php /info /status.php /install /setup") {
		events = append(events, event.Event{Time: at.Add(time.Duration(i) * time.Second), Kind: event.KindWeb, Source: source, Host: "shop", Web: &event.Web{Method: "GET", Path: path, Status: 404}})
	}
	other := event.Event{Time: at, Kind: event.KindWeb, Source: netip.MustParseAddr("192.0.2.7"), Host: "shop", Web: &event.Web{Method: "GET", Path: "/", Status: 200}}
	if err := s.Receive(ctx, append(events, other), "test", "shop", 0); err != nil {
		t.Fatal(err)
	}
	if err := detect.Check(ctx, s, detect.Sites{}); err != nil {
		t.Fatal(err)
	}
	alerts, err := s.Alerts(ctx, 10)
	if err != nil || len(alerts) != 1 || alerts[0].Status != store.StatusNew {
		t.Fatalf("alerts %+v, %v", alerts, err)
	}
	id := alerts[0].ID

	for _, step := range []func() (bool, error){
		func() (bool, error) { return s.SetStatus(ctx, id, store.StatusInvestigating) },
		func() (bool, error) { return s.SetOwner(ctx, id, "Sam") },
		func() (bool, error) { return s.AddNote(ctx, id, "Looks like a scan") },
		func() (bool, error) { return s.CloseAlert(ctx, id, "Dealt with") },
		func() (bool, error) { return s.AddNote(ctx, id, "Added after closing") },
	} {
		if done, err := step(); !done || err != nil {
			t.Fatal(done, err)
		}
	}
	if done, _ := s.SetOwner(ctx, id, "Ali"); done {
		t.Error("a closed alert changed hands")
	}

	out, ok, err := Take(ctx, s, id)
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	if out.Alert.Status != store.StatusInvestigating || out.Alert.Owner != "Sam" || out.Alert.Closed == nil {
		t.Errorf("alert %+v", out.Alert)
	}
	var kinds []string
	for _, e := range out.Timeline {
		kinds = append(kinds, e.Kind)
	}
	if want := []string{"detected", "raised", "status", "owner", "note", "closed", "note"}; !slices.Equal(kinds, want) {
		t.Errorf("timeline %v", kinds)
	}
	if out.Timeline[2].By != "tester" || !slices.Equal(out.Related.Sources, []string{"192.0.2.66"}) || !slices.Equal(out.Related.Hosts, []string{"shop"}) {
		t.Errorf("by %q, related %+v", out.Timeline[2].By, out.Related)
	}
	if len(out.Events) != len(events) || out.Truncated {
		t.Errorf("%d events, truncated %v", len(out.Events), out.Truncated)
	}
	if _, ok, err := Get(ctx, s, id+1); ok || err != nil {
		t.Error("found a case that is not there", err)
	}
}
