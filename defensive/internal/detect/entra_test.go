package detect

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/entralog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// parsed reads Microsoft 365 records as the service does.
func parsed(t *testing.T, lines ...string) []event.Event {
	t.Helper()
	var events []event.Event
	for _, line := range lines {
		e, err := entralog.Parse(line)
		if err != nil {
			t.Fatal(line, err)
		}
		e.Host = "tenant"
		events = append(events, e)
	}
	return events
}

func detected(t *testing.T, s *store.Store, events []event.Event) []store.Detection {
	t.Helper()
	if err := s.Receive(t.Context(), events, "test", "test", 0); err != nil {
		t.Fatal(err)
	}
	if err := Check(t.Context(), s, nil); err != nil {
		t.Fatal(err)
	}
	found, err := s.Detections(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func signInLine(at time.Duration, user, address string, code int, protocol string) string {
	return fmt.Sprintf(`{"createdDateTime":%q,"userPrincipalName":%q,"ipAddress":%q,"status":{"errorCode":%d},"authenticationProtocol":%q}`,
		hostStart.Add(at).Format(time.RFC3339), user, address, code, protocol)
}

func TestMicrosoft365AttacksAreFlagged(t *testing.T) {
	var lines []string
	// One password tried against many accounts, then one of them gives way.
	for i := range 30 {
		lines = append(lines, signInLine(time.Duration(i)*5*time.Second, fmt.Sprintf("u%d@example.com", i), "203.0.113.20", 50126, ""))
	}
	lines = append(lines, signInLine(3*time.Minute, "u7@example.com", "203.0.113.20", 0, ""),
		signInLine(5*time.Minute, "sam@example.com", "203.0.113.21", 0, "deviceCode"),
		fmt.Sprintf(`{"CreationTime":%q,"Operation":"New-InboxRule","UserId":"sam@example.com","ClientIP":"203.0.113.21","Parameters":[{"Name":"RedirectTo","Value":"x@evil.example"}]}`,
			hostStart.Add(6*time.Minute).Format("2006-01-02T15:04:05")))
	s := newStore(t)
	got := detected(t, s, parsed(t, lines...))
	var found []string
	for _, d := range got {
		found = append(found, d.Rule)
	}
	for _, want := range []string{passwordSpray, sprayBreached, entraDeviceCode, entraForwarding} {
		if !slices.Contains(found, want) {
			t.Errorf("%s not flagged: %v", want, found)
		}
	}
}

func TestOrdinaryMicrosoft365UseStaysQuiet(t *testing.T) {
	var lines []string
	for i := range 20 {
		user := fmt.Sprintf("u%d@example.com", i)
		at := time.Duration(i) * time.Minute
		if i%5 == 0 {
			lines = append(lines, signInLine(at, user, "198.51.100.1", 50126, ""))
		}
		lines = append(lines, signInLine(at+10*time.Second, user, "198.51.100.1", 0, ""))
	}
	s := newStore(t)
	if got := detected(t, s, parsed(t, lines...)); len(got) != 0 {
		t.Fatalf("flagged: %+v", got)
	}
}
