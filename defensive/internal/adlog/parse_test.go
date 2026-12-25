package adlog

import "testing"

// All events here are constructed.

func TestDomainEventsAreRead(t *testing.T) {
	const at, ip = `"TimeCreated":"2026-12-25T10:00:00Z",`, `"IpAddress":"::ffff:192.0.2.5",`
	for want, line := range map[string]string{
		SignIn:      `{"@timestamp":"2026-12-25T10:00:00Z","winlog":{"event_id":"4625","event_data":{"TargetUserName":"Sam","IpAddress":"192.0.2.5"}}}`,
		Ticket:      `{"EventID":4769,` + at + ip + `"TargetUserName":"sam@CORP","ServiceName":"sql01","TicketEncryptionType":"0x12"}`,
		WeakTicket:  `{"EventID":4769,` + at + ip + `"TargetUserName":"sam@CORP","ServiceName":"sql01","TicketEncryptionType":"0x17"}`,
		NoPreauth:   `{"EventID":4768,` + at + ip + `"TargetUserName":"sam","Status":"0x0","PreAuthType":"0"}`,
		Anonymous:   `{"EventID":4624,` + at + ip + `"TargetUserName":"ANONYMOUS LOGON","LogonType":3}`,
		Replication: `{"EventID":4662,` + at + `"SubjectUserName":"sam","Properties":"%%7688 {1131F6AA-9C07-11D1-F79F-00C04FC2DCD2}"}`,
		AdminAdded:  `{"EventID":4728,` + at + `"SubjectUserName":"sam","TargetUserName":"Domain Admins"}`,
	} {
		if e, err := Parse(line); err != nil || e.App.Action != want || e.User != "sam" && want != Anonymous {
			t.Errorf("want %s: got %q %+v %v", want, e.User, e.App, err)
		}
	}
}

func TestEverydayDomainEventsAreLeftOut(t *testing.T) {
	const at, ip = `"TimeCreated":"2026-12-25T10:00:00Z",`, `"IpAddress":"192.0.2.5",`
	for _, line := range []string{
		`{"EventID":4624,` + at + ip + `"TargetUserName":"WEB1$","LogonType":3}`,
		`{"EventID":4624,` + at + ip + `"TargetUserName":"sam","LogonType":5}`,
		`{"EventID":4769,` + at + ip + `"TargetUserName":"sam","ServiceName":"krbtgt"}`,
		`{"EventID":4662,` + at + `"SubjectUserName":"DC2$","Properties":"{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"}`,
		`{"EventID":4728,` + at + `"SubjectUserName":"sam","TargetUserName":"Staff"}`,
		`{"EventID":4688,` + at + `"TargetUserName":"sam"}`,
	} {
		if e, err := Parse(line); err == nil {
			t.Errorf("kept %+v from %s", e.App, line)
		}
	}
}
