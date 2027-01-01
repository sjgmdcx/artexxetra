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

func TestCertificateEventsAreRead(t *testing.T) {
	const at = `"TimeCreated":"2026-12-25T10:00:00Z",`
	for want, line := range map[string]string{
		// A workstation asking for a certificate for the domain controller's name.
		CertMismatch: `{"EventID":4887,` + at + `"IpAddress":"192.0.2.5","Requester":"CORP\\ws01$","SubjectAlternativeName":"DNS Name=dc01.corp.local"}`,
		// The same name in the request's attributes, from a shipper that does not split the SAN out.
		TemplateChanged:  `{"EventID":4899,` + at + `"SubjectUserName":"sam"}`,
		TemplateSecurity: `{"EventID":4900,` + at + `"SubjectUserName":"sam"}`,
		CAPermissions:    `{"EventID":4882,` + at + `"SubjectUserName":"sam"}`,
		CAManagers:       `{"EventID":4890,` + at + `"SubjectUserName":"sam"}`,
		CAConfig:         `{"EventID":4891,` + at + `"SubjectUserName":"sam"}`,
		AuditOff:         `{"EventID":4885,` + at + `"SubjectUserName":"sam"}`,
		RowsDeleted:      `{"EventID":4896,` + at + `"SubjectUserName":"sam"}`,
	} {
		e, err := Parse(line)
		if err != nil || e.App.Action != want || e.User != "sam" && want != CertMismatch {
			t.Errorf("want %s: got %q %+v %v", want, e.User, e.App, err)
		}
	}
	e, err := Parse(`{"EventID":4887,` + at + `"Requester":"CORP\\ws01$","Attributes":"CertificateTemplate:Machine\nSAN: dns=dc01.corp.local"}`)
	if err != nil || e.App.Action != CertMismatch || e.App.Path != "dc01" || e.User != "ws01" {
		t.Errorf("SAN in attributes: got %q %+v %v", e.User, e.App, err)
	}
}

func TestEverydayCertificateEventsAreLeftOut(t *testing.T) {
	const at = `"TimeCreated":"2026-12-25T10:00:00Z",`
	for _, line := range []string{
		// A person for their own name, and a machine for its own name.
		`{"EventID":4887,` + at + `"Requester":"CORP\\sam","SubjectAlternativeName":"DNS Name=sam.corp.local"}`,
		`{"EventID":4887,` + at + `"Requester":"CORP\\ws01$","SubjectAlternativeName":"DNS Name=WS01.corp.local"}`,
		// An address is not a name to compare.
		`{"EventID":4887,` + at + `"Requester":"CORP\\ws01$","SubjectAlternativeName":"IP Address=192.0.2.9"}`,
		// Issued without a name to check.
		`{"EventID":4887,` + at + `"Requester":"CORP\\ws01$"}`,
	} {
		if e, err := Parse(line); err == nil {
			t.Errorf("kept %+v from %s", e.App, line)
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
