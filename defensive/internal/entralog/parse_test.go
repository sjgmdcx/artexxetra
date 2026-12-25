package entralog

import (
	"testing"
)

func TestRecordsAreRead(t *testing.T) {
	const signIn = `"createdDateTime":"2026-12-25T10:00:00Z","userPrincipalName":"Sam@Example.com","ipAddress":"192.0.2.1"`
	for _, c := range []struct{ line, action, result, object string }{
		{`{` + signIn + `,"status":{"errorCode":0}}`, SignIn, "success", ""},
		{`{` + signIn + `,"status":{"errorCode":50126}}`, SignIn, "failure", ""},
		{`{` + signIn + `,"status":{"errorCode":0},"authenticationProtocol":"deviceCode"}`, DeviceCode, "success", ""},
		{`{"category":"SignInLogs","properties":{` + signIn + `,"status":{"errorCode":0},"originalTransferMethod":"deviceCodeFlow"}}`, DeviceCode, "success", ""},
		{`{"activityDisplayName":"Consent to application","activityDateTime":"2026-12-25T10:00:00Z","result":"success","initiatedBy":{"user":{"userPrincipalName":"sam@example.com","ipAddress":"192.0.2.1"}},"targetResources":[{"displayName":"Mail Helper"}]}`, Consent, "success", "Mail Helper"},
		{`{"activityDisplayName":"Update application – Certificates and secrets management","activityDateTime":"2026-12-25T10:00:00Z","result":"success","initiatedBy":{"app":{"displayName":"tool"}},"targetResources":[{"displayName":"Payroll"}]}`, AppCredential, "success", "Payroll"},
		{`{"CreationTime":"2026-12-25T10:00:00","Operation":"New-InboxRule","UserId":"sam@example.com","ClientIP":"192.0.2.1:443","Parameters":[{"Name":"ForwardTo","Value":"x@evil.example"}]}`, Forwarding, "success", "x@evil.example"},
		{`{"CreationTime":"2026-12-25T10:00:00","Operation":"Set-Mailbox","UserId":"sam@example.com","ClientIP":"[2001:db8::1]:443","Parameters":[{"Name":"ForwardingSmtpAddress","Value":"smtp:x@evil.example"}]}`, Forwarding, "success", "smtp:x@evil.example"},
	} {
		e, err := Parse(c.line)
		if err != nil || e.App.Action != c.action || e.App.Result != c.result || e.App.Object != c.object {
			t.Errorf("%s: got %+v %v", c.line, e.App, err)
			continue
		}
		if e.User != "sam@example.com" && e.User != "app tool" {
			t.Errorf("account %q", e.User)
		}
	}
}

func TestOtherRecordsAreLeftOut(t *testing.T) {
	const signIn = `"createdDateTime":"2026-12-25T10:00:00Z","userPrincipalName":"sam@example.com","ipAddress":"192.0.2.1"`
	for _, line := range []string{
		`{` + signIn + `,"status":{"errorCode":50076}}`, // asked for a second factor
		`{"activityDisplayName":"Update user","activityDateTime":"2026-12-25T10:00:00Z","result":"success"}`,
		`{"activityDisplayName":"Consent to application","activityDateTime":"2026-12-25T10:00:00Z","result":"failure"}`,
		`{"CreationTime":"2026-12-25T10:00:00","Operation":"New-InboxRule","UserId":"sam@example.com","Parameters":[{"Name":"MoveToFolder","Value":"Archive"}]}`,
		`{"CreationTime":"2026-12-25T10:00:00","Operation":"MailItemsAccessed","UserId":"sam@example.com"}`,
		`not json`,
	} {
		if e, err := Parse(line); err == nil {
			t.Errorf("kept %s as %+v", line, e)
		}
	}
}
