package cloudlog

import (
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// All of this is made up.

func TestParse(t *testing.T) {
	e, err := Parse(`{"eventTime":"2026-12-25T10:00:00Z","eventSource":"iam.amazonaws.com","eventName":"ListUsers","awsRegion":"eu-west-2",
		"sourceIPAddress":"192.0.2.9","errorCode":"AccessDenied","requestParameters":{"password":"hunter2"},
		"userIdentity":{"type":"AssumedRole","accessKeyId":"ASIAEXAMPLE000000000","sessionContext":{"sessionIssuer":{"userName":"web"}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if e.User != "role/web" || e.Source.String() != "192.0.2.9" || e.Cloud.Action != "iam:ListUsers" || e.Cloud.Result != event.Denied || e.Cloud.KeyID != "ASIAEXAMPLE000000000" {
		t.Fatalf("got %+v %+v", e, e.Cloud)
	}
}

func TestAWSActingForSomeoneHasNoSource(t *testing.T) {
	for _, from := range []string{`"sourceIPAddress":"cloudformation.amazonaws.com","userIdentity":{"userName":"sam"}`,
		`"sourceIPAddress":"192.0.2.1","userIdentity":{"userName":"sam","invokedBy":"cloudformation.amazonaws.com"}`} {
		e, err := Parse(`{"eventTime":"2026-12-25T10:00:00Z","eventSource":"s3.amazonaws.com","eventName":"ListBuckets",` + from + `}`)
		if err != nil || e.Source.IsValid() {
			t.Fatalf("got %+v, %v", e, err)
		}
	}
}

func TestOtherLinesAreRefused(t *testing.T) {
	for _, line := range []string{"", "plain text", `{"Records":[]}`, `{"eventTime":"2026-12-25T10:00:00Z"}`} {
		if _, err := Parse(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}
