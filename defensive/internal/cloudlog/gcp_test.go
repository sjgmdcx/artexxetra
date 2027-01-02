package cloudlog

import (
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// All of this is made up.

func gcp(method, service, principal, status string) string {
	return `{"timestamp":"2026-12-25T10:00:00.5Z","logName":"projects/shop-prod/logs/cloudaudit.googleapis.com%2Factivity",
		"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","methodName":"` + method + `","serviceName":"` + service + `",
		"authenticationInfo":{"principalEmail":"` + principal + `"},"requestMetadata":{"callerIp":"192.0.2.7","callerSuppliedUserAgent":"gcloud/500"}` +
		status + `}}`
}

func TestGCPEntryIsRead(t *testing.T) {
	e, err := ParseGCP(gcp("google.iam.admin.v1.CreateServiceAccountKey", "iam.googleapis.com", "deploy@shop-prod.iam.gserviceaccount.com", ``))
	if err != nil {
		t.Fatal(err)
	}
	if e.User != "deploy@shop-prod.iam.gserviceaccount.com" || e.Source.String() != "192.0.2.7" || e.Cloud.Action != "gcp:iam:CreateServiceAccountKey" ||
		e.Cloud.Result != event.Success || e.Cloud.UserAgent != "gcloud/500" {
		t.Fatalf("got %+v %+v", e, e.Cloud)
	}
}

func TestGCPRefusalsAreMarked(t *testing.T) {
	for want, status := range map[string]string{
		event.Denied:  `,"status":{"code":7,"message":"denied"}`,
		event.Failure: `,"status":{"code":9,"message":"precondition"}`,
	} {
		e, err := ParseGCP(gcp("SetIamPolicy", "cloudresourcemanager.googleapis.com", "sam@example.com", status))
		if err != nil || e.Cloud.Result != want {
			t.Errorf("want %s: got %+v %v", want, e.Cloud, err)
		}
	}
}

func TestGCPEntriesWithoutAnAddressHaveNoSource(t *testing.T) {
	line := `{"timestamp":"2026-12-25T10:00:00Z","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog",
		"methodName":"google.cloud.compute.v1.Instances.Insert","serviceName":"compute.googleapis.com",
		"requestMetadata":{"callerIp":"gce-internal-ip"}}}`
	e, err := ParseGCP(line)
	if err != nil || e.Source.IsValid() || e.User != "unknown" {
		t.Fatalf("got %+v, %v", e, err)
	}
}

func TestGCPOtherLinesAreRefused(t *testing.T) {
	for _, line := range []string{"", "plain text", `{"entries":[]}`, `{"protoPayload":{"@type":"type.googleapis.com/other"}}`,
		`{"timestamp":"2026-12-25T10:00:00Z","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog"}}`} {
		if _, err := ParseGCP(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}
