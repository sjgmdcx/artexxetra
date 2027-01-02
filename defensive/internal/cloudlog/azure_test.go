package cloudlog

import (
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// All of this is made up.

func TestAzureRecordIsRead(t *testing.T) {
	e, err := ParseAzure(`{"time":"2026-12-25T10:00:00.1234567Z","resultType":"Success","category":"Administrative",
		"operationName":"Microsoft.Authorization/roleAssignments/write","caller":"sam@example.com","callerIpAddress":"192.0.2.9",
		"properties":{"statusCode":"Created","requestbody":"{\"password\":\"hunter2\"}"},"identity":{"claims":{"upn":"sam@example.com"}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if e.User != "sam@example.com" || e.Source.String() != "192.0.2.9" || e.Cloud.Action != "azure:Microsoft.Authorization/roleAssignments/write" || e.Cloud.Result != event.Success {
		t.Fatalf("got %+v %+v", e, e.Cloud)
	}
}

func TestAzureDeniedAndFailedCallsAreMarked(t *testing.T) {
	for want, line := range map[string]string{
		event.Denied:  `{"time":"2026-12-25T10:00:00Z","resultType":"Failure","operationName":"Microsoft.Compute/virtualMachines/write","caller":"12345678-aaaa-bbbb-cccc-000000000001","properties":{"statusCode":"Forbidden"}}`,
		event.Failure: `{"time":"2026-12-25T10:00:00Z","resultType":"Failure","operationName":"Microsoft.Storage/storageAccounts/write","caller":"sam@example.com","properties":{"statusCode":"Conflict"}}`,
	} {
		e, err := ParseAzure(line)
		if err != nil || e.Cloud.Result != want {
			t.Errorf("want %s: got %+v %v", want, e.Cloud, err)
		}
	}
}

func TestAzureServiceCallsHaveNoSourceAndOneStartIsLeftOut(t *testing.T) {
	e, err := ParseAzure(`{"time":"2026-12-25T10:00:00Z","resultType":"Success","operationName":"Microsoft.Resources/deployments/write","caller":"sam@example.com"}`)
	if err != nil || e.Source.IsValid() {
		t.Fatalf("got %+v, %v", e, err)
	}
	if _, err := ParseAzure(`{"time":"2026-12-25T10:00:00Z","resultType":"Start","operationName":"Microsoft.Storage/storageAccounts/write","caller":"sam@example.com"}`); err == nil {
		t.Error("the start of an operation was kept")
	}
}

func TestAzureOtherLinesAreRefused(t *testing.T) {
	for _, line := range []string{"", "plain text", `{"records":[]}`, `{"time":"2026-12-25T10:00:00Z","caller":"sam"}`} {
		if _, err := ParseAzure(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}
