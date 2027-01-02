package detect

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// All of this is made up.

func (tr *traffic) cloud(at time.Duration, source, user, action, result string) {
	e := event.Event{Time: start.Add(at), Kind: event.KindCloud, Host: "prod", User: user, Cloud: &event.Cloud{Action: action, Result: result}}
	if source != "" {
		e.Source = netip.MustParseAddr(source)
	}
	tr.events = append(tr.events, e)
}

// usualDays is ten days of a person, a deployment whose address changes every
// time, and a scheduled job.
func usualDays() *traffic {
	var tr traffic
	for d := range 10 {
		at := time.Duration(d) * day
		for i, action := range []string{"ec2:DescribeInstances", "s3:ListBuckets", "s3:GetObject"} {
			tr.cloud(at+time.Duration(i)*time.Minute, "192.0.2.1", "sam", action, event.Success)
		}
		for i := range 120 {
			action := []string{"cloudformation:UpdateStack", "lambda:UpdateFunctionCode", "s3:PutObject", "iam:PutUserPolicy"}[i%4]
			tr.cloud(at+time.Hour+time.Duration(i)*time.Second, fmt.Sprintf("198.51.100.%d", d+1), "role/deploy", action, event.Success)
		}
		tr.cloud(at+2*time.Hour, "192.0.2.3", "role/backup", "rds:CreateDBSnapshot", event.Success)
	}
	return &tr
}

func cloudFound(t *testing.T, tr *traffic) map[string]store.Detection {
	t.Helper()
	s := newStore(t)
	// Stored in two batches, as logs arrive.
	half := len(tr.events) / 2
	for i, batch := range [][]event.Event{tr.events[:half], tr.events[half:]} {
		if err := s.Add(t.Context(), batch, store.Log{File: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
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
		if _, twice := got[d.Rule]; twice {
			t.Errorf("%s found twice", d.Rule)
		}
		got[d.Rule] = d
	}
	return got
}

func TestAStolenCloudKeyIsDetected(t *testing.T) {
	tr := usualDays()
	at := 10*day + 3*time.Hour
	for i, action := range []string{"sts:GetCallerIdentity", "iam:ListUsers", "iam:ListRoles", "secretsmanager:ListSecrets", "secretsmanager:GetSecretValue"} {
		tr.cloud(at+time.Duration(i)*time.Second, "203.0.113.9", "sam", action, event.Success)
	}
	tr.cloud(at+time.Minute, "203.0.113.9", "sam", "iam:CreateAccessKey", event.Success)
	for i := range 100 {
		tr.cloud(at+2*time.Minute+time.Duration(i)*time.Second, "203.0.113.9", "sam", "s3:GetObject", event.Success)
	}
	for i := range 10 {
		tr.cloud(at+5*time.Minute+time.Duration(i)*time.Second, "203.0.113.9", "sam", fmt.Sprintf("ec2:Describe%d", i), event.Denied)
	}
	got := cloudFound(t, tr)
	for _, rule := range []string{cloudNewActions, cloudNewCredential, cloudRefused, cloudBurst} {
		if d := got[rule]; d.Source != "account sam" || len(d.Addresses) != 1 || d.Addresses[0] != "203.0.113.9" {
			t.Errorf("%s: %+v", rule, d)
		}
	}
}

func TestOrdinaryCloudUseStaysQuiet(t *testing.T) {
	tr := usualDays()
	at := 10 * day
	// The deployment runs from another new address, and the job as usual.
	for i := range 120 {
		action := []string{"cloudformation:UpdateStack", "lambda:UpdateFunctionCode", "s3:PutObject", "iam:PutUserPolicy"}[i%4]
		tr.cloud(at+time.Hour+time.Duration(i)*time.Second, "203.0.113.50", "role/deploy", action, event.Success)
	}
	tr.cloud(at+2*time.Hour, "192.0.2.3", "role/backup", "rds:CreateDBSnapshot", event.Success)
	// Sam works from a hotel, and tries something they may not.
	for i, action := range []string{"ec2:DescribeInstances", "s3:ListBuckets", "s3:GetObject"} {
		tr.cloud(at+3*time.Hour+time.Duration(i)*time.Second, "203.0.113.60", "sam", action, event.Success)
	}
	tr.cloud(at+4*time.Hour, "203.0.113.60", "sam", "iam:ListUsers", event.Denied)
	// Sam does new things from the usual desk, and AWS does some for Sam.
	for i := range 8 {
		tr.cloud(at+5*time.Hour+time.Duration(i)*time.Second, "192.0.2.1", "sam", fmt.Sprintf("sqs:Action%d", i), event.Success)
		tr.cloud(at+6*time.Hour+time.Duration(i)*time.Second, "", "sam", fmt.Sprintf("sns:Action%d", i), event.Success)
	}
	if got := cloudFound(t, tr); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestCloudRulesLearnFirst(t *testing.T) {
	var tr traffic
	tr.cloud(0, "192.0.2.1", "sam", "s3:ListBuckets", event.Success)
	for i := range 8 {
		tr.cloud(2*day+time.Duration(i)*time.Second, "203.0.113.9", "sam", fmt.Sprintf("iam:List%d", i), event.Success)
	}
	if got := cloudFound(t, &tr); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

// An Azure or Google Cloud identity that has used one place for ten days, and
// is then granted rights or given a key from another, is judged as AWS is.
func TestAzureAndGoogleCloudCredentialsFromANewPlaceAreDetected(t *testing.T) {
	for _, c := range []struct{ user, usual, change string }{
		{"sam@example.com", "azure:Microsoft.Compute/virtualMachines/read", "azure:Microsoft.Authorization/roleAssignments/write"},
		{"deploy@shop-prod.iam.gserviceaccount.com", "gcp:compute:GetInstance", "gcp:iam:CreateServiceAccountKey"},
	} {
		var tr traffic
		for d := range 10 {
			at := time.Duration(d) * day
			for i := range 3 {
				tr.cloud(at+time.Duration(i)*time.Minute, "192.0.2.1", c.user, c.usual, event.Success)
			}
		}
		at := 10*day + 3*time.Hour
		tr.cloud(at, "203.0.113.9", c.user, c.change, event.Success)
		got := cloudFound(t, &tr)
		if d := got[cloudNewCredential]; d.Source != "account "+c.user || len(d.Addresses) != 1 || d.Addresses[0] != "203.0.113.9" {
			t.Errorf("%s: %+v", c.change, d)
		}
	}
}
