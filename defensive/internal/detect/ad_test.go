package detect

import (
	"fmt"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/adlog"
)

// All events here are constructed, and read as a domain controller's would be.

func TestDomainAttacksAreDetected(t *testing.T) {
	var tr traffic
	read := func(at time.Duration, id int, fields string) {
		e, err := adlog.Parse(fmt.Sprintf(`{"EventID":%d,"TimeCreated":%q,"IpAddress":"192.0.2.1",%s}`, id, start.Add(at).Format(time.RFC3339), fields))
		if err != nil {
			t.Fatal(err)
		}
		e.Host = "corp"
		tr.events = append(tr.events, e)
	}
	for i := range 10 {
		for _, cipher := range []string{"0x17", "0x12"} {
			read(time.Duration(i)*time.Second, 4769, fmt.Sprintf(`"TargetUserName":"sam@CORP","ServiceName":"svc%d","TicketEncryptionType":%q`, i, cipher))
		}
	}
	for i := range 8 {
		read(time.Duration(i)*time.Second, 4771, fmt.Sprintf(`"TargetUserName":"user%d","Status":"0x18"`, i))
		read(time.Duration(i)*time.Second, 4624, `"TargetUserName":"ANONYMOUS LOGON","LogonType":3`)
	}
	read(time.Minute, 4768, `"TargetUserName":"a","PreAuthType":0`)
	read(time.Minute, 4768, `"TargetUserName":"b","PreAuthType":0`)
	read(2*time.Minute, 4662, `"SubjectUserName":"sam","Properties":"{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"`)
	read(3*time.Minute, 4732, `"SubjectUserName":"sam","TargetUserName":"Administrators"`)
	read(4*time.Minute, 4887, `"Requester":"CORP\\ws01$","SubjectAlternativeName":"DNS Name=dc01.corp.local"`)
	read(4*time.Minute, 4899, `"SubjectUserName":"sam"`)
	read(4*time.Minute, 4900, `"SubjectUserName":"sam"`)
	read(4*time.Minute, 4882, `"SubjectUserName":"sam"`)
	read(4*time.Minute, 4890, `"SubjectUserName":"sam"`)
	read(4*time.Minute, 4891, `"SubjectUserName":"sam"`)
	read(4*time.Minute, 4885, `"SubjectUserName":"sam"`)
	read(4*time.Minute, 4896, `"SubjectUserName":"sam"`)
	found := map[string]int{}
	for _, d := range tr.detections(t) {
		found[d.Rule]++
	}
	for _, rule := range []string{adWeakTickets, adManyTickets, adNoPreauth, adReplication, adAdminAdded, adAnonymous,
		adCertMismatch, adTemplate, adTemplateRight, adCAPermissions, adCAManagers, adCAConfig, adAuditOff, adRowsDeleted, "password-spray"} {
		if found[rule] == 0 {
			t.Errorf("%s: nothing found in %v", rule, found)
		}
	}
}
