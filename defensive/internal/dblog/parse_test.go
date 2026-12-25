package dblog

import (
	"encoding/json"
	"testing"
)

// All of this is made up.

func entry(t *testing.T, message string) string {
	raw, err := json.Marshal(map[string]string{"timestamp": "2026-12-25 10:00:00.123 UTC", "user": "shop", "dbname": "shop", "remote_host": "192.0.2.5", "message": message})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestParse(t *testing.T) {
	e, err := Parse(entry(t, `AUDIT: SESSION,7,1,READ,COPY,TABLE,public.customers,"COPY public.customers (id, email) TO stdout;",<not logged>,250000`))
	if err != nil {
		t.Fatal(err)
	}
	if e.User != "shop" || e.Source.String() != "192.0.2.5" || e.DB.Action != "COPY" || e.DB.Class != "read" || e.DB.Rows != 250000 || e.DB.Note != "" {
		t.Fatalf("got %+v %+v", e, e.DB)
	}
}

func TestRansomNotesAreNoticed(t *testing.T) {
	for _, message := range []string{
		`AUDIT: SESSION,1,1,DDL,CREATE TABLE,TABLE,public.readme_to_recover,CREATE TABLE readme_to_recover (m text),<not logged>,0`,
		`AUDIT: SESSION,2,1,WRITE,INSERT,,,"INSERT INTO notice VALUES ('All your data has been downloaded. To get it back contact us at x@example.com')",<not logged>,1`,
		`AUDIT: SESSION,3,1,WRITE,INSERT,,,INSERT INTO t VALUES ($1),"Send 0.05 BTC to the address below",1`,
	} {
		if e, err := Parse(entry(t, message)); err != nil || e.DB.Note == "" {
			t.Errorf("not noticed: %s, %v", message, err)
		}
	}
}

func TestOrdinaryStatementsCarryNoNote(t *testing.T) {
	for _, message := range []string{
		`AUDIT: SESSION,1,1,WRITE,INSERT,,,"INSERT INTO help VALUES ('How to recover your password')",<not logged>,1`,
		`AUDIT: SESSION,2,1,WRITE,INSERT,,,"INSERT INTO mail VALUES ('Your files have been deleted as you asked')",<not logged>,1`,
		`AUDIT: SESSION,3,1,WRITE,UPDATE,,,UPDATE prices SET bitcoin = 1,<not logged>,1`,
		`AUDIT: SESSION,4,1,READ,SELECT,,,"SELECT * FROM mail WHERE body LIKE '%send 1 btc%'",<not logged>,3`,
	} {
		if e, err := Parse(entry(t, message)); err != nil || e.DB.Note != "" {
			t.Errorf("noticed: %s, %v, %+v", message, err, e.DB)
		}
	}
}

func TestOtherLinesAreRefused(t *testing.T) {
	for _, line := range []string{"plain text", entry(t, "connection received"), entry(t, "AUDIT: SESSION,1,1,ROLE,GRANT,,,GRANT x,<not logged>")} {
		if _, err := Parse(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}
