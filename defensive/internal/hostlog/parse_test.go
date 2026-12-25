package hostlog

import (
	"strings"
	"testing"
)

func TestEveryEventNamesItsProgram(t *testing.T) {
	const at = `"time":"2026-12-24T19:13:12Z"`
	for _, good := range []string{
		`{` + at + `,"type":"process","program":"/bin/sh","parent":"nginx","command":"sh -c id","account":"www"}`,
		`{` + at + `,"type":"file","program":"php-fpm","file":"/srv/www/a.php"}`,
		`{` + at + `,"type":"dns","program":"node","name":"Example.COM."}`,
		`{` + at + `,"type":"connect","program":"java","address":"192.0.2.9","port":443}`,
	} {
		e, err := Parse(good)
		if err != nil || e.Activity.Program == "" || e.Kind != "host" {
			t.Errorf("%s: %+v %v", good, e, err)
		}
	}
	for _, bad := range []string{
		`not json`,
		`{` + at + `,"type":"process"}`,
		`{` + at + `,"type":"file","program":"a"}`,
		`{` + at + `,"type":"dns","program":"a"}`,
		`{` + at + `,"type":"connect","program":"a","address":"example.com"}`,
		`{` + at + `,"type":"reboot","program":"a"}`,
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestSecretsInCommandsAreMasked(t *testing.T) {
	e, err := Parse(`{"time":"2026-12-24T19:13:12Z","type":"process","program":"mysql","command":"mysql --password=hunter22"}`)
	if err != nil || strings.Contains(e.Activity.Command, "hunter22") {
		t.Fatal(e.Activity, err)
	}
}
