package detect

import (
	"strings"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

func started(parent, program, command string) event.Activity {
	return event.Activity{Type: event.Process, Parent: parent, Program: program, Command: command}
}

func wrote(program, file string) event.Activity {
	return event.Activity{Type: event.File, Program: program, Path: file}
}

func TestDeploymentsAndMaintenanceStayQuiet(t *testing.T) {
	s := newStore(t)
	rule, _ := builtin(serverShell)
	rule.Exempt = []string{"sh -c /opt/shop/rotate.sh"}
	if _, err := Save(t.Context(), s, rule, Traffic{}, ""); err != nil {
		t.Fatal(err)
	}
	busy := []event.Event{}
	for i, a := range []event.Activity{
		started("/usr/sbin/sshd", "/bin/bash", "bash deploy.sh"),
		started("/usr/sbin/crond", "/bin/sh", "sh -c backup"),
		wrote("/usr/bin/rsync", "/srv/www/index.php"),
		wrote("/usr/sbin/php-fpm8.3", "/srv/www/uploads/photo.jpg"),
		wrote("/usr/sbin/nginx", "/var/log/nginx/access.log"),
		started("/usr/sbin/php-fpm8.3", "/usr/bin/convert", "convert a.png b.jpg"),
		started("/usr/sbin/php-fpm8.3", "/bin/sh", "sh -c /opt/shop/rotate.sh"),
	} {
		busy = append(busy, webAt(time.Duration(i)*time.Second, "198.51.100.1", "/basket"), did(time.Duration(i)*time.Second, a))
	}
	// A deployment tool written in Python, with nobody on the site.
	busy = append(busy, did(time.Hour, started("/usr/bin/python3", "/bin/sh", "sh -c systemctl restart shop")))
	if got := checkEvents(t, s, busy...); len(got) != 0 {
		t.Fatalf("flagged: %+v", got)
	}
}

func TestServerTakeoverIsLinkedToItsRequest(t *testing.T) {
	s := newStore(t)
	got := checkEvents(t, s,
		webAt(0, "203.0.113.9", "/upload"),
		did(time.Second, wrote("/usr/sbin/php-fpm8.3", "/srv/www/uploads/x.phtml")),
		webAt(time.Minute, "203.0.113.9", "/uploads/x.phtml"),
		did(time.Minute+time.Second, started("/usr/sbin/php-fpm8.3", "/bin/sh", "sh -c id")),
		// With no web request at all, a web server starting a shell still counts.
		did(2*time.Hour, started("/usr/sbin/nginx", "/bin/bash", "bash -i")))
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	var sources []string
	for _, d := range got {
		sources = append(sources, d.Source+" "+strings.Join(d.Examples, ","))
	}
	all := strings.Join(sources, "; ")
	for _, want := range []string{"203.0.113.9 GET /upload 200", "203.0.113.9 GET /uploads/x.phtml 200", "machine web1"} {
		if !strings.Contains(all, want) {
			t.Errorf("no detection for %q in %s", want, all)
		}
	}
	alerts, err := s.Alerts(t.Context(), 10)
	if err != nil || len(alerts) != 2 {
		t.Fatal("want one alert for the attacker and one for the machine:", len(alerts), err)
	}
}
