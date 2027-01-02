package detect

import (
	"fmt"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/devicelog"
)

// All events here are constructed, and read as a device feed would be.

func TestPhoneTakeoverIsDetected(t *testing.T) {
	var tr traffic
	send := func(at time.Duration, source, service string) {
		e, err := devicelog.Parse(fmt.Sprintf(`{"time":%q,"source":%q,"serial":"192.0.2.20:5555","service":%q}`,
			start.Add(at).Format(time.RFC3339), source, service))
		if err != nil {
			t.Fatal(err)
		}
		e.Host = "kiosk-3"
		tr.events = append(tr.events, e)
	}
	for i := range 40 {
		send(time.Duration(i)*time.Second, "203.0.113.50", "shell:input tap 540 1200")
	}
	for i := range 8 {
		send(time.Duration(i)*30*time.Second, "203.0.113.50", "shell:screencap -p")
	}
	send(time.Minute, "203.0.113.50", "root:")
	send(2*time.Minute, "203.0.113.50", "shell:content query --uri content://sms/inbox")
	send(3*time.Minute, "203.0.113.50", "shell:pm install -r /data/local/tmp/app.apk")
	send(4*time.Minute, "203.0.113.50", "shell:settings put secure enabled_accessibility_services x/.Y")
	send(5*time.Minute, "203.0.113.50", "tcp:5555")
	found := map[string]int{}
	for _, d := range tr.detections(t) {
		found[d.Rule]++
	}
	for _, rule := range []string{deviceInput, deviceScreen, deviceRoot, devicePersonal, deviceInstall, deviceSetting, deviceNetwork} {
		if found[rule] == 0 {
			t.Errorf("%s: nothing found in %v", rule, found)
		}
	}
}

func TestDeveloperWorkIsQuiet(t *testing.T) {
	var tr traffic
	send := func(at time.Duration, service string) {
		e, err := devicelog.Parse(fmt.Sprintf(`{"time":%q,"source":"198.51.100.9","serial":"emulator-5554","service":%q}`,
			start.Add(at).Format(time.RFC3339), service))
		if err != nil {
			t.Fatal(err)
		}
		e.Host = "lab-phone"
		tr.events = append(tr.events, e)
	}
	for i, service := range []string{"shell:getprop ro.product.model", "shell:dumpsys battery", "shell:logcat -d -t 50",
		"shell:pm list packages", "sync:", "shell:input keyevent 3", "shell:screencap -p", "shell:settings put global window_animation_scale 0"} {
		send(time.Duration(i)*20*time.Second, service)
	}
	for _, d := range tr.detections(t) {
		if d.Rule == deviceInput || d.Rule == deviceScreen || d.Rule == deviceRoot || d.Rule == devicePersonal ||
			d.Rule == deviceInstall || d.Rule == deviceSetting || d.Rule == deviceNetwork {
			t.Errorf("developer work raised %s", d.Rule)
		}
	}
}
