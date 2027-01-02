package devicelog

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// All of this is made up.

func adbLine(t *testing.T, service string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"time": "2026-12-25T10:00:00Z", "source": "203.0.113.50", "serial": "192.0.2.20:5555", "service": service})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestServicesAreSorted(t *testing.T) {
	for service, want := range map[string]string{
		"shell:input tap 10 20":            Input,
		"shell:input text hunter2":         Input,
		"shell:screencap -p":               Screen,
		"shell:screenrecord /sdcard/a.mp4": Screen,
		"shell:uiautomator dump":           Screen,
		"root:":                            Root,
		"unroot:":                          Root,
		"remount:":                         Root,
		"shell:su 0 id":                    Root,
		"shell:setenforce 0":               Root,
		"shell:setenforce 1":               Shell,
		"shell:content query --uri content://sms/inbox":                 Personal,
		"shell:content query --uri content://com.android.contacts/data": Personal,
		"shell:service call isms 7":                                     Personal,
		"shell:pm install -r /data/local/tmp/x.apk":                     Install,
		"shell:cmd package install -r x.apk":                            Install,
		"abb_exec:package:install":                                      Install,
		"shell:settings put secure enabled_accessibility_services a/.B": Setting,
		"shell:settings put global install_non_market_apps 1":           Setting,
		"shell:settings put global window_animation_scale 0":            Shell,
		"shell:getprop ro.product.model":                                Shell,
		"shell,v2,TERM=xterm:logcat -d":                                 Shell,
		"tcp:5555":                                                      Network,
		"reverse:forward:tcp:8080;tcp:8080":                             Network,
		"sync:":                                                         Sync,
		"reboot:":                                                       Other,
		"bugreport:":                                                    Other,
	} {
		e, err := Parse(adbLine(t, service))
		if err != nil {
			t.Fatalf("%s: %v", service, err)
		}
		if e.Device.Action != want {
			t.Errorf("%s: got %s, want %s", service, e.Device.Action, want)
		}
	}
}

func TestParseKeepsWhatTheRulesNeed(t *testing.T) {
	e, err := Parse(adbLine(t, "shell:input text hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	if e.Kind != event.KindDevice || e.Source.String() != "203.0.113.50" || e.Device.Serial != "192.0.2.20:5555" {
		t.Fatalf("got %+v %+v", e, e.Device)
	}
	if strings.Contains(e.Device.Command, "hunter2") || e.Device.Command != "input text" {
		t.Errorf("typed text was kept: %q", e.Device.Command)
	}
	e, err = Parse(adbLine(t, "sync:"))
	if err != nil {
		t.Fatal(err)
	}
	if e.Device.Command != "" {
		t.Errorf("file names must not be kept: %q", e.Device.Command)
	}
}

func TestParseRefusesWhatItCannotRead(t *testing.T) {
	for _, text := range []string{
		`not json`,
		`{"time":"2026-12-25T10:00:00+01:00","serial":"emulator-5554","service":"shell:id"}`,
		`{"time":"2026-12-25T10:00:00Z","serial":"","service":"shell:id"}`,
		`{"time":"2026-12-25T10:00:00Z","serial":"emulator 5554","service":"shell:id"}`,
		`{"time":"2026-12-25T10:00:00Z","serial":"emulator-5554"}`,
	} {
		if _, err := Parse(text); err == nil || errors.Is(err, event.ErrLeftOut) {
			t.Errorf("%s: want a refusal, got %v", text, err)
		}
	}
}

func TestHostServicesAreLeftOut(t *testing.T) {
	_, err := Parse(adbLine(t, "host:transport:192.0.2.20:5555"))
	if !errors.Is(err, event.ErrLeftOut) {
		t.Fatalf("got %v, want left out", err)
	}
}
