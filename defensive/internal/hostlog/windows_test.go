package hostlog

import (
	"strings"
	"testing"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

func sysmon(id, data string) string {
	return "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>" + id +
		"</EventID><TimeCreated SystemTime='2026-12-27T10:00:00.1234567Z'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System><EventData>" + data + "</EventData></Event>"
}

func TestWindows(t *testing.T) {
	for name, c := range map[string]struct{ line, kind, holds string }{
		"process":    {sysmon("1", `<Data Name='Image'>C:\Windows\System32\cmd.exe</Data><Data Name='CommandLine'>cmd /c&#10;whoami</Data><Data Name='User'>LAB\a</Data>`), event.Process, "cmd /c\nwhoami"},
		"encoded":    {sysmon("1", `<Data Name='Image'>C:\p\powershell.exe</Data><Data Name='CommandLine'>powershell -enc dwBoAG8AYQBtAGkA</Data>`), event.Process, "[decoded: whoami]"},
		"excluded":   {sysmon("13", `<Data Name='TargetObject'>HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x</Data><Data Name='Details'>DWORD (0x00000000)</Data>`), event.Tamper, "left out"},
		"turned off": {sysmon("13", `<Data Name='TargetObject'>HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware</Data><Data Name='Details'>DWORD (0x00000001)</Data>`), event.Tamper, "turned off"},
		"winlogbeat": {`{"@timestamp":"2026-12-27T10:00:00Z","winlog":{"event_id":"4104","channel":"Microsoft-Windows-PowerShell/Operational","event_data":{"ScriptBlockText":"Get-Date"}}}`, event.Script, "Get-Date"},
		"nxlog":      {`{"EventID":5001,"Channel":"Microsoft-Windows-Windows Defender/Operational","EventTime":"2026-12-27T10:00:00Z"}`, event.Tamper, "real-time"},
		"cleared":    {`{"EventID":1102,"Channel":"Security","TimeCreated":"2026-12-27T10:00:00Z"}`, event.Tamper, "cleared"},
	} {
		e, err := Parse(c.line)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if e.Kind != event.KindHost || e.Activity.Type != c.kind || !strings.Contains(e.Activity.Command, c.holds) {
			t.Errorf("%s: got %+v", name, e.Activity)
		}
	}
	for name, line := range map[string]string{
		"turned on":  sysmon("13", `<Data Name='TargetObject'>HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware</Data><Data Name='Details'>DWORD (0x00000000)</Data>`),
		"other key":  sysmon("13", `<Data Name='TargetObject'>HKCU\Software\x</Data><Data Name='Details'>DWORD (0x00000001)</Data>`),
		"incoming":   sysmon("3", `<Data Name='Image'>a.exe</Data><Data Name='Initiated'>false</Data><Data Name='DestinationIp'>192.0.2.1</Data>`),
		"other code": sysmon("10", ``),
	} {
		if e, err := Parse(line); err == nil {
			t.Errorf("%s was kept: %+v", name, e.Activity)
		}
	}
}
