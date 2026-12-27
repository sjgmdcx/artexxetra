package detect

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// What an attacker does on a Windows machine, read from the commands that
// programs were started with, PowerShell script blocks, and changes to Defender
// and the event logs. Administrators do some of the same things, so each rule
// names what it saw and the person decides. The patterns match what is written
// plainly. A command built up from pieces gets past them.
const (
	endpointTampering = "endpoint-tampering"
	powershellAbuse   = "powershell-abuse"
	remoteCommand     = "remote-command"
)

// The services and programs that watch a Windows machine.
const guarded = `(windefend|sense|sysmon(64)?|eventlog|mpssvc|wscsvc|wdfilter|msmpeng|mssense)`

var (
	windowsTampering = regexp.MustCompile(`(?i)` + strings.Join([]string{
		`(set|add)-mppreference\b[^;\n|]*\s-(disable\w+[\s:]+(\$true|1)\b|exclusion(path|extension|process|ipaddress)\b|enablecontrolledfolderaccess\s+(disabled|0)\b|mapsreporting\s+(disabled|0)\b)`,
		`\bsc(\.exe)?"?\s+(\\\\\S+\s+)?(stop|delete)\s+"?` + guarded + `\b`,
		`\bsc(\.exe)?"?\s+(\\\\\S+\s+)?config\s+"?` + guarded + `\b.*start=\s*disabled`,
		`\bnet1?(\.exe)?"?\s+stop\s+"?` + guarded + `\b`,
		`\bstop-service\b[^;\n|]*\b` + guarded + `\b`,
		`\bset-service\b[^;\n|]*\b` + guarded + `\b[^;\n|]*\bdisabled\b`,
		`\btaskkill\b.*\b` + guarded + `(\.exe)?\b`,
		`\bfltmc(\.exe)?"?\s+(unload|detach)\s`,
		`\bwevtutil(\.exe)?"?\s+(cl|clear-log)\s`,
		`\bwevtutil(\.exe)?"?\s+(sl|set-log)\s.*/e:false`,
		`\bclear-eventlog\b`,
		`\bauditpol(\.exe)?"?\s.*(/clear\b|:disable\b)`,
		`\bnetsh(\.exe)?"?\s+(advfirewall\s+set\s+\S+\s+state\s+off|firewall\s+set\s+opmode\s+(mode=)?disable)`,
		`\bset-netfirewallprofile\b[^;\n|]*-enabled\s+(\$false|false|0)\b`,
		`\bmpcmdrun(\.exe)?"?\s.*-removedefinitions`,
		`\breg(\.exe)?"?\s+add\s.*(windows defender|microsoft antimalware).*(\\exclusions|/v\s+"?disable)`,
		`\bsysmon(64)?(\.exe)?"?\s+-u\b`,
		`\bdisable-windowsoptionalfeature\b.*windows-defender`,
		`\b(uninstall|remove)-windowsfeature\b.*defender`,
		`amsiutils|amsiinitfailed|amsiscanbuffer`,
	}, "|"))

	powershellTricks = regexp.MustCompile(`(?is)` + strings.Join([]string{
		`\b(iex|invoke-expression)\b.{0,500}(downloadstring|downloaddata|net\.webclient|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|frombase64string)`,
		`(downloadstring|downloaddata|net\.webclient|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|frombase64string).{0,500}\b(iex|invoke-expression)\b`,
		`reflection\.assembly\]::load\(.{0,200}frombase64string`,
		`invoke-(mimikatz|kerberoast|rubeus|bloodhound|shellcode|reflectivepeinjection|wmiexec|smbexec|dcsync)`,
		`powersploit|sharphound`,
		`\s[-/]e(nc|ncodedcommand)?\s+["']?[A-Za-z0-9+/=]{40,}`,
	}, "|"))

	// Output sent to the machine's own admin share is how common remote tools
	// read back what a command printed.
	remoteOutput = regexp.MustCompile(`(?i)\\\\127\.0\.0\.1\\(admin|c)\$\\__`)

	windowsSecrets = regexp.MustCompile(`(?i)comsvcs(\.dll)?["']?[,\s]+(#\+?24|minidump)|\bprocdump(64)?(\.exe)?\b.*\blsass|\breg(\.exe)?"?\s+save\s+"?hk(lm|ey_local_machine)\\(sam|security|system)\b|\b(vaultcmd|cmdkey)(\.exe)?"?\s+/list|\b(get-content|gc|cat|type|copy|copy-item)\b[^;\n|]*consolehost_history|\bntdsutil\b.*\bifm\b|\bsekurlsa::|\blsadump::|\bmimikatz\.exe\b`)
	windowsStartup = regexp.MustCompile(`(?i)\bschtasks(\.exe)?"?\s.*/create\b|\bregister-scheduledtask\b|\bnew-service\b|\bsc(\.exe)?"?\s+(\\\\\S+\s+)?create\s|\breg(\.exe)?"?\s+add\s.*\\currentversion\\(run|runonce)\b`)
	windowsLogin   = regexp.MustCompile(`(?i)\bnet1?(\.exe)?"?\s+user\s+[^/\n]+/add\b|\bnew-(local|ad)user\b`)
	windowsRoot    = regexp.MustCompile(`(?i)\bnet1?(\.exe)?"?\s+(localgroup|group)\s+"?(administrators|domain admins|enterprise admins)"?\s.*/add\b|\badd-(localgroup|adgroup)member\b[^;\n|]*(administrators|domain admins|enterprise admins)`)
	windowsTracks  = regexp.MustCompile(`(?i)\bvssadmin(\.exe)?"?\s+delete\s+shadows|\bwbadmin(\.exe)?"?\s+delete\s|\bfsutil(\.exe)?"?\s+usn\s+deletejournal|\b(remove-item|del|rm|clear-content)\b[^;\n|]*consolehost_history|\bwmic(\.exe)?"?\s+shadowcopy\s+delete`)

	powershells = []string{"powershell.exe", "pwsh.exe", "cmd.exe", "pwsh", "powershell"}
)

// brief is as much of a command as a finding shows.
func brief(s string) string { return cut(s, 0) }

// around shows the part of a long script that a pattern matched.
func around(s string, p *regexp.Regexp) string {
	at := p.FindStringIndex(s)
	if at == nil || at[0] < 100 {
		return cut(s, 0)
	}
	return "…" + cut(s, at[0]-100)
}

func cut(s string, from int) string {
	const most = 300
	for from < len(s) && !utf8.RuneStart(s[from]) {
		from++
	}
	s = s[from:]
	if len(s) <= most {
		return s
	}
	end := most
	for !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + "…"
}

func windowsRules() []Rule {
	rule := func(id, name, severity, technique, next string) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: severity, Technique: technique, Next: next,
			Match: Match{Log: string(event.KindHost)}, Per: "host", Count: "events", Window: 30, Threshold: 1}
	}
	return []Rule{
		rule(endpointTampering, "Protection or logging turned down", "high", "T1685",
			"Unless you made the change, turn it back on, cut the machine off and look at what ran next."),
		rule(powershellAbuse, "PowerShell fetching or hiding code", "high", "T1059.001",
			"Read what it ran. If it is not yours, cut the machine off and find what started it."),
		rule(remoteCommand, "Command run from another machine", "high", "T1047",
			"Find which account and machine sent it. If it was not an administrator, change that password."),
	}
}

func init() {
	on := func(id, counted string, match func(e store.HostEvent) (string, bool)) {
		hostRules[id] = hostRule{
			counted: counted,
			alone:   func(store.HostEvent) bool { return true },
			linked:  func(e store.HostEvent) bool { return servesWeb(e.Parent) || servesWeb(e.Program) },
			match: func(_ context.Context, _ *store.Store, r Rule, e store.HostEvent) (string, bool, error) {
				if r.allowed(e.Program, e.Command, e.Path, e.Parent) {
					return "", false, nil
				}
				did, ok := match(e)
				return did, ok, nil
			},
		}
		kinds[id] = kind{}
	}
	ran := func(e store.HostEvent, p *regexp.Regexp) (string, bool) {
		switch {
		case e.Type == event.Process && p.MatchString(e.Command):
			return e.Program + " was run: " + around(e.Command, p), true
		case e.Type == event.Script && p.MatchString(e.Command):
			return "PowerShell ran: " + around(e.Command, p), true
		}
		return "", false
	}
	on(endpointTampering, "changes to protection or logging", func(e store.HostEvent) (string, bool) {
		if e.Type == event.Tamper {
			return brief(e.Command), true
		}
		return ran(e, windowsTampering)
	})
	on(powershellAbuse, "suspect PowerShell commands", func(e store.HostEvent) (string, bool) {
		if e.Type == event.Process && !slices.Contains(powershells, programName(e.Program)) {
			return "", false
		}
		return ran(e, powershellTricks)
	})
	on(remoteCommand, "commands sent from elsewhere", func(e store.HostEvent) (string, bool) {
		return ran(e, remoteOutput)
	})
}
