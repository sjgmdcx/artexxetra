package detect

import (
	"context"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// What an attacker does once inside a Linux machine: reads passwords and keys,
// sets up a way back in, takes root and removes the evidence. The rules read the
// commands that programs were started with, and writes to the few files the
// collector watches. Administrators do some of the same things, so each names
// what it saw and the person decides.
//
// A command a shell runs by itself, such as "history -c" typed at a prompt,
// starts no program and is not seen. The lists come from reasoning about Linux,
// and have not been tried in a lab run.
const (
	secretRead  = "secret-read"
	newStartup  = "new-startup"
	newLogin    = "new-login"
	gainedRoot  = "gained-root"
	coverTracks = "cover-tracks"
)

var (
	secretPaths = regexp.MustCompile(`/etc/g?shadow-?($|[\s"'])|(^|[\s"'/=@])id_(rsa|ed25519|ecdsa|dsa)($|[\s"'])|\.aws/credentials|\.kube/config|/etc/kubernetes/admin\.conf|\.docker/config\.json|\.git-credentials|\.netrc($|[\s"'])|/proc/[0-9]+/(mem|environ)($|[\s"'])`)
	readers     = []string{"cat", "tac", "less", "more", "head", "tail", "grep", "egrep", "awk", "gawk", "mawk", "sed", "cut", "cp", "scp", "rsync", "tar", "zip", "gzip", "base64", "base32", "xxd", "od", "hexdump", "strings", "dd", "curl", "wget", "nc", "ncat", "socat", "busybox"}
	// Programs whose only use is taking or cracking passwords.
	passwordTools = []string{"unshadow", "mimipenguin", "mimipenguin.sh", "lazagne", "lazagne.py", "gcore", "john", "hashcat"}
	// The key a copy tool signs in with is not what it copies.
	identity = regexp.MustCompile(`(^|\s|")-i\s*[^\s"]+`)

	packageManagers = []string{"msiexec.exe", "trustedinstaller.exe", "apt", "apt-get", "dpkg", "apk", "rpm", "dnf", "dnf5", "yum", "zypper", "unattended-upgrade", "snapd"}

	startupFiles = regexp.MustCompile(`^(/etc/(crontab|rc\.local|profile|ld\.so\.preload)$|/etc/(cron\.[a-z]+|cron\.d|systemd/system|init\.d|local\.d|profile\.d)/|/var/spool/cron/|/usr/local/lib/systemd/|(/home/[^/]+|/root)/\.config/systemd/)|(?i)\\currentversion\\(run|runonce)\\|\\start menu\\programs\\startup\\`)
	loginFiles   = regexp.MustCompile(`^(/etc/passwd|/etc/ssh/sshd_config|/etc/ssh/sshd_config\.d/.+|.*/\.ssh/authorized_keys2?)$`)
	rootFiles    = regexp.MustCompile(`^/etc/sudoers($|\.d/)`)

	setuidMode    = regexp.MustCompile(`(^|\s)([ugoa]*\+[rwxXt]*s[rwxXst]*|[4-7][0-7]{3})(\s|$)`)
	powerfulCaps  = regexp.MustCompile(`cap_(setuid|setgid|sys_admin|dac_override|dac_read_search|sys_ptrace|sys_module)`)
	powerfulGroup = regexp.MustCompile(`(^|[\s,])(sudo|wheel|docker|root|disk|shadow)($|[\s,])`)

	// Text that hides what was done, wherever in a command it is.
	hiding = regexp.MustCompile(`\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTFILE=/dev/null\b|\bHISTSIZE=0\b|\bln\s+-[a-z]*s[a-z]*\s+/dev/null\s+\S*_history\b|(^|[^>])>\s*/var/log/(auth\.log|secure|syslog|messages|wtmp|btmp|lastlog|audit/)`)
	// Files that hold what happened.
	evidence = regexp.MustCompile(`(^|[\s"'])(/var/log($|[\s"'/])|\S*\.(bash|zsh|sh)_history($|[\s"']))`)
	watchers = regexp.MustCompile(`\b(auditd|rsyslog|syslog-ng|syslog|systemd-journald|artexxetra-collect|artexxetra|fail2ban|apparmor)(\.service|\.socket)?($|[\s"'])`)
)

// isShellText reports whether a program is a shell given its commands as text.
func isShellText(name, command string) bool {
	return slices.Contains(shells, name) && strings.Contains(command, " -c ")
}

func readsSecret(name, command string) bool {
	if slices.Contains(passwordTools, name) {
		return true
	}
	if !slices.Contains(readers, name) {
		return false
	}
	if name == "scp" || name == "rsync" {
		command = identity.ReplaceAllString(command, " ")
	}
	return secretPaths.MatchString(command)
}

func setsStartup(name, command string) bool {
	words := strings.Fields(command)
	has := func(w ...string) bool {
		return slices.ContainsFunc(words, func(x string) bool { return slices.Contains(w, x) })
	}
	switch name {
	case "crontab":
		return len(words) > 1 && !has("-l", "-r")
	case "systemctl":
		return has("enable", "link")
	case "rc-update":
		return has("add")
	case "at":
		return len(words) > 1 && !has("-l", "-c")
	}
	return false
}

func makesLogin(name string) bool {
	return name == "useradd" || name == "adduser" || name == "chpasswd" || name == "newusers"
}

func givesRoot(name, command string) bool {
	switch name {
	case "chmod":
		return setuidMode.MatchString(command)
	case "setcap":
		return powerfulCaps.MatchString(command)
	case "usermod", "gpasswd", "adduser", "addgroup":
		_, args, _ := strings.Cut(command, " ")
		// usermod -L and -U lock and unlock, and name no group.
		return powerfulGroup.MatchString(args) && (name != "usermod" || strings.Contains(args, "-G") || strings.Contains(args, "-aG") || strings.Contains(args, "--groups"))
	}
	return false
}

func covers(name, command string) bool {
	if isShellText(name, command) && hiding.MatchString(command) {
		return true
	}
	words := strings.Fields(command)
	has := func(w ...string) bool {
		return slices.ContainsFunc(words, func(x string) bool { return slices.Contains(w, x) })
	}
	switch name {
	case "rm", "shred", "truncate":
		return evidence.MatchString(command)
	case "ln":
		return hiding.MatchString(command)
	case "journalctl":
		return slices.ContainsFunc(words, func(w string) bool { return strings.HasPrefix(w, "--vacuum") })
	case "systemctl":
		return has("stop", "disable", "mask", "kill") && watchers.MatchString(command)
	case "rc-service", "service":
		return has("stop") && watchers.MatchString(command)
	case "rc-update":
		return has("del", "delete") && watchers.MatchString(command)
	case "auditctl":
		return has("-D") || strings.Contains(command, "-e 0")
	case "setenforce":
		return has("0", "Permissive", "permissive")
	}
	return false
}

func intrusionRules() []Rule {
	rule := func(id, name, severity, technique, next string) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: severity, Technique: technique, Next: next,
			Match: Match{Log: string(event.KindHost)}, Per: "host", Count: "events", Window: 30, Threshold: 1}
	}
	return []Rule{
		rule(secretRead, "Password or key file read", "high", "T1003",
			"If nobody you know did this, change every password and key in that file, starting with root."),
		rule(newStartup, "Something set to run again later", "medium", "T1053",
			"Read the job or service. If you did not add it, remove it and find what else that account did."),
		rule(newLogin, "New way to sign in to a machine", "high", "T1098",
			"Check who added the account or key. Remove it if you did not."),
		rule(gainedRoot, "New way to become root or administrator", "high", "T1548",
			"Undo it unless you made it, and treat the machine as taken."),
		rule(coverTracks, "Logs or security tools wiped or stopped", "high", "T1070",
			"Treat the machine as taken. Keep the copies of its logs held here."),
	}
}

func init() {
	on := func(id, counted string, files *regexp.Regexp, command func(name, command string) bool, windows *regexp.Regexp, packagesMay bool) {
		hostRules[id] = hostRule{
			counted: counted,
			alone:   func(store.HostEvent) bool { return true },
			// Only what a web server or its runtime did can follow from a web request.
			linked: func(e store.HostEvent) bool { return servesWeb(e.Parent) || servesWeb(e.Program) },
			match: func(_ context.Context, _ *store.Store, r Rule, e store.HostEvent) (string, bool, error) {
				name := programName(e.Program)
				if packagesMay && slices.Contains(packageManagers, name) || r.allowed(e.Program, e.Command, e.Path) {
					return "", false, nil
				}
				switch {
				case e.Type == event.File && files != nil && files.MatchString(path.Clean(e.Path)):
					return e.Program + " changed " + e.Path, true, nil
				case e.Type == event.Process && (command != nil && command(name, e.Command) || windows.MatchString(e.Command)):
					return e.Program + " was run: " + brief(e.Command), true, nil
				case e.Type == event.Script && windows.MatchString(e.Command):
					return "PowerShell ran: " + around(e.Command, windows), true, nil
				}
				return "", false, nil
			},
		}
		kinds[id] = kind{}
	}
	on(secretRead, "reads of passwords or keys", nil, readsSecret, windowsSecrets, false)
	on(newStartup, "new jobs or services", startupFiles, setsStartup, windowsStartup, true)
	on(newLogin, "new accounts or keys", loginFiles, func(name, _ string) bool { return makesLogin(name) }, windowsLogin, true)
	on(gainedRoot, "new ways to root", rootFiles, givesRoot, windowsRoot, true)
	on(coverTracks, "logs or tools wiped or stopped", nil, covers, windowsTracks, false)
}
