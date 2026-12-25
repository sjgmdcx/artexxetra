package detect

import (
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Some operators leave the default names of their ARTEX build in place. These
// are the names reported from intrusions and modified builds, or found in
// ARTEX's own source, listed with their sources in defensive/intel/actor-features.md. A match is a strong lead. No
// match means nothing, because every one is easy to change, so these rules sit
// beside the behaviour rules and never replace them.
//
// The reports also name a request header, X-ARTX-KEY. Access logs don't record
// it, so it is not looked for.
const (
	markAgent   = "mark-user-agent"
	markFile    = "mark-file"
	markAccount = "mark-account"
)

var (
	// Each is matched anywhere in the User-Agent, whatever its case.
	markAgents = []string{"artex-enrich/", "antifox-enrich/", "antifox-selfupdate", "scopeweaver",
		"artex-auth-pentest", "(spa-api-recon)", "(artex-recon)",
		// ARTEX main checks a banned site again with this one.
		"artex-health-check"}
	// Names of files on a web server, matched against a whole part of the path.
	markFiles = []string{"artex-probe-*", "pwn*.aspx", "artx_s5.php", "cl1217.jsp", "f1219a.jsp", "z1219.jsp"}
)

func markRules() []Rule {
	rule := func(id, name, severity, technique, log, next string) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: severity, Technique: technique, Next: next,
			Match: Match{Log: log}, Per: "source", Count: "events", Window: 3600, Threshold: 1}
	}
	return []Rule{
		rule(markAgent, "Tool name reported from ARTEX attacks", "medium", "T1595", string(event.KindWeb),
			"Unless it is your own test, block the source and see what else it asked for."),
		rule(markFile, "File name reported from ARTEX attacks", "high", "T1505.003", string(event.KindWeb),
			"Look for that file on the server. If it answered, treat the machine as taken."),
		rule(markAccount, "Account name reported from ARTEX attacks", "high", "T1078", string(event.KindApp),
			"Check whether this account exists and who made it. Remove it if you did not."),
	}
}

func (r Rule) isMark() bool {
	return r.Kind == markAgent || r.Kind == markFile || r.Kind == markAccount
}

// marked returns the known mark an event carries, in words.
func (r Rule) marked(e store.Record) (string, bool) {
	if r.leftOut(e.Source) {
		return "", false
	}
	switch r.Kind {
	case markAgent:
		agent := strings.ToLower(e.UserAgent)
		for _, mark := range markAgents {
			if strings.Contains(agent, mark) {
				return "User-Agent holding " + mark, true
			}
		}
	case markFile:
		decoded, err := url.PathUnescape(e.Path)
		if err != nil {
			decoded = e.Path
		}
		for part := range strings.SplitSeq(strings.ToLower(strings.ReplaceAll(decoded, `\`, "/")), "/") {
			part, _, _ = strings.Cut(part, ";") // a Java path parameter
			if slices.ContainsFunc(markFiles, func(mark string) bool { ok, _ := path.Match(mark, part); return ok }) {
				return "file " + part, true
			}
		}
	case markAccount:
		if user := strings.ToLower(e.User); strings.Contains(user, "artexprobe") || strings.HasPrefix(user, "qa_probe_") {
			return "account " + e.User, true
		}
	}
	return "", false
}

func markEpisodes(r Rule, events []store.Record) ([]episode, int) {
	episodes, peak := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(_ int, e store.Record) []any {
		if mark, ok := r.marked(e); ok {
			return []any{mark}
		}
		return nil
	})
	for i := range episodes {
		found := &episodes[i]
		add := func(into *[]string, text string) {
			if len(*into) < maxSamples && !slices.Contains(*into, text) {
				*into = append(*into, text)
			}
		}
		for _, e := range found.events {
			mark, ok := r.marked(e)
			if !ok {
				continue
			}
			add(&found.examples, mark)
			switch {
			case r.Kind == markFile && e.Status >= 200 && e.Status < 300:
				add(&found.found, e.Path)
			case r.Kind == markAccount && success(e):
				add(&found.found, e.User)
			}
		}
	}
	return episodes, peak
}

func init() {
	for id, foundAs := range map[string]string{markAgent: "", markFile: "Answered, so the file may be there", markAccount: "Succeeded"} {
		kinds[id] = kind{
			episodes: markEpisodes, counted: "known names", foundAs: foundAs,
			relevantTo: func(r Rule, e store.Record) bool { _, ok := r.marked(e); return ok },
		}
	}
}
