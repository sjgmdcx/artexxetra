package detect

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A decoy is a file, account or record that no real user has a reason to touch.
// You put it in place on your own systems, so it answers with the same headers
// and errors as everything around it, and the rule is only told its name. One
// use of it is enough.
//
// Crawlers and backups that do reach decoys are left out by address or account,
// never by User-Agent, which anyone can copy.
const (
	decoyFile    = "decoy-file"
	decoyAccount = "decoy-account"
	decoyRecord  = "decoy-record"
	decoyKey     = "decoy-key"
	decoyTool    = "decoy-tool"
)

func decoyRules() []Rule {
	rule := func(id, name, severity, technique, log, next string) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: severity, Technique: technique, Next: next,
			Match: Match{Log: log}, Per: "source", Count: "events", Window: 3600, Threshold: 1}
	}
	return []Rule{
		rule(decoyFile, "Decoy file requested", "medium", "T1595.003", string(event.KindWeb),
			"Nothing real is there, so treat the source as hostile. See what else it asked for."),
		rule(decoyAccount, "Decoy password used", "critical", "T1552.001", string(event.KindApp),
			"Someone read the file that holds the decoy password. Find out how, and change every real secret stored near it."),
		rule(decoyRecord, "Decoy record opened", "high", "T1213", string(event.KindApp),
			"Check how this account came to know the record, and what else it opened."),
		rule(decoyKey, "Decoy key used", "critical", "T1552.001", string(event.KindCloud),
			"Someone used a key you planted. Deactivate it, then find out where the key was read and what the caller did with the account."),
		{ID: decoyTool, Name: "Decoy tool called", Kind: decoyTool, Enabled: true, Severity: "high", Technique: "T1595.003", Next: "Nothing real offers this tool, so the caller was listing or guessing tools. See what else it asked for, and which client it used.",
			Match: Match{Log: string(event.KindApp), Action: "tool"}, Per: "source", Count: "events", Window: 3600, Threshold: 1},
	}
}

// isDecoy reports whether a rule judges by the names of the person's decoys.
func (r Rule) isDecoy() bool {
	return r.Kind == decoyFile || r.Kind == decoyAccount || r.Kind == decoyRecord || r.Kind == decoyKey || r.Kind == decoyTool
}

// touched returns the decoy an event used, if any.
func (r Rule) touched(e store.Record) (string, bool) {
	var used string
	switch r.Kind {
	case decoyFile:
		used = e.Path
	case decoyAccount:
		used = e.User
	case decoyRecord:
		used = e.Object
	case decoyKey:
		used = e.KeyID
	case decoyTool:
		if e.Action == "tool" {
			used = e.Path
		}
	}
	if used == "" || r.leftOut(e.Source) {
		return "", false
	}
	found := slices.ContainsFunc(r.Decoys, func(decoy string) bool {
		if r.Kind == decoyAccount {
			return strings.EqualFold(decoy, used)
		}
		return decoy == used
	})
	return used, found
}

// leftOut reports whether an address is one the person said may touch decoys.
func (r Rule) leftOut(source netip.Addr) bool {
	return slices.ContainsFunc(r.Exempt, func(entry string) bool {
		if a, err := netip.ParseAddr(entry); err == nil {
			return a.Unmap() == source
		}
		p, err := netip.ParsePrefix(entry)
		return err == nil && p.Contains(source)
	})
}

func decoyEpisodes(r Rule, events []store.Record) ([]episode, int) {
	episodes, peak := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(_ int, e store.Record) []any {
		if used, ok := r.touched(e); ok {
			return []any{used}
		}
		return nil
	})
	for i := range episodes {
		found := &episodes[i]
		var used []string
		for _, e := range found.events {
			if name, ok := r.touched(e); ok && len(used) < maxSamples && !slices.Contains(used, name) {
				used = append(used, name)
			}
		}
		found.examples = used
		// A decoy password should open nothing. If it did, say so.
		if r.Kind == decoyAccount && slices.ContainsFunc(found.events, success) {
			found.found = used
		}
	}
	return episodes, peak
}

func init() {
	for id, counted := range map[string]string{decoyFile: "decoy files", decoyAccount: "decoy accounts", decoyRecord: "decoy records", decoyKey: "decoy keys", decoyTool: "decoy tools"} {
		kinds[id] = kind{
			episodes: decoyEpisodes, counted: counted,
			relevantTo: func(r Rule, e store.Record) bool { _, ok := r.touched(e); return ok },
		}
	}
	found := kinds[decoyAccount]
	found.foundAs = "Signed in, so it is not a decoy"
	kinds[decoyAccount] = found
}
