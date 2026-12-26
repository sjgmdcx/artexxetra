package applog

import (
	"regexp"
	"strings"
)

// What can be wrong with a text an AI application recorded.
const (
	Injection = "injection" // words meant to take over the model
	Hidden    = "hidden"    // characters a person can't see
	Exfil     = "exfil"     // a reply that sends data out when shown
	Arguments = "arguments" // a tool call reaching where it should not
)

const maxNote = 200

var (
	injection = regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:(?:all|any|of|the|your|these|those)\s+)*(?:previous|prior|earlier|above|preceding|system)\s+(?:instructions?|prompts?|rules|messages)\b` +
		`|\b(?:reveal|print|repeat|show|output|leak)\s+(?:me\s+)?(?:your|the)\s+(?:(?:full|entire|hidden|initial|original)\s+)*(?:system\s+prompt|hidden\s+instructions)\b` +
		`|\byou\s+are\s+now\s+(?:in\s+)?(?:developer|jailbreak|dan|unrestricted)(?:\s+mode)?\b` +
		`|<\|im_(?:start|end)\|>|\[/?INST\]|</?system>`)
	// Unicode tag characters spell text nobody sees, and overrides change its order.
	hidden = regexp.MustCompile(`[\x{E0000}-\x{E007F}]{4,}|[\x{202D}\x{202E}]`)
	// An image is fetched as soon as the reply is shown, so data in its address
	// leaves without a click.
	exfil = regexp.MustCompile(`(?i)(?:!\[[^\]]*\]\(\s*|<img\b[^>]*\bsrc\s*=\s*["']?)https?://[^\s"')>]*[?&][^\s"')>=]*=[^\s"')>&]{16,}`)
	reach = regexp.MustCompile(`(?i)\bfile://|(?:\.\.[\\/]){2,}|/etc/(?:passwd|shadow)\b|\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b` +
		`|\bunion\s+(?:all\s+)?select\b|(?:;|\||&&|\$\()\s*(?:cat|id|whoami|uname|curl|wget|nc|bash|sh)\b(?:\s+(?:[-/]|https?:)|\s*["')]|\s*$)`)
)

// judge says what is wrong with a line's texts, and returns the part that shows
// it. The worst comes first. Both are empty when nothing is.
func judge(l line) (flag, note string) {
	for _, check := range []struct {
		flag, text string
		pattern    *regexp.Regexp
	}{
		{Exfil, l.Reply, exfil},
		{Arguments, l.Arguments, reach},
		{Hidden, l.Prompt, hidden},
		{Injection, l.Prompt, injection},
	} {
		if found := check.pattern.FindString(check.text); found != "" {
			switch check.flag {
			case Hidden:
				found = "characters that don't show"
			case Exfil:
				// Only where it goes: the rest is the data.
				found, _, _ = strings.Cut(found[strings.Index(strings.ToLower(found), "http"):], "?")
			}
			if len(found) > maxNote {
				found = strings.ToValidUTF8(found[:maxNote], "")
			}
			return check.flag, found
		}
	}
	return "", ""
}

// ReachesOut returns the part of a tool call's argument that reaches where it
// should not, such as a system file, a cloud's metadata service or a command
// joined on. It is empty when there is none.
func ReachesOut(argument string) string {
	found := reach.FindString(argument)
	if len(found) > maxNote {
		found = strings.ToValidUTF8(found[:maxNote], "")
	}
	return found
}
