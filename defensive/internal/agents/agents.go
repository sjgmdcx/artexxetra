// Package agents finds AI attack tools running on a machine: ARTEX, HexStrike
// and Decepticon. Found on a machine that should not have them, they are an
// intruder's foothold, or a command runner that others may reach.
//
// Every mark here is a default that anyone can change. A find is a lead to
// check, and finding nothing does not show there is nothing.
package agents

import (
	"path"
	"regexp"
	"strings"
)

// How sure a find is.
const (
	High   = "high"   // the program or its own file names it
	Medium = "medium" // a name or setting it uses, that other things could
	Low    = "low"    // a port it uses by default, and so do other things
)

var (
	containers = []string{"docker", "podman", "nerdctl"}
	// Images reported in November 2026 to hold a back door that the public source does not.
	backdoored = regexp.MustCompile(`(^|[\s"'/])(tomicdd|congdonglinux)/artex($|[\s"':@])`)
	artexImage = regexp.MustCompile(`(^|[\s"'/])artex($|[\s"':@])`)
	imageUse   = regexp.MustCompile(`(^|\s)(run|pull|create)($|\s)`)
	// An interpreter given one of HexStrike's two programs.
	hexstrike = regexp.MustCompile(`(^|[\s"'/])hexstrike_(server|mcp)\.py($|[\s"'])`)
)

// Recognise names the attack tool a program start is, if any. The program is its
// path and command is its arguments, the first being its name.
func Recognise(program, command string) (what, sure string, ok bool) {
	name := strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(program, `\`, "/"))), ".exe")
	switch {
	case name == "artex":
		return "ARTEX", High, true
	case name == "decepticon":
		return "Decepticon", Medium, true
	case (strings.HasPrefix(name, "python") || strings.HasPrefix(name, "hexstrike_")) && hexstrike.MatchString(command):
		return "HexStrike", High, true
	}
	for _, c := range containers {
		if name != c || !imageUse.MatchString(command) {
			continue
		}
		if backdoored.MatchString(command) {
			return "an ARTEX image reported to hold a back door", High, true
		}
		// "docker run --name artex nginx" is not ARTEX, so look past the option's value.
		if artexImage.MatchString(strings.ReplaceAll(command, "--name artex", "")) {
			return "ARTEX in a container", Medium, true
		}
	}
	return "", "", false
}
