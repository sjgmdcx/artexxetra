// Package devicelog reads the ADB commands that clients sent to Android devices,
// one JSON object per line. Each line says when, from which client address, to
// which device serial and which ADB service was asked for. The device does not
// write these lines, so what the device did is not known from them.
package devicelog

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/mask"
)

// What a command asked the device to do, as the rules sort it.
const (
	Input    = "input"    // drove the screen: a tap, swipe, text or key
	Screen   = "screen"   // read the screen: screencap, screenrecord or a UI dump
	Root     = "root"     // gained root, remounted the system or switched SELinux off
	Personal = "personal" // read or changed messages or contacts
	Install  = "install"  // installed an app
	Setting  = "setting"  // changed a setting that guards the phone
	Network  = "network"  // moved ADB onto the network or opened a tunnel
	Sync     = "sync"     // pushed or pulled files. File names are not kept
	Shell    = "shell"    // any other shell command
	Other    = "other"    // any other device service, such as reboot
)

const (
	maxCommand = 200
	maxSerial  = 128
)

// guarded are the settings that an attacker turns on to run apps, or off to
// hide what it does. Other settings are ordinary tuning.
var guarded = map[string]bool{
	"enabled_accessibility_services": true, "accessibility_enabled": true,
	"install_non_market_apps": true, "adb_enabled": true,
	"verifier_verify_adb_installs": true, "package_verifier_enable": true,
}

// personal are the URIs and services that hold messages, calls and contacts.
var personal = []string{"content://sms", "content://mms", "content://call_log", "content://contacts",
	"content://com.android.contacts", "isms"}

type line struct {
	Time    string `json:"time"`
	Source  string `json:"source"`
	Serial  string `json:"serial"`
	Service string `json:"service"`
}

// Parse reads one line. Lines that ask the ADB server about itself, rather than
// a device, are left out. The caller sets the event's Host to the name of the
// device, and the serial is kept in the command's details.
//
// Text typed with input is not kept, only the kind of input. Errors never quote
// the line.
func Parse(text string) (event.Event, error) {
	var l line
	if err := json.Unmarshal([]byte(text), &l); err != nil {
		return event.Event{}, errors.New("not a JSON object with time, source, serial and service")
	}
	at, err := time.Parse(time.RFC3339, l.Time)
	if err != nil || !strings.HasSuffix(l.Time, "Z") {
		return event.Event{}, errors.New("time must be RFC 3339 in UTC, ending in Z")
	}
	if !validSerial(l.Serial) {
		return event.Event{}, errors.New("serial must be the device's ADB serial, such as emulator-5554")
	}
	if strings.HasPrefix(l.Service, "host:") {
		return event.Event{}, event.LeftOut("asked the ADB server, not a device")
	}
	if l.Service == "" {
		return event.Event{}, errors.New("service must name the ADB service that was asked for")
	}
	action, command := classify(l.Service)
	e := event.Event{Time: at.UTC(), Kind: event.KindDevice, Device: &event.Device{
		Action: action, Serial: l.Serial, Command: short(mask.Text(command), maxCommand),
	}}
	// A device on USB has no address, so the event has no source.
	if a, err := netip.ParseAddr(l.Source); err == nil {
		e.Source = a.Unmap().WithZone("")
	}
	return e, nil
}

// classify sorts one ADB service and returns the command text to keep.
func classify(service string) (action, command string) {
	head, body, _ := strings.Cut(service, ":")
	switch {
	case head == "shell" || head == "exec" || strings.HasPrefix(head, "shell,"):
		return shell(body)
	case head == "abb_exec" || head == "abb":
		if strings.HasPrefix(body, "package:") && strings.Contains(body, "install") {
			return Install, service
		}
		return Other, service
	case head == "root" || head == "unroot" || head == "remount":
		return Root, service
	case head == "tcp" || head == "tcpip" || head == "reverse":
		return Network, service
	case head == "sync":
		return Sync, ""
	}
	return Other, service
}

// shell sorts a shell command by the program it runs.
func shell(body string) (action, command string) {
	words := strings.Fields(body)
	if len(words) == 0 {
		return Shell, ""
	}
	program, args := words[0], words[1:]
	first := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	switch program {
	case "input":
		// Keep the kind of input, not what was typed.
		return Input, "input " + first(0)
	case "screencap", "screenrecord", "uiautomator":
		return Screen, body
	case "su", "setenforce":
		if program == "su" || first(0) == "0" {
			return Root, body
		}
	case "pm":
		if strings.HasPrefix(first(0), "install") {
			return Install, body
		}
	case "cmd":
		if slices.Contains(args, "package") && slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "install") }) {
			return Install, body
		}
	case "content", "service":
		for _, uri := range personal {
			if strings.Contains(body, uri) {
				return Personal, body
			}
		}
	case "settings":
		if (first(0) == "put" || first(0) == "delete") && guarded[first(2)] {
			return Setting, body
		}
	}
	return Shell, body
}

// validSerial accepts what ADB prints as a serial: letters, digits and . _ - :
func validSerial(serial string) bool {
	if serial == "" || len(serial) > maxSerial {
		return false
	}
	for i := 0; i < len(serial); i++ {
		c := serial[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-', c == ':':
		default:
			return false
		}
	}
	return true
}

func short(s string, most int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) <= most {
		return s
	}
	for !utf8.RuneStart(s[most]) {
		most--
	}
	return s[:most]
}
