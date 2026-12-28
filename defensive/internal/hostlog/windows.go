package hostlog

import (
	"cmp"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// Windows events are read in two forms, one to a line: the XML that Windows
// writes, with any line breaks in it written as &#10;, and the JSON of
// Winlogbeat or NXLog. Events from Sysmon, PowerShell, Microsoft Defender and
// the Security and System logs are used.

// maxScript is how much of a command or script is kept.
const maxScript = 8000

type windows struct {
	id, channel, provider, when string
	data                        map[string]string
}

type windowsXML struct {
	XMLName xml.Name `xml:"Event"`
	System  struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID string `xml:"EventID"`
		Created struct {
			Time string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		Channel string `xml:"Channel"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

type windowsJSON struct {
	// Winlogbeat.
	Timestamp string `json:"@timestamp"`
	Winlog    *struct {
		ID       any            `json:"event_id"`
		Channel  string         `json:"channel"`
		Provider string         `json:"provider_name"`
		Data     map[string]any `json:"event_data"`
	} `json:"winlog"`
}

// windowsEvent reads a line as a Windows event, and reports whether it is one.
func windowsEvent(text string) (windows, bool) {
	text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	var w windows
	if strings.HasPrefix(text, "<Event") {
		var x windowsXML
		if xml.Unmarshal([]byte(text), &x) != nil {
			return w, false
		}
		w = windows{x.System.EventID, x.System.Channel, x.System.Provider.Name, x.System.Created.Time, map[string]string{}}
		for _, d := range x.Data {
			w.data[d.Name] = d.Value
		}
		return w, true
	}
	if !strings.Contains(text, `"winlog"`) && !strings.Contains(text, `"EventID"`) {
		return w, false
	}
	var j windowsJSON
	if json.Unmarshal([]byte(text), &j) != nil {
		return w, false
	}
	fields := map[string]any{}
	if j.Winlog != nil {
		w = windows{words(j.Winlog.ID), j.Winlog.Channel, j.Winlog.Provider, j.Timestamp, nil}
		fields = j.Winlog.Data
	} else {
		// NXLog puts every field at the top.
		if json.Unmarshal([]byte(text), &fields) != nil || fields["EventID"] == nil {
			return w, false
		}
		w = windows{words(fields["EventID"]), words(fields["Channel"]), words(fields["SourceName"]),
			cmp.Or(words(fields["TimeCreated"]), words(fields["EventTime"])), nil}
	}
	w.data = map[string]string{}
	for k, v := range fields {
		w.data[k] = words(v)
	}
	return w, true
}

// words is a number or a string, as shippers differ.
func words(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

var notUsed = event.LeftOut("left out: not a Windows event the rules use")

// Services whose stopping leaves a machine unwatched.
var guards = regexp.MustCompile(`(?i)^(windefend|windows ?defender.*|microsoft defender.*|sense|sysmon(64)?|eventlog|windows event log|mpssvc|wscsvc|wdfilter|wdnissvc)$`)

// Registry values that turn protection or logging off, or leave things out of
// scanning.
var (
	excluded  = regexp.MustCompile(`(?i)\\(windows defender|microsoft antimalware)\\(.*\\)?exclusions\\`)
	disabling = regexp.MustCompile(`(?i)\\(windows defender|microsoft antimalware)\\(.*\\)?(disable[a-z]+|spynetreporting|submitsamplesconsent)$|\\(enablescriptblocklogging|enablemodulelogging|enabletranscripting|enablefirewall|tamperprotection)$`)
	starting  = regexp.MustCompile(`(?i)\\services\\(windefend|sense|sysmon(64)?|eventlog|mpssvc|wscsvc|wdfilter)\\start$`)
	autorun   = regexp.MustCompile(`(?i)\\currentversion\\(run|runonce)\\`)
)

// number reads a registry value as Sysmon writes it, such as DWORD (0x00000001).
func number(details string) (int64, bool) {
	_, hex, ok := strings.Cut(details, "(0x")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSuffix(hex, ")"), 16, 64)
	return n, err == nil
}

// registry says in words what a change to the registry turned off.
func registry(target, details string) string {
	n, isNumber := number(details)
	name := strings.ToLower(target[strings.LastIndex(target, `\`)+1:])
	switch {
	case excluded.MatchString(target):
		return "something was left out of Defender's scanning: " + target
	case starting.MatchString(target) && isNumber && n == 4:
		return "a protective service was set never to start: " + target
	case disabling.MatchString(target) && isNumber:
		// "Disable..." is on at 1. "Enable..." and the rest are off at 0.
		if strings.HasPrefix(name, "disable") == (n != 0) || name == "submitsamplesconsent" && n == 2 {
			return "protection or logging was turned off: " + target + " = " + details
		}
	}
	return ""
}

var encoded = regexp.MustCompile(`(?i)\s[-/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedc|ncodedco|ncodedcom|ncodedcomm|ncodedcomma|ncodedcomman|ncodedcommand)?\s+["']?([A-Za-z0-9+/=]{16,})`)

// decoded adds what a PowerShell command given in base64 says, before anything
// that looks like a secret is masked.
func decoded(command string) string {
	found := encoded.FindStringSubmatch(command)
	if found == nil {
		return command
	}
	raw, err := base64.StdEncoding.DecodeString(found[2])
	if err != nil || len(raw)%2 != 0 {
		return command
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	return command + " [decoded: " + string(utf16.Decode(units)) + "]"
}

func (w windows) event() (event.Event, error) {
	at, err := time.Parse(time.RFC3339, w.when)
	if err != nil {
		return event.Event{}, errors.New("the time must look like 2026-12-24T19:13:12Z")
	}
	d := w.data
	a := &event.Activity{Program: "Windows"}
	account := cmp.Or(d["User"], d["SubjectUserName"])
	command := func(text string) string { return keep(decoded(text), maxScript) }
	tamper := func(what string) {
		a.Type, a.Command, a.Program = event.Tamper, clean(what), cmp.Or(a.Program, "Windows")
	}
	channel := strings.ToLower(cmp.Or(w.channel, w.provider))
	switch {
	case strings.Contains(channel, "sysmon"):
		a.Program = clean(d["Image"])
		switch w.id {
		case "1":
			a.Type, a.Parent, a.Command = event.Process, clean(d["ParentImage"]), command(d["CommandLine"])
			a.Original, a.ParentCommand = clean(d["OriginalFileName"]), command(d["ParentCommandLine"])
		case "3":
			to, err := netip.ParseAddr(d["DestinationIp"])
			if d["Initiated"] == "false" || err != nil {
				return event.Event{}, notUsed
			}
			port, _ := strconv.Atoi(d["DestinationPort"])
			a.Type, a.Address, a.Port, a.Name = event.Connect, to.Unmap().WithZone("").String(), port, domain(d["DestinationHostname"])
		case "4":
			if !strings.EqualFold(d["State"], "Stopped") {
				return event.Event{}, notUsed
			}
			a.Program = "Sysmon"
			tamper("Sysmon was stopped")
		case "11":
			a.Type, a.Path = event.File, clean(d["TargetFilename"])
		case "13":
			if what := registry(d["TargetObject"], d["Details"]); what != "" {
				tamper(what)
			} else if autorun.MatchString(d["TargetObject"]) {
				a.Type, a.Path = event.File, clean(d["TargetObject"])
			} else {
				return event.Event{}, notUsed
			}
		case "22":
			if a.Type, a.Name = event.DNS, domain(d["QueryName"]); a.Name == "" {
				return event.Event{}, notUsed
			}
		default:
			return event.Event{}, notUsed
		}
	case strings.Contains(channel, "powershell"):
		if w.id != "4104" || d["ScriptBlockText"] == "" {
			return event.Event{}, notUsed
		}
		a.Type, a.Program, a.Command = event.Script, "powershell.exe", command(d["ScriptBlockText"])
		a.Path = clean(d["Path"])
	case strings.Contains(channel, "defender"):
		a.Program = "Microsoft Defender"
		switch w.id {
		case "5001":
			tamper("Defender real-time protection was turned off")
		case "5010", "5012":
			tamper("Defender scanning was turned off")
		case "5007":
			value := cmp.Or(d["New Value"], d["NewValue"])
			key, setting, _ := strings.Cut(value, " = ")
			// Written as HKLM\...\name = 0x1
			if n, err := strconv.ParseInt(strings.TrimPrefix(strings.TrimSpace(setting), "0x"), 16, 64); err == nil {
				setting = "DWORD (0x" + strconv.FormatInt(n, 16) + ")"
			}
			what := registry(strings.TrimSpace(key), setting)
			if what == "" {
				return event.Event{}, notUsed
			}
			tamper(what)
		default:
			return event.Event{}, notUsed
		}
	case channel == "security" || strings.Contains(channel, "security-auditing") || strings.Contains(channel, "eventlog") && w.id == "1102":
		switch w.id {
		case "4688":
			a.Type, a.Program, a.Parent, a.Command = event.Process, clean(d["NewProcessName"]), clean(d["ParentProcessName"]), command(d["CommandLine"])
		case "1102":
			tamper("the Security log was cleared")
		default:
			return event.Event{}, notUsed
		}
	case channel == "system" || strings.Contains(channel, "eventlog") || strings.Contains(channel, "service control manager"):
		switch {
		case w.id == "104":
			tamper("an event log was cleared: " + cmp.Or(d["Channel"], "System"))
		case w.id == "7040" && guards.MatchString(d["param1"]) && strings.Contains(strings.ToLower(d["param3"]), "disabled"):
			tamper("a protective service was set never to start: " + d["param1"])
		default:
			return event.Event{}, notUsed
		}
	default:
		return event.Event{}, notUsed
	}
	if a.Program == "" {
		return event.Event{}, errors.New("program is missing")
	}
	return event.Event{Time: at.UTC(), Kind: event.KindHost, User: clean(account), Activity: a}, nil
}
