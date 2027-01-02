package detect

import (
	"fmt"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/devicelog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A person who takes over an Android phone over ADB drives it the way a user
// would: taps, screenshots, messages, then installs or settings. Each of those is
// a command the phone's ADB server received, from a client address (ATT&CK Mobile
// T1516, T1513, T1636, T1476, T1453). Moving ADB onto the network is the first
// step that lets a remote client do any of it.
//
// Nothing in the log says what the phone did, only what was asked of it. A
// developer's own tools send some of the same commands, so the rules that count
// allow a few, and the single commands are rules only where a developer rarely
// needs them. The limits come from reasoning, not from a lab run.
const (
	deviceInput    = "device-input"
	deviceScreen   = "device-screen"
	deviceRoot     = "device-root"
	devicePersonal = "device-personal"
	deviceInstall  = "device-install"
	deviceSetting  = "device-setting"
	deviceNetwork  = "device-network"
)

func deviceRules() []Rule {
	device := Match{Log: string(event.KindDevice)}
	const cut = "End the ADB session from that address and take the phone off the network until you know who connected."
	// A rule where counting is not needed: one command is enough. Every device
	// command goes to it, and the kind in init says which ones count.
	once := func(id, name, severity, technique, next string, window int) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: severity, Technique: technique, Next: next,
			Match: device, Per: "source", Count: "events", Window: window, Threshold: 1}
	}
	return []Rule{
		// A person types and taps at a few a second. Thirty in a minute is a machine.
		{ID: deviceInput, Name: "Phone driven over ADB at machine speed", Kind: KindCount, Enabled: true, Severity: "high", Technique: "T1516",
			Next:  cut + " Check what the phone showed.",
			Match: Match{Log: string(event.KindDevice), Action: devicelog.Input}, Per: "source", Count: "events", Window: 60, Threshold: 30},
		// A developer takes a screenshot now and then. Five in five minutes is a
		// client reading the screen.
		{ID: deviceScreen, Name: "Phone screen read over ADB again and again", Kind: KindCount, Enabled: true, Severity: "high", Technique: "T1513",
			Next:  cut,
			Match: Match{Log: string(event.KindDevice), Action: devicelog.Screen}, Per: "source", Count: "events", Window: 300, Threshold: 5},
		once(deviceRoot, "Phone given root or its protections switched off", "critical", "T1404",
			"Treat the phone as compromised. Keep its logs, and reset it before it holds anything sensitive.", 3600),
		once(devicePersonal, "Messages or contacts read from a phone over ADB", "high", "T1636",
			"Tell the owner of the phone what was read. "+cut, 600),
		once(deviceInstall, "App installed on a phone over ADB", "high", "T1476",
			"Remove the app if nobody you know installed it, then check what permissions it was given.", 600),
		once(deviceSetting, "Phone security setting changed over ADB", "high", "T1453",
			"Put the setting back and find the session that changed it. "+cut, 600),
		once(deviceNetwork, "ADB moved onto the network", "high", "",
			"Switch the phone back to USB and block its ADB port on the network. Check who connected.", 3600),
	}
}

func init() {
	for id, action := range map[string]string{deviceRoot: devicelog.Root, devicePersonal: devicelog.Personal,
		deviceInstall: devicelog.Install, deviceSetting: devicelog.Setting, deviceNetwork: devicelog.Network} {
		kinds[id] = atOnce(func(e store.Record) bool { return e.Action == action })
	}

	// Developers, and the tools they run, against two phones.
	normal := func(p *practiceSet) {
		for v := range 6 {
			source := fmt.Sprintf("198.51.100.%d", v+1)
			at := time.Duration(v) * time.Minute
			for i, action := range []string{devicelog.Shell, devicelog.Shell, devicelog.Shell, devicelog.Sync, devicelog.Input} {
				p.device(false, at+time.Duration(i)*time.Second, source, action)
			}
			p.device(false, at, source, devicelog.Screen)
			p.device(false, at+time.Minute, source, devicelog.Screen)
		}
	}
	attacks := map[string]struct {
		action string
		times  int
		gap    time.Duration
	}{
		deviceInput:    {devicelog.Input, 40, time.Second},
		deviceScreen:   {devicelog.Screen, 8, 30 * time.Second},
		deviceRoot:     {devicelog.Root, 1, 0},
		devicePersonal: {devicelog.Personal, 1, 0},
		deviceInstall:  {devicelog.Install, 1, 0},
		deviceSetting:  {devicelog.Setting, 1, 0},
		deviceNetwork:  {devicelog.Network, 1, 0},
	}
	for id, attack := range attacks {
		practices[id] = func(p *practiceSet) {
			for i := range attack.times {
				p.device(true, time.Duration(i)*attack.gap, "203.0.113.50", attack.action)
			}
			normal(p)
		}
	}
}
