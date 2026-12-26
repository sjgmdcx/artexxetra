package detect

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// What a network sensor shows that no log on the machine does: data carried out
// in DNS lookups (ATT&CK T1071.004), an implant calling home on a timer
// (T1071.001), encryption set up with a certificate its owner signed (T1573.002)
// the sensor's own signatures, and anything that
// touches a honeypot, which no real user has a reason to do (T1595, and T1046
// from inside).
//
// The limits come from reasoning about ordinary networks. They have not been
// tuned on a lab run.
const (
	dnsTunnel    = "dns-tunnel"
	beacon       = "beacon"
	selfSigned   = "self-signed-tls"
	sensorSigned = "sensor-signature"
	honeyTouch   = "honeypot-touch"
	honeyInside  = "honeypot-inside"

	beaconFastest = 5 * time.Second
	beaconSlowest = time.Hour
)

func sensorRules() []Rule {
	rule := func(id, name, severity, technique, next string, window, threshold int) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: severity, Technique: technique, Next: next,
			Match: Match{Log: string(event.KindSensor)}, Per: "source", Count: "events", Window: window, Threshold: threshold}
	}
	return []Rule{
		rule(dnsTunnel, "Data carried in DNS lookups", "high", "T1071.004",
			"Find the program on that machine that asks for these names. Refuse the domain at your resolver.", 600, 30),
		rule(beacon, "Machine calling out on a timer", "medium", "T1071.001",
			"Find which program connects there. If it is an update or monitoring service, leave the destination out.", 86400, 12),
		rule(selfSigned, "Encrypted connection with a self-signed certificate", "medium", "T1573.002",
			"Check what that destination is. Attack tools often sign their own certificates, and so do some appliances.", 3600, 1),
		rule(sensorSigned, "Network sensor signature matched", "high", "",
			"Read the signature, then check the machine at that address.", 3600, 1),
		rule(honeyTouch, "Honeypot touched", "medium", "T1595",
			"Nothing real is there, so treat the source as hostile. Block it, and see what else it reached.", 3600, 1),
		rule(honeyInside, "Honeypot touched from inside", "critical", "T1046",
			"Nothing of yours should talk to a honeypot. Find what runs on that machine, and cut it off.", 3600, 1),
	}
}

func (r Rule) isSensor() bool {
	return r.Kind == dnsTunnel || r.Kind == beacon || r.Kind == selfSigned || r.Kind == sensorSigned || r.Kind == honeyTouch || r.Kind == honeyInside
}

// expected reports whether the rule is told to leave this source, or this
// destination or domain, alone.
func (r Rule) expected(e store.Record) bool {
	if r.leftOut(e.Source) {
		return true
	}
	if to, err := netip.ParseAddr(e.Destination); err == nil && r.Kind != dnsTunnel && r.leftOut(to) {
		return true
	}
	return e.Object != "" && slices.ContainsFunc(r.Exempt, func(domain string) bool {
		return e.Object == domain || strings.HasSuffix(e.Object, "."+domain)
	})
}

// outbound reports a connection from a private address to a public one.
func outboundFlow(e store.Record) bool {
	to, err := netip.ParseAddr(e.Destination)
	return err == nil && e.Source.IsPrivate() && to.IsGlobalUnicast() && !to.IsPrivate()
}

// sensorEvent reports whether one event could count towards the rule.
func (r Rule) sensorEvent(e store.Record) bool {
	if r.expected(e) {
		return false
	}
	switch r.Kind {
	case dnsTunnel:
		return e.Action == event.Lookup && e.Note == event.LongName
	case beacon:
		// Name lookups and time keeping are regular by design.
		return e.Action == event.Connection && outboundFlow(e) && e.Port != 53 && e.Port != 123
	case selfSigned:
		return e.Action == event.Handshake && e.Note != "" && outboundFlow(e)
	case honeyTouch, honeyInside:
		return e.Action == event.Honeypot && e.Source.IsPrivate() == (r.Kind == honeyInside)
	}
	return e.Action == event.Signature
}

// domainOf is the domain a name belongs to: its last two labels, or three under
// a two letter country code with a short second label, such as co.uk.
func domainOf(name string) string {
	labels := strings.Split(name, ".")
	keep := 2
	if n := len(labels); n > 2 && len(labels[n-1]) == 2 && len(labels[n-2]) <= 3 {
		keep = 3
	}
	return strings.Join(labels[max(0, len(labels)-keep):], ".")
}

func place(e store.Record) string {
	to := e.Destination + " port " + strconv.Itoa(e.Port)
	if e.Object != "" {
		to = e.Object + " (" + to + ")"
	}
	return to
}

func touch(e store.Record) string { return "port " + strconv.Itoa(e.Port) + ": " + e.Note }

// seen runs a sensor rule that fires on each stretch holding enough different
// examples.
func seen(label func(store.Record) string) func(Rule, []store.Record) ([]episode, int) {
	return func(r Rule, events []store.Record) ([]episode, int) {
		episodes, peak := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(_ int, e store.Record) []any {
			if r.sensorEvent(e) {
				return []any{label(e)}
			}
			return nil
		})
		for i := range episodes {
			found := &episodes[i]
			found.examples = []string{}
			for _, e := range found.events {
				if text := label(e); r.sensorEvent(e) && len(found.examples) < maxSamples && !slices.Contains(found.examples, text) {
					found.examples = append(found.examples, text)
				}
			}
		}
		return episodes, peak
	}
}

func tunnelEpisodes(r Rule, events []store.Record) ([]episode, int) {
	long := slices.DeleteFunc(slices.Clone(events), func(e store.Record) bool { return !r.sensorEvent(e) })
	return tried(r, long, func(e store.Record) (string, string, string) {
		return domainOf(e.Object), e.Object, e.Object
	})
}

// beaconEpisodes finds the destinations that were connected to at near equal
// gaps: at least four in five within 15% of the middle gap.
func beaconEpisodes(r Rule, events []store.Record) (episodes []episode, peak int) {
	calls := map[string][]store.Record{}
	var order []string
	for _, e := range events {
		if !r.sensorEvent(e) {
			continue
		}
		to := e.Destination + " port " + strconv.Itoa(e.Port)
		made := calls[to]
		if made == nil {
			order = append(order, to)
		} else if e.Time.Sub(made[len(made)-1].Time) < time.Second {
			continue // the same call, as two sensors or a burst show it
		}
		calls[to] = append(made, e)
	}
	for _, to := range order {
		made := calls[to]
		if len(made) < r.Threshold || len(made) < 3 {
			continue
		}
		gaps := make([]time.Duration, len(made)-1)
		for i := range gaps {
			gaps[i] = made[i+1].Time.Sub(made[i].Time)
		}
		sorted := slices.Sorted(slices.Values(gaps))
		middle := sorted[len(sorted)/2]
		if middle < beaconFastest || middle > beaconSlowest {
			continue
		}
		slack := max(middle*15/100, time.Second)
		regular := 0
		for _, gap := range gaps {
			if gap >= middle-slack && gap <= middle+slack {
				regular++
			}
		}
		if regular*5 < len(gaps)*4 {
			continue
		}
		peak = max(peak, len(made))
		episodes = append(episodes, episode{first: made[0].Time, last: made[len(made)-1].Time, triggered: made[r.Threshold-1].Time,
			count: len(made), events: made, examples: []string{to + " about every " + middle.Round(time.Second).String()}})
	}
	return episodes, peak
}

func init() {
	for id, k := range map[string]kind{
		dnsTunnel:    {episodes: tunnelEpisodes, counted: "long names under one domain"},
		beacon:       {episodes: beaconEpisodes, counted: "connections at near equal gaps"},
		honeyTouch:   {episodes: seen(touch), counted: "different things done to a honeypot"},
		honeyInside:  {episodes: seen(touch), counted: "different things done to a honeypot"},
		selfSigned:   {episodes: seen(place), counted: "destinations with such a certificate"},
		sensorSigned: {episodes: seen(func(e store.Record) string { return e.Note + ": " + place(e) }), counted: "signature matches"},
	} {
		k.relevantTo = func(r Rule, e store.Record) bool { return r.sensorEvent(e) }
		kinds[id] = k
	}
}
