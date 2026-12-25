package detect

import (
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Scanning is one source trying many ports on a machine, or one port on many
// machines (ATT&CK T1046, T1595.001). ARTEX's default workers use ordinary
// connections, no more than 16 at once, so what is counted is how many
// different places were tried, not how fast.
//
// Approved scanners and monitoring are left out by address. The limits come from
// reasoning about ordinary networks. They have not been tuned on a lab run.
const (
	portScan     = "port-scan"
	machineSweep = "machine-sweep"
)

func scanRules() []Rule {
	rule := func(id, name, technique, next string, threshold int) Rule {
		return Rule{ID: id, Name: name, Kind: id, Enabled: true, Severity: "low", Technique: technique, Next: next,
			Match: Match{Log: string(event.KindNet)}, Per: "source", Count: "events", Window: 3600, Threshold: threshold}
	}
	return []Rule{
		rule(portScan, "Many ports tried on one machine", "T1046", "Check that only the ports you mean to offer are reachable from there.", 20),
		rule(machineSweep, "One port tried on many machines", "T1595.001", "Check what answers on that port, and whether that source should reach those machines.", 10),
	}
}

// tried finds the stretches in which one thing, such as a machine, was tried in
// at least threshold ways, such as ports.
func tried(r Rule, events []store.Record, split func(store.Record) (thing, way, label string)) (episodes []episode, peak int) {
	things := map[string][]store.Record{}
	var order []string
	for _, e := range events {
		if r.leftOut(e.Source) {
			continue
		}
		thing, _, _ := split(e)
		if things[thing] == nil {
			order = append(order, thing)
		}
		things[thing] = append(things[thing], e)
	}
	for _, thing := range order {
		found, most := slide(things[thing], time.Duration(r.Window)*time.Second, r.Threshold, func(_ int, e store.Record) []any {
			_, way, _ := split(e)
			return []any{way}
		})
		for i := range found {
			for _, e := range found[i].events {
				if _, _, label := split(e); len(found[i].examples) < maxSamples && !slices.Contains(found[i].examples, label) {
					found[i].examples = append(found[i].examples, label)
				}
			}
		}
		episodes, peak = append(episodes, found...), max(peak, most)
	}
	return episodes, peak
}

func init() {
	kinds[portScan] = kind{counted: "different ports on one machine", episodes: func(r Rule, events []store.Record) ([]episode, int) {
		return tried(r, events, func(e store.Record) (string, string, string) {
			port := strconv.Itoa(e.Port)
			return e.Destination, port, e.Destination + " port " + port
		})
	}}
	kinds[machineSweep] = kind{counted: "machines tried on one port", episodes: func(r Rule, events []store.Record) ([]episode, int) {
		return tried(r, events, func(e store.Record) (string, string, string) {
			port := strconv.Itoa(e.Port)
			return port, e.Destination, e.Destination + " port " + port
		})
	}}
	practices[portScan] = func(p *practiceSet) {
		for i := range 60 {
			p.flow(true, time.Duration(i)*time.Second, "203.0.113.80", "192.0.2.5", i+20)
		}
		normalFlows(p)
	}
	practices[machineSweep] = func(p *practiceSet) {
		for i := range 30 {
			p.flow(true, time.Duration(i)*time.Second, "203.0.113.81", fmt.Sprintf("192.0.2.%d", i+1), 22)
		}
		normalFlows(p)
	}
}

// normalFlows is visitors to a website, and a monitor checking a few services.
func normalFlows(p *practiceSet) {
	for v := range 20 {
		for i := range 10 {
			p.flow(false, time.Duration(v*30+i)*time.Second, fmt.Sprintf("198.51.100.%d", v+1), "192.0.2.5", 443)
		}
	}
	for i := range 40 {
		p.flow(false, time.Duration(i)*time.Minute, "198.51.100.250", fmt.Sprintf("192.0.2.%d", i%5+1), []int{22, 80, 443}[i%3])
	}
}

func (p *practiceSet) flow(hostile bool, at time.Duration, source, destination string, port int) {
	p.add(hostile, at, source, store.Record{Kind: "net", Destination: destination, Port: port})
}
