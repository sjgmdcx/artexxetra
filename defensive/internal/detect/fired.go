package detect

import "github.com/sjgmdcx/artexxetra/defensive/internal/store"

// Fired returns the names of the rules behind an alert, the most severe first,
// and the one step to take. Rules of equal severity keep the order of the list.
func Fired(rules []Rule, a store.Alert) (names []string, next string) {
	fired := map[string]bool{}
	for _, d := range a.Evidence {
		fired[d.Rule] = true
	}
	names = []string{}
	for level := len(Severities) - 1; level >= 0; level-- {
		for _, rule := range rules {
			if fired[rule.ID] && rule.Severity == Severities[level] {
				if len(names) == 0 {
					next = rule.Next
				}
				names = append(names, rule.Name)
			}
		}
	}
	return names, next
}
