// Package attack names the MITRE ATT&CK techniques that we refer to.
//
// names.json is written by scripts/attack-names.sh from MITRE's current data.
// ATT&CK is a trademark of The MITRE Corporation, which publishes the data for
// free use under its terms: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
package attack

import (
	_ "embed"
	"encoding/json"
)

//go:embed names.json
var data []byte

// Version is the ATT&CK release the names come from, and Names holds them by id.
var Version, Names = func() (string, map[string]string) {
	var in struct {
		Version    string            `json:"version"`
		Techniques map[string]string `json:"techniques"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		panic("attack/names.json: " + err.Error())
	}
	return in.Version, in.Techniques
}()
