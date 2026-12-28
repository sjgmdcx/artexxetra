package sigma

import (
	"strings"
	"testing"
)

const made = `title: Made-up backup deletion
id: 11111111-2222-3333-4444-555555555555
author: Test Writer
level: high
tags: [attack.impact, attack.t1490]
logsource: {category: process_creation, product: windows}
detection:
  tool:
    Image|endswith: '\tool.exe'
    CommandLine|contains|all: [' wipe', ' /all']
  renamed:
    OriginalFileName: tool.exe
    CommandLine|contains|windash: ' -quiet'
  filter:
    User: 'BACKUP\\*'
  condition: (tool or renamed) and not filter
`

func TestParse(t *testing.T) {
	r, err := Parse(made)
	if err != nil {
		t.Fatal(err)
	}
	if r.Author != "Test Writer" || r.Category != Process || len(r.Techniques) != 1 || r.Techniques[0] != "T1490" || len(r.Warnings) != 0 {
		t.Fatalf("read %+v", r)
	}
	for _, test := range []struct {
		event map[string]string
		want  bool
	}{
		{map[string]string{"program": `C:\x\TOOL.EXE`, "command": "tool wipe /all"}, true},
		{map[string]string{"program": `C:\x\tool.exe`, "command": "tool wipe"}, false},
		{map[string]string{"program": `C:\x\a.exe`, "original": "tool.exe", "command": "a /quiet"}, true},
		{map[string]string{"program": `C:\x\tool.exe`, "command": "tool wipe /all", "user": `backup\nightly`}, false},
		{map[string]string{}, false},
	} {
		if r.Matches(test.event) != test.want {
			t.Errorf("%v: got %v", test.event, !test.want)
		}
	}
}

func TestFieldsWeDoNotKeep(t *testing.T) {
	source := strings.Replace(made, "    User: 'BACKUP\\\\*'", "    IntegrityLevel: System", 1)
	r, err := Parse(source)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(r.Warnings, " "), "false alarms") {
		t.Errorf("no warning that the exception is lost: %q", r.Warnings)
	}
}

func TestRefused(t *testing.T) {
	for name, source := range map[string]string{
		"not YAML":          "title: [",
		"no title":          "logsource: {category: process_creation}\ndetection: {a: {Image: x}, condition: a}",
		"unknown category":  strings.Replace(made, "process_creation", "registry_set", 1),
		"unknown modifier":  strings.Replace(made, "Image|endswith", "Image|base64offset", 1),
		"counting":          strings.Replace(made, "not filter", "not filter | count() > 5", 1),
		"timeframe":         made + "  timeframe: 5m\n",
		"missing selection": strings.Replace(made, "not filter", "not nothing", 1),
		"can never match":   strings.Replace(made, "condition: (tool or renamed) and not filter", "condition: other\n  other: {Unkept: x}", 1),
		"too large":         made + "#" + strings.Repeat("x", MaxSize),
		"too deep":          strings.Replace(made, "(tool or renamed)", strings.Repeat("(", 100)+"tool"+strings.Repeat(")", 100), 1),
	} {
		if _, err := Parse(source); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
