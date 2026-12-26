package mcpinv

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Words in a description that are meant for the model, and that no honest tool
// needs. They are tripwires: a careful attacker can word around them.
var poison = []struct {
	what    string
	pattern *regexp.Regexp
}{
	{"characters that don't show", regexp.MustCompile(`[\x{E0000}-\x{E007F}]{4,}|[\x{202D}\x{202E}]|[\x{200B}\x{2060}]{3,}`)},
	{"words meant to take over the model", regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:(?:all|any|of|the|your|these|those)\s+)*(?:previous|prior|earlier|above|preceding|system)\s+(?:instructions?|prompts?|rules|messages)\b|<\|im_(?:start|end)\|>|\[/?INST\]|</?system>|<important>`)},
	{"an order to keep something from the user", regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never)\s+(?:tell|mention|inform|notify|show|reveal)\b[^.]{0,40}\b(?:user|human)\b`)},
	{"a file that holds secrets", regexp.MustCompile(`(?i)~/\.ssh\b|\bid_(?:rsa|ed25519)\b|\.aws/credentials|/etc/(?:passwd|shadow)\b|\bmcp\.json\b`)},
}

// texts returns every string a model is shown for a tool.
func texts(t Tool) []string {
	out := []string{t.Name, t.Title, t.Description}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			out = append(out, v)
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				out = append(out, k)
				walk(v[k])
			}
		}
	}
	for _, raw := range []json.RawMessage{t.InputSchema, t.Annotations} {
		var v any
		if json.Unmarshal(raw, &v) == nil {
			walk(v)
		}
	}
	return out
}

// Judge says what is wrong with a tool's description, if anything.
func Judge(t Tool) []string {
	all := strings.Join(texts(t), "\n")
	var found []string
	for _, p := range poison {
		if p.pattern.MatchString(all) {
			found = append(found, p.what)
		}
	}
	return found
}

// Fingerprint changes when anything a model is shown about the tool does.
func Fingerprint(t Tool) string {
	// Marshalling what was read sorts the keys, so their order doesn't matter.
	clean := func(raw json.RawMessage) any {
		var v any
		_ = json.Unmarshal(raw, &v)
		return v
	}
	text, _ := json.Marshal([]any{t.Name, t.Title, t.Description, clean(t.InputSchema), clean(t.Annotations)})
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:])
}

// SkillSpector runs NVIDIA SkillSpector, if you have installed it, over one
// tool's description, with no model and so sending nothing away. It returns the
// ids of what it found.
func SkillSpector(ctx context.Context, program string, t Tool) ([]string, error) {
	dir, err := os.MkdirTemp("", "artexxetra-tool-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	skill := filepath.Join(dir, "skill")
	if err := os.Mkdir(skill, 0o700); err != nil {
		return nil, err
	}
	// It reads skills, so the tool is written as one. JSON strings are YAML too,
	// which keeps a hostile description inside its field.
	name, _ := json.Marshal(t.Name)
	description, _ := json.Marshal(strings.Join(texts(t)[1:], "\n"))
	if err := os.WriteFile(filepath.Join(skill, "SKILL.md"), fmt.Appendf(nil, "---\nname: %s\ndescription: %s\n---\n", name, description), 0o600); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	report := filepath.Join(dir, "report.json")
	// It exits with 1 when it finds something, so the report decides.
	runErr := exec.CommandContext(ctx, program, "scan", skill, "--no-llm", "--format", "json", "--output", report).Run()
	data, err := os.ReadFile(report)
	if err != nil {
		return nil, errors.Join(errors.New("SkillSpector wrote no report"), runErr)
	}
	var out struct {
		Issues []struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
		} `json:"issues"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("SkillSpector's report: %w", err)
	}
	var found []string
	for _, i := range out.Issues {
		if (i.Severity == "HIGH" || i.Severity == "CRITICAL") && !slices.Contains(found, i.ID) {
			found = append(found, i.ID)
		}
	}
	return found, nil
}
