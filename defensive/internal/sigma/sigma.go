// Package sigma reads a subset of Sigma detection rules and matches them
// against the events we keep. It is our own reader, written from the Sigma
// specification. Rules carry their authors' own licence, usually the Detection
// Rule License, which asks that the author is named wherever a rule matches.
package sigma

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml"
)

// MaxSize is the largest rule that is read.
const MaxSize = 64 << 10

// Logs a rule can be for, as a Sigma category.
const (
	Process = "process_creation"
	Script  = "ps_script"
	Connect = "network_connection"
	DNS     = "dns_query"
	File    = "file_event"
	Web     = "webserver"
)

// fields are the Sigma fields we keep for each category, and what we call them.
var fields = map[string]map[string]string{
	Process: {"Image": "program", "CommandLine": "command", "ParentImage": "parent", "ParentCommandLine": "parentCommand", "OriginalFileName": "original", "User": "user"},
	Script:  {"ScriptBlockText": "command", "Path": "path"},
	Connect: {"Image": "program", "DestinationIp": "address", "DestinationPort": "port", "DestinationHostname": "name", "User": "user", "Initiated": "initiated"},
	DNS:     {"Image": "program", "QueryName": "name", "User": "user"},
	File:    {"Image": "program", "TargetFilename": "path", "User": "user"},
	Web: {"cs-method": "method", "cs-uri": "uri", "cs-uri-stem": "path", "cs-uri-query": "query", "sc-status": "status",
		"c-useragent": "userAgent", "cs-user-agent": "userAgent", "cs-referer": "referer", "cs-referrer": "referer", "c-ip": "source"},
}

// Rule is one Sigma rule, ready to match.
type Rule struct {
	Title, ID, Author, Level, Category, Product string
	Techniques                                  []string // from the rule's tags
	// Warnings say what of the rule can't be checked.
	Warnings []string

	selections map[string]selection
	condition  node
}

// Matches reports whether an event, given by our names for its fields, is what
// the rule looks for. A field the event lacks is empty.
func (r *Rule) Matches(event map[string]string) bool {
	return r.condition.eval(func(name string) bool { return r.selections[name].matches(event) })
}

type document struct {
	Title     string   `yaml:"title"`
	ID        string   `yaml:"id"`
	Author    string   `yaml:"author"`
	Level     string   `yaml:"level"`
	Tags      []string `yaml:"tags"`
	Logsource struct {
		Category string `yaml:"category"`
		Product  string `yaml:"product"`
		Service  string `yaml:"service"`
	} `yaml:"logsource"`
	Detection map[string]any `yaml:"detection"`
}

var technique = regexp.MustCompile(`(?i)^attack\.(t[0-9]{4}(\.[0-9]{3})?)$`)

// Parse reads one rule. The error says, for a person, why it can't be used.
func Parse(text string) (*Rule, error) {
	if len(text) > MaxSize {
		return nil, errors.New("the rule is too long")
	}
	var d document
	if err := yaml.Unmarshal([]byte(text), &d); err != nil {
		return nil, errors.New("this is not one Sigma rule in YAML")
	}
	r := &Rule{Title: d.Title, ID: d.ID, Author: d.Author, Level: d.Level, Category: d.Logsource.Category, Product: d.Logsource.Product,
		selections: map[string]selection{}}
	known, ok := fields[r.Category]
	switch {
	case r.Title == "" || d.Detection == nil:
		return nil, errors.New("a Sigma rule needs a title and a detection")
	case !ok:
		what := d.Logsource.Category
		if what == "" {
			what = strings.TrimSpace(d.Logsource.Product + " " + d.Logsource.Service)
		}
		return nil, fmt.Errorf("rules for %q logs are not supported. These are: %s, %s, %s, %s, %s and %s", what, Process, Script, Connect, DNS, File, Web)
	}
	for _, tag := range d.Tags {
		if m := technique.FindStringSubmatch(tag); m != nil {
			r.Techniques = append(r.Techniques, strings.ToUpper(m[1]))
		}
	}
	unknown := map[string]bool{}
	var condition string
	for name, value := range d.Detection {
		if name == "condition" {
			if condition, ok = value.(string); !ok {
				return nil, errors.New("only one condition is supported")
			}
			continue
		}
		if name == "timeframe" {
			return nil, errors.New("rules that count over time are not supported. Make a counting rule instead")
		}
		s, err := compile(value, known, unknown)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		r.selections[name] = s
	}
	var err error
	if r.condition, err = parseCondition(condition, r.selections); err != nil {
		return nil, err
	}
	possible := r.condition.possible(func(name string) bool { return r.selections[name].possible() })
	if !possible {
		return nil, fmt.Errorf("the rule needs fields we don't keep: %s", list(unknown))
	}
	if len(unknown) > 0 {
		r.Warnings = append(r.Warnings, "These fields are not kept, so what needs them never matches: "+list(unknown)+".")
		negated := false
		r.condition.walk(false, func(name string, not bool) {
			negated = negated || not && r.selections[name].partial()
		})
		if negated {
			r.Warnings = append(r.Warnings, "A filter needs one of them, so expect more false alarms than the author meant.")
		}
	}
	return r, nil
}

func list(set map[string]bool) string {
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

// selection is met when any one of its groups is, and a group when all of its
// tests are.
type selection []group

type group struct {
	tests []func(map[string]string) bool
	lacks bool // it needs a field we don't keep, so it never matches
}

func (s selection) matches(event map[string]string) bool {
	return slices.ContainsFunc(s, func(g group) bool {
		return !g.lacks && !slices.ContainsFunc(g.tests, func(test func(map[string]string) bool) bool { return !test(event) })
	})
}

func (s selection) possible() bool {
	return slices.ContainsFunc(s, func(g group) bool { return !g.lacks })
}

func (s selection) partial() bool {
	return slices.ContainsFunc(s, func(g group) bool { return g.lacks })
}

func compile(value any, known map[string]string, unknown map[string]bool) (selection, error) {
	switch v := value.(type) {
	case map[string]any:
		var g group
		for key, want := range v {
			field, modifiers, _ := strings.Cut(key, "|")
			if field == "" { // |all over keywords
				test, err := keywords(want, strings.Contains(modifiers, "all"))
				if err != nil {
					return nil, err
				}
				g.tests = append(g.tests, test)
				continue
			}
			name, ok := known[field]
			test, err := match(name, split(modifiers), want)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			if !ok {
				unknown[field], g.lacks = true, true
				continue
			}
			g.tests = append(g.tests, test)
		}
		return selection{g}, nil
	case []any:
		var all selection
		var words []any
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				s, err := compile(m, known, unknown)
				if err != nil {
					return nil, err
				}
				all = append(all, s...)
			} else {
				words = append(words, item)
			}
		}
		if len(words) > 0 {
			test, err := keywords(words, false)
			if err != nil {
				return nil, err
			}
			all = append(all, group{tests: []func(map[string]string) bool{test}})
		}
		return all, nil
	}
	test, err := keywords(value, false)
	if err != nil {
		return nil, err
	}
	return selection{{tests: []func(map[string]string) bool{test}}}, nil
}

func split(modifiers string) []string {
	if modifiers == "" {
		return nil
	}
	return strings.Split(modifiers, "|")
}

func values(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return []any{v}
}

func text(v any) (string, error) {
	switch v := v.(type) {
	case string:
		return v, nil
	case bool:
		return strconv.FormatBool(v), nil
	case int, int64, uint64, float64:
		return fmt.Sprint(v), nil
	case nil:
		return "", nil
	}
	return "", errors.New("a value must be text or a number")
}

// keywords looks for words anywhere in an event.
func keywords(want any, all bool) (func(map[string]string) bool, error) {
	var patterns []*regexp.Regexp
	for _, v := range values(want) {
		s, err := text(v)
		if err != nil || s == "" {
			return nil, errors.New("a keyword must be text")
		}
		p, err := regexp.Compile("(?is)" + wildcard(s, false))
		if err != nil {
			return nil, err
		}
		patterns = append(patterns, p)
	}
	return func(event map[string]string) bool {
		found := func(p *regexp.Regexp) bool {
			for _, value := range event {
				if p.MatchString(value) {
					return true
				}
			}
			return false
		}
		if all {
			return !slices.ContainsFunc(patterns, func(p *regexp.Regexp) bool { return !found(p) })
		}
		return slices.ContainsFunc(patterns, found)
	}, nil
}

// match tests one field.
func match(field string, modifiers []string, want any) (func(map[string]string) bool, error) {
	has := func(m string) bool { return slices.Contains(modifiers, m) }
	for _, m := range modifiers {
		if !slices.Contains([]string{"contains", "startswith", "endswith", "all", "re", "i", "cidr", "windash", "cased", "exists"}, m) {
			return nil, fmt.Errorf("the %q modifier is not supported", m)
		}
	}
	var tests []func(string) bool
	for _, v := range values(want) {
		s, err := text(v)
		if err != nil {
			return nil, err
		}
		switch {
		case has("exists"):
			wanted := s == "true"
			tests = append(tests, func(got string) bool { return (got != "") == wanted })
		case v == nil:
			tests = append(tests, func(got string) bool { return got == "" })
		case has("cidr"):
			network, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("%q is not a network", s)
			}
			tests = append(tests, func(got string) bool {
				a, err := netip.ParseAddr(got)
				return err == nil && network.Contains(a.Unmap())
			})
		default:
			var pattern string
			switch {
			case has("re"):
				pattern = s
				if has("i") {
					pattern = "(?i)" + pattern
				}
			default:
				pattern = wildcard(s, has("windash"))
				if !has("contains") && !has("startswith") {
					pattern = pattern + "$"
				}
				if !has("contains") && !has("endswith") {
					pattern = "^" + pattern
				}
				if has("cased") {
					pattern = "(?s)" + pattern
				} else {
					pattern = "(?is)" + pattern
				}
			}
			p, err := regexp.Compile(pattern)
			if err != nil {
				return nil, errors.New("a regular expression uses something we can't run")
			}
			tests = append(tests, p.MatchString)
		}
	}
	all := has("all")
	return func(event map[string]string) bool {
		got := event[field]
		if all {
			return !slices.ContainsFunc(tests, func(t func(string) bool) bool { return !t(got) })
		}
		return slices.ContainsFunc(tests, func(t func(string) bool) bool { return t(got) })
	}, nil
}

// wildcard turns a Sigma value into a pattern: * and ? stand for anything
// unless a backslash comes before them.
func wildcard(s string, dashes bool) string {
	var out strings.Builder
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		switch c := runes[i]; {
		case c == '\\' && i+1 < len(runes) && strings.ContainsRune(`*?\`, runes[i+1]):
			i++
			out.WriteString(regexp.QuoteMeta(string(runes[i])))
		case c == '*':
			out.WriteString(".*")
		case c == '?':
			out.WriteString(".")
		case dashes && (c == '-' || c == '/') && (i == 0 || runes[i-1] == ' '):
			// Windows takes any of these to start an option.
			out.WriteString("[-/–—―]")
		default:
			out.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return out.String()
}
