package detect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/sigma"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// An imported Sigma rule looks at one event at a time. Those about web logs and
// those about machines are judged the way our own rules for each are.
const (
	KindSigma    = "sigma"     // about what programs on a machine did
	KindSigmaWeb = "sigma-web" // about web requests

	sigmaTried    = 7 * 24 * time.Hour // the stored events an import is tried on
	sigmaExamples = 10
	sigmaPage     = 10_000
)

func (r Rule) isSigma() bool { return r.Kind == KindSigma || r.Kind == KindSigmaWeb }

// compiled keeps each source read once.
var compiled sync.Map // of source to *sigma.Rule

func compileSigma(source string) (*sigma.Rule, error) {
	if found, ok := compiled.Load(source); ok {
		return found.(*sigma.Rule), nil
	}
	rule, err := sigma.Parse(source)
	if err != nil {
		return nil, err
	}
	compiled.Store(source, rule)
	return rule, nil
}

// fromSigma makes our rule from a Sigma rule's source.
func fromSigma(source string) (Rule, *sigma.Rule, error) {
	s, err := compileSigma(source)
	if err != nil {
		return Rule{}, nil, err
	}
	severity := s.Level
	switch {
	case severity == "informational":
		severity = "low"
	case !slices.Contains(Severities, severity):
		severity = "medium"
	}
	r := Rule{Name: clip(s.Title, 80), Kind: KindSigma, Severity: severity, Sigma: source,
		Next:  clip("Sigma rule by "+author(s)+". Read what matched, and the rule, before acting.", 200),
		Match: Match{Log: string(event.KindHost)}, Per: "host", Count: "events", Window: 30, Threshold: 1}
	if s.Category == sigma.Web {
		r.Kind, r.Match.Log, r.Per, r.Window = KindSigmaWeb, string(event.KindWeb), "source", 3600
	}
	if len(s.Techniques) > 0 {
		r.Technique = s.Techniques[0]
	}
	return r, s, nil
}

// author is who the rule's licence says to name wherever it matches.
func author(s *sigma.Rule) string {
	return clip(cmp.Or(strings.TrimSpace(s.Author), "an unnamed author"), 150)
}

func clip(s string, most int) string {
	if runes := []rune(s); len(runes) > most {
		return string(runes[:most-1]) + "…"
	}
	return s
}

// validateSigma reports what is wrong with an imported rule. What it looks for
// comes from its source. A person may change its name, severity and the rest.
func (r Rule) validateSigma() error {
	made, _, err := fromSigma(r.Sigma)
	switch {
	case err != nil:
		return err
	case r.Kind != made.Kind || r.Match.Log != made.Match.Log:
		return errors.New("that cannot be changed for this rule")
	case strings.TrimSpace(r.Name) == "" || len([]rune(r.Name)) > 80:
		return errors.New("give the rule a name of up to 80 characters")
	case !slices.Contains(Severities, r.Severity):
		return errors.New("severity must be low, medium, high or critical")
	case !technique.MatchString(r.Technique):
		return errors.New("an ATT&CK technique looks like T1110 or T1110.003")
	case strings.TrimSpace(r.Next) == "" || len([]rune(r.Next)) > 200:
		return errors.New("suggest one next step, in up to 200 characters")
	case r.Window < 1 || r.Window > 86400:
		return errors.New("the window must be from 1 second to 24 hours")
	case len(r.Exempt) > 100 || r.Cooldown != 0:
		return errors.New("name up to 100 exceptions, and no cooldown")
	}
	return nil
}

// hostFields are an event on a machine as Sigma sees it.
func hostFields(category string, e store.HostEvent) (map[string]string, bool) {
	wanted := map[string]string{sigma.Process: event.Process, sigma.Script: event.Script, sigma.Connect: event.Connect,
		sigma.DNS: event.DNS, sigma.File: event.File}[category]
	if wanted == "" || e.Type != wanted {
		return nil, false
	}
	fields := map[string]string{"program": e.Program, "user": e.User, "parent": e.Parent, "command": e.Command,
		"parentCommand": e.ParentCommand, "original": e.Original, "path": e.Path, "name": e.Name, "address": e.Address}
	if e.Type == event.Connect {
		// Only connections the machine made are kept.
		fields["port"], fields["initiated"] = strconv.Itoa(e.Port), "true"
	}
	return fields, true
}

func webFields(e store.Record) map[string]string {
	uri := e.Path
	if e.Query != "" {
		uri += "?" + e.Query
	}
	source := ""
	if e.Source.IsValid() {
		source = e.Source.String()
	}
	return map[string]string{"method": e.Method, "uri": uri, "path": e.Path, "query": e.Query, "status": strconv.Itoa(e.Status),
		"userAgent": e.UserAgent, "referer": e.Referer, "source": source}
}

// sigmaDid says what matched, and names the rule's author, as its licence asks.
func sigmaDid(s *sigma.Rule, e store.HostEvent) string {
	what := e.Program
	switch e.Type {
	case event.Process:
		what += " was run: " + brief(e.Command)
	case event.Script:
		what = "PowerShell ran: " + brief(e.Command)
	case event.File:
		what += " wrote " + e.Path
	case event.DNS:
		what += " looked up " + e.Name
	case event.Connect:
		what += " connected to " + e.Address + ":" + strconv.Itoa(e.Port)
	}
	return what + " (Sigma rule by " + author(s) + ")"
}

func init() {
	hostRules[KindSigma] = hostRule{
		counted: "matches of a Sigma rule",
		alone:   func(store.HostEvent) bool { return true },
		linked:  func(e store.HostEvent) bool { return servesWeb(e.Parent) || servesWeb(e.Program) },
		match: func(_ context.Context, _ *store.Store, r Rule, e store.HostEvent) (string, bool, error) {
			s, err := compileSigma(r.Sigma)
			if err != nil {
				return "", false, err
			}
			fields, ok := hostFields(s.Category, e)
			if !ok || !s.Matches(fields) || r.allowed(e.Program, e.Command, e.Path, e.Parent) {
				return "", false, nil
			}
			return sigmaDid(s, e), true, nil
		},
	}
	matches := func(r Rule, e store.Record) bool {
		s, err := compileSigma(r.Sigma)
		return err == nil && s.Matches(webFields(e)) && !r.allowed(e.Source.String(), e.Path, e.User)
	}
	kinds[KindSigmaWeb] = kind{
		relevantTo: matches,
		counted:    "requests a Sigma rule matches",
		foundAs:    "Rule",
		episodes: func(r Rule, events []store.Record) ([]episode, int) {
			episodes, peak := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(i int, e store.Record) []any {
				if !matches(r, e) {
					return nil
				}
				return []any{i}
			})
			if s, err := compileSigma(r.Sigma); err == nil {
				for i := range episodes {
					episodes[i].found = []string{"Sigma rule by " + author(s)}
				}
			}
			return episodes, peak
		},
	}
}

// SigmaResult says what an import would do.
type SigmaResult struct {
	ID       string   `json:"id,omitempty"` // once imported
	Name     string   `json:"name"`
	Author   string   `json:"author"`
	Severity string   `json:"severity"`
	Log      string   `json:"log"`
	Warnings []string `json:"warnings"`
	Events   int      `json:"events"`  // stored events of its kind, from the last 7 days
	Matches  int      `json:"matches"` // of those
	Examples []string `json:"examples"`
}

// TrySigma reads a rule and matches it against the stored events.
func TrySigma(ctx context.Context, s *store.Store, source string) (SigmaResult, error) {
	r, rule, err := fromSigma(source)
	if err != nil {
		return SigmaResult{}, InputError{err.Error()}
	}
	result := SigmaResult{Name: r.Name, Author: author(rule), Severity: r.Severity, Log: r.Match.Log,
		Warnings: append([]string{}, rule.Warnings...), Examples: []string{}}
	count := func(matched bool, what string) {
		result.Events++
		if !matched {
			return
		}
		result.Matches++
		if len(result.Examples) < sigmaExamples && !slices.Contains(result.Examples, what) {
			result.Examples = append(result.Examples, what)
		}
	}
	since := time.Now().Add(-sigmaTried)
	if r.Kind == KindSigmaWeb {
		events, err := s.Records(ctx, store.Records{Kind: r.Match.Log, From: since})
		if err != nil {
			return result, err
		}
		for _, e := range events {
			count(rule.Matches(webFields(e)), clip(fmt.Sprintf("%s %s %d from %s", e.Method, webFields(e)["uri"], e.Status, e.Source), 300))
		}
		return result, nil
	}
	for after := int64(0); ; {
		events, err := s.HostEvents(ctx, after, sigmaPage)
		if err != nil {
			return result, err
		}
		for _, e := range events {
			after = e.ID
			if fields, ok := hostFields(rule.Category, e); ok && !e.Time.Before(since) {
				count(rule.Matches(fields), e.Machine+": "+sigmaDid(rule, e))
			}
		}
		if len(events) < sigmaPage {
			return result, nil
		}
	}
}

// ImportSigma saves a rule, switched off. Importing a rule again, by its Sigma
// id, replaces the rule with the new one, keeping its exceptions.
func ImportSigma(ctx context.Context, s *store.Store, source string) (string, error) {
	r, rule, err := fromSigma(source)
	if err != nil {
		return "", InputError{err.Error()}
	}
	saved, err := Catalog(ctx, s)
	if err != nil {
		return "", err
	}
	note := "Imported from Sigma"
	for _, old := range saved {
		if !old.isSigma() {
			continue
		}
		was, err := compileSigma(old.Sigma)
		if err != nil || rule.ID == "" || was.ID != rule.ID {
			continue
		}
		if old.Sigma == source {
			return old.ID, nil
		}
		r.ID, r.Enabled, r.Exempt, note = old.ID, false, old.Exempt, "Imported again, and switched off until it is checked"
	}
	if r.ID == "" {
		r.ID = newID("sigma "+r.Name, saved)
	}
	if err := r.Validate(); err != nil {
		return "", InputError{err.Error()}
	}
	return r.ID, store1(ctx, s, r, Tests{}, note)
}
