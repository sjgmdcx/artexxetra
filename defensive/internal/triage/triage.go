// Package triage asks a language model what to make of an alert, and can pass a
// case the model is stuck on to a stronger one. A model is
// given only facts this program worked out, and no tools. It can give an
// opinion and nothing else: the alert's severity stays what the rules set, and
// nothing is blocked, closed or changed.
package triage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

const (
	maxTokens = 16000
)

// How long each model is given. A first model is given less when there is a
// stronger one to pass the case to.
var (
	patience     = time.Minute
	longPatience = 3 * time.Minute
)

// Longest is the longest one opinion can take.
const Longest = 4*time.Minute + 30*time.Second

var verdicts = []string{"likely-attack", "likely-benign", "unclear"}

// ErrBusy means another alert is being looked at.
var ErrBusy = errors.New("another alert is being looked at")

// Error is a failure that can be shown to a person.
type Error string

func (e Error) Error() string { return string(e) }

// Triage asks a model about alerts, one at a time, so that a run of requests
// can't run up a bill unseen.
type Triage struct {
	store      *store.Store
	client     anthropic.Client
	model      string
	stronger   string // asked when model is stuck, or empty
	neverBlock []netip.Prefix
	busy       chan struct{}
}

// New returns a Triage that uses model, and stronger, if not empty, when model
// is stuck. The key comes from the environment, as the SDK reads it.
func New(s *store.Store, model, stronger string, neverBlock []netip.Prefix, options ...option.RequestOption) *Triage {
	return &Triage{store: s, client: anthropic.NewClient(options...), model: model, stronger: stronger, neverBlock: neverBlock,
		busy: make(chan struct{}, 1)}
}

// Point is one thing the model says, and the facts it says it from.
type Point struct {
	Claim string `json:"claim"`
	Facts []Fact `json:"facts"`
}

// Result is an opinion on an alert.
type Result struct {
	Model   string `json:"model"`
	Verdict string `json:"verdict"`
	// Floor is the severity the rules set. Severity is what the model suggests,
	// and is never lower.
	Floor    string  `json:"floor"`
	Severity string  `json:"severity"`
	Summary  string  `json:"summary"`
	Points   []Point `json:"points"`
	Next     string  `json:"next"`
	// Passed says why the stronger model was asked too, or is empty.
	Passed string `json:"passed,omitempty"`
}

// answer is what the model is asked to send back.
type answer struct {
	Verdict  string `json:"verdict"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
	Points   []struct {
		Claim string   `json:"claim"`
		Cites []string `json:"cites"`
	} `json:"points"`
	Next string `json:"next"`
}

const instructions = `You help a defender decide what to make of one security alert.

You are given numbered facts that the detection program worked out. They contain no text from logs or from the attacker: addresses, accounts, machines and sites appear only as labels such as "source 1". Do not guess what they stand for, and do not invent events, paths, names or commands that the facts do not state.

Give your verdict on whether this is an attack, the severity you would give it, a short summary, up to six points that support your verdict, and the one next step a person should take. Each point must cite, by ID, the facts it rests on. If the facts are too thin to judge, say the verdict is unclear and what a person should look at.

You cannot act: you have no tools, and your answer changes nothing. A person reads it and decides.`

func schema() map[string]any {
	text := map[string]any{"type": "string"}
	object := func(properties map[string]any, required ...string) map[string]any {
		return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
	}
	point := object(map[string]any{"claim": text, "cites": map[string]any{"type": "array", "items": text}}, "claim", "cites")
	return object(map[string]any{
		"verdict":  map[string]any{"type": "string", "enum": verdicts},
		"severity": map[string]any{"type": "string", "enum": detect.Severities},
		"summary":  text,
		"points":   map[string]any{"type": "array", "items": point},
		"next":     text,
	}, "verdict", "severity", "summary", "points", "next")
}

// fallsBack reports whether the model accepts another taking over when it
// declines. Security questions are sometimes declined by mistake.
func fallsBack(model string) bool {
	return slices.Contains([]string{"claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-6", "claude-opus-5-5", "claude-opus-5",
		"claude-sonnet-5-6", "claude-sonnet-5-5"}, model)
}

// Ask looks at one alert, and notes the opinion on its case. It reports whether
// there is such an alert.
func (t *Triage) Ask(ctx context.Context, id int64) (Result, bool, error) {
	select {
	case t.busy <- struct{}{}:
		defer func() { <-t.busy }()
	default:
		return Result{}, false, ErrBusy
	}
	known, alert, ok, err := facts(ctx, t.store, id, t.neverBlock)
	if err != nil || !ok {
		return Result{}, false, err
	}
	list, err := json.Marshal(known)
	if err != nil {
		return Result{}, false, err
	}
	result, err := t.opinion(ctx, known, list, alert.Severity)
	var shown Error
	if errors.As(err, &shown) {
		return Result{}, true, shown
	}
	if err != nil {
		return Result{}, true, err
	}
	if ok, err := t.store.Triaged(ctx, id, result.note()); err != nil || !ok {
		return Result{}, ok, err
	}
	return result, true, nil
}

// opinion asks the first model and, when that one is stuck, the stronger one.
func (t *Triage) opinion(ctx context.Context, known []Fact, list []byte, floor int) (Result, error) {
	wait := longPatience
	if t.stronger != "" {
		wait = patience
	}
	first, stuck, err := t.one(ctx, t.model, wait, known, list, floor)
	if err == nil && first.Verdict == "unclear" {
		stuck = "was unsure"
	}
	if t.stronger == "" || stuck == "" || ctx.Err() != nil {
		return first, err
	}
	second, _, again := t.one(ctx, t.stronger, longPatience, known, list, floor)
	switch {
	case again == nil:
		second.Passed = t.model + " " + stuck
		return second, nil
	case err == nil:
		// An unsure answer is still an answer.
		first.Passed = t.stronger + " was asked too, and gave no answer that could be used"
		return first, nil
	}
	return Result{}, Error(fmt.Sprintf("%s %s. %s was then asked. %s", t.model, stuck, t.stronger, again))
}

// one asks one model about an alert. When it fails in a way another model might
// not, stuck says how.
func (t *Triage) one(ctx context.Context, model string, wait time.Duration, known []Fact, list []byte, floor int) (result Result, stuck string, err error) {
	text, answered, stuck, err := t.send(ctx, model, wait, instructions, "Facts about the alert, as JSON:\n"+string(list), schema())
	if err != nil {
		return Result{}, stuck, err
	}
	result, err = check(text, known, floor)
	if err != nil {
		return Result{}, "gave an answer that could not be used", Error("The model's answer was not used: " + err.Error() + ".")
	}
	result.Model = answered
	return result, "", nil
}

// send asks one model for an answer in the shape of the schema. A wrong key or
// model name is not a way to be stuck: it needs mending, and must not be hidden
// by a dearer model.
func (t *Triage) send(ctx context.Context, model string, wait time.Duration, system, user string, shape map[string]any) (text, answered, stuck string, err error) {
	params := anthropic.BetaMessageNewParams{
		Model:     anthropic.Model(model),
		MaxTokens: maxTokens,
		System:    []anthropic.BetaTextBlockParam{{Text: system}},
		Messages:  []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(user))},
		OutputConfig: anthropic.BetaOutputConfigParam{
			Effort: anthropic.BetaOutputConfigEffortMedium,
			Format: anthropic.BetaJSONOutputFormatParam{Schema: shape},
		},
	}
	if fallsBack(model) {
		params.Betas = []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01}
		params.Fallbacks = anthropic.BetaFallbacksParamOfDefault()
	}
	asking, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	message, err := t.client.Beta.Messages.New(asking, params)
	if err != nil {
		var refused *anthropic.Error
		if !errors.As(err, &refused) {
			return "", "", "did not answer", Error("The model service did not answer.")
		}
		if refused.StatusCode == 429 || refused.StatusCode >= 500 {
			stuck = "could not be reached"
		}
		return "", "", stuck, Error(fmt.Sprintf("The model service answered %d. Check the key and the model's name.", refused.StatusCode))
	}
	switch message.StopReason {
	case anthropic.BetaStopReasonEndTurn:
	case anthropic.BetaStopReasonRefusal:
		return "", "", "declined", Error("The model declined to look at this.")
	default:
		return "", "", "gave an unfinished answer", Error("The model's answer was cut short or was not in the form asked for.")
	}
	var out strings.Builder
	for _, content := range message.Content {
		if content.Type == "text" {
			out.WriteString(content.Text)
		}
	}
	return out.String(), string(message.Model), "", nil
}

// Read asks the model about a text, and the stronger one when the first is
// stuck or use turns its answer down. It returns the model that answered and why
// the second was asked.
func (t *Triage) Read(ctx context.Context, system, user string, shape map[string]any, use func(text string) error) (model, passed string, err error) {
	select {
	case t.busy <- struct{}{}:
		defer func() { <-t.busy }()
	default:
		return "", "", ErrBusy
	}
	ask := func(model string, wait time.Duration) (string, string, error) {
		text, answered, stuck, err := t.send(ctx, model, wait, system, user, shape)
		if err == nil {
			if err = use(text); err != nil {
				return "", "gave an answer that could not be used", Error("The model's answer was not used: " + err.Error() + ".")
			}
		}
		return answered, stuck, err
	}
	wait := longPatience
	if t.stronger != "" {
		wait = patience
	}
	answered, stuck, err := ask(t.model, wait)
	if t.stronger == "" || stuck == "" || ctx.Err() != nil {
		return answered, "", err
	}
	answered, _, err = ask(t.stronger, longPatience)
	return answered, t.model + " " + stuck, err
}

// check reads the model's answer and takes nothing on trust: the words must be
// among those allowed, every point must cite facts that were given, and the
// severity is never below what the rules set.
func check(text string, known []Fact, floor int) (Result, error) {
	var a answer
	if err := json.Unmarshal([]byte(text), &a); err != nil {
		return Result{}, errors.New("it could not be read")
	}
	suggested := slices.Index(detect.Severities, a.Severity)
	switch {
	case !slices.Contains(verdicts, a.Verdict) || suggested < 0:
		return Result{}, errors.New("it used a verdict or severity there is not")
	case len(a.Points) == 0 || len(a.Points) > 10:
		return Result{}, errors.New("it gave no points to support the verdict, or too many")
	}
	floor = min(max(floor, 0), len(detect.Severities)-1)
	result := Result{Verdict: a.Verdict, Floor: detect.Severities[floor], Severity: detect.Severities[max(floor, suggested)],
		Summary: tidy(a.Summary, 800), Next: tidy(a.Next, 300)}
	for _, p := range a.Points {
		point := Point{Claim: tidy(p.Claim, 400)}
		for _, id := range p.Cites {
			i := slices.IndexFunc(known, func(f Fact) bool { return f.ID == id })
			if i < 0 {
				return Result{}, errors.New("it cited a fact it was not given")
			}
			point.Facts = append(point.Facts, known[i])
		}
		if len(point.Facts) == 0 || point.Claim == "" {
			return Result{}, errors.New("a point cites no fact")
		}
		result.Points = append(result.Points, point)
	}
	if result.Summary == "" {
		return Result{}, errors.New("it has no summary")
	}
	return result, nil
}

// tidy makes one line of the model's text, of at most so many characters.
func tidy(text string, most int) string {
	text = strings.Join(strings.FieldsFunc(text, func(c rune) bool { return unicode.IsSpace(c) || !unicode.IsPrint(c) }), " ")
	if runes := []rune(text); len(runes) > most {
		return string(runes[:most-1]) + "…"
	}
	return text
}

// note is the opinion as it is kept on the case.
func (r Result) note() string {
	lines := []string{fmt.Sprintf("%s says %s. Suggested severity %s, the rules set %s. %s", r.Model,
		strings.ReplaceAll(r.Verdict, "-", " "), r.Severity, r.Floor, r.Summary)}
	if r.Passed != "" {
		lines[0] += " (" + r.Passed + ".)"
	}
	for _, p := range r.Points {
		cited := []string{}
		for _, f := range p.Facts {
			cited = append(cited, f.ID+": "+f.Text)
		}
		lines = append(lines, "- "+p.Claim+" ("+strings.Join(cited, " ")+")")
	}
	return strings.Join(append(lines, "Next: "+r.Next), "\n")
}
