package triage

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// MaxQuestion is the longest question a person may ask.
const MaxQuestion = 500

const answering = `You answer a defender's question about one security alert.

You are given numbered facts that the detection program worked out. They contain no text from logs or from the attacker: addresses, accounts, machines and sites appear only as labels such as "source 1". Do not guess what they stand for, and do not invent events, paths, names or commands that the facts do not state.

Answer the question briefly, and cite by ID the facts your answer rests on. If the facts don't answer it, say so, say what a person should look at, and cite nothing.

You cannot act: you have no tools, and your answer changes nothing.`

// Reply is a model's answer to a question about an alert. With no facts, it is
// not from the evidence.
type Reply struct {
	Model    string `json:"model"`
	Answer   string `json:"answer"`
	Facts    []Fact `json:"facts"`
	Passed   string `json:"passed,omitempty"`
	Question string `json:"question"`
}

// Question asks the model about one alert, and keeps both on its case. more are
// further facts in this program's own words, holding nothing from a log. It
// reports whether there is such an alert.
func (t *Triage) Question(ctx context.Context, id int64, question string, more []string) (Reply, bool, error) {
	known, _, ok, err := facts(ctx, t.store, id, t.neverBlock)
	if err != nil || !ok {
		return Reply{}, false, err
	}
	for _, text := range more {
		known = append(known, Fact{ID: "F" + strconv.Itoa(len(known)+1), Text: text})
	}
	list, err := json.Marshal(known)
	if err != nil {
		return Reply{}, false, err
	}
	text := map[string]any{"type": "string"}
	shape := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"answer", "cites"},
		"properties": map[string]any{"answer": text, "cites": map[string]any{"type": "array", "items": text}}}
	reply := Reply{Question: question, Facts: []Fact{}}
	model, passed, err := t.Read(ctx, answering, "Facts about the alert, as JSON:\n"+string(list)+"\n\nThe defender's question:\n"+question, shape,
		func(out string) error {
			var a struct {
				Answer string   `json:"answer"`
				Cites  []string `json:"cites"`
			}
			if err := json.Unmarshal([]byte(out), &a); err != nil {
				return errors.New("it could not be read")
			}
			cited := []Fact{}
			for _, id := range a.Cites {
				i := slices.IndexFunc(known, func(f Fact) bool { return f.ID == id })
				if i < 0 {
					return errors.New("it cited a fact it was not given")
				}
				cited = append(cited, known[i])
			}
			if a.Answer = tidy(a.Answer, 1500); a.Answer == "" {
				return errors.New("it gave no answer")
			}
			reply.Answer, reply.Facts = a.Answer, cited
			return nil
		})
	if err != nil {
		return Reply{}, true, err
	}
	reply.Model, reply.Passed = model, passed
	lines := []string{"Asked: " + tidy(question, MaxQuestion), model + " answered: " + reply.Answer}
	for _, f := range reply.Facts {
		lines = append(lines, "- "+f.ID+": "+f.Text)
	}
	if ok, err := t.store.Asked(ctx, id, strings.Join(lines, "\n")); err != nil || !ok {
		return Reply{}, ok, err
	}
	return reply, true, nil
}
