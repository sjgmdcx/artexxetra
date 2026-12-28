package sigma

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// node is part of a condition: a selection, or "and", "or" or "not" of others.
type node struct {
	op    string // "", and, or, not
	name  string
	parts []node
}

func (n node) eval(selection func(string) bool) bool {
	switch n.op {
	case "not":
		return !n.parts[0].eval(selection)
	case "and":
		return !slices.ContainsFunc(n.parts, func(p node) bool { return !p.eval(selection) })
	case "or":
		return slices.ContainsFunc(n.parts, func(p node) bool { return p.eval(selection) })
	}
	return selection(n.name)
}

// possible reports whether the condition can ever be met, given which
// selections can.
func (n node) possible(selection func(string) bool) bool {
	switch n.op {
	case "not":
		return true
	case "and":
		return !slices.ContainsFunc(n.parts, func(p node) bool { return !p.possible(selection) })
	case "or":
		return slices.ContainsFunc(n.parts, func(p node) bool { return p.possible(selection) })
	}
	return selection(n.name)
}

func (n node) walk(negated bool, visit func(name string, negated bool)) {
	if n.op == "" {
		visit(n.name, negated)
		return
	}
	for _, p := range n.parts {
		p.walk(negated != (n.op == "not"), visit)
	}
}

const maxDepth = 20

type parser struct {
	tokens     []string
	selections map[string]selection
	depth      int
}

func parseCondition(text string, selections map[string]selection) (node, error) {
	if strings.Contains(text, "|") {
		return node{}, errors.New("conditions that count are not supported. Make a counting rule instead")
	}
	p := &parser{tokens: strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(text)), selections: selections}
	n, err := p.or()
	if err == nil && len(p.tokens) > 0 {
		err = fmt.Errorf("the condition has %q where it shouldn't", p.tokens[0])
	}
	return n, err
}

func (p *parser) next(word string) bool {
	if len(p.tokens) > 0 && strings.EqualFold(p.tokens[0], word) {
		p.tokens = p.tokens[1:]
		return true
	}
	return false
}

func (p *parser) or() (node, error) { return p.joined("or", p.and) }

func (p *parser) and() (node, error) { return p.joined("and", p.one) }

func (p *parser) joined(op string, part func() (node, error)) (node, error) {
	first, err := part()
	if err != nil {
		return node{}, err
	}
	parts := []node{first}
	for p.next(op) {
		n, err := part()
		if err != nil {
			return node{}, err
		}
		parts = append(parts, n)
	}
	if len(parts) == 1 {
		return first, nil
	}
	return node{op: op, parts: parts}, nil
}

func (p *parser) one() (node, error) {
	if p.depth++; p.depth > maxDepth {
		return node{}, errors.New("the condition is nested too deeply")
	}
	defer func() { p.depth-- }()
	switch {
	case p.next("not"):
		n, err := p.one()
		return node{op: "not", parts: []node{n}}, err
	case p.next("("):
		n, err := p.or()
		if err == nil && !p.next(")") {
			err = errors.New("the condition has an open bracket")
		}
		return n, err
	case len(p.tokens) >= 3 && strings.EqualFold(p.tokens[1], "of") && (p.tokens[0] == "1" || strings.EqualFold(p.tokens[0], "all")):
		op, pattern := "or", p.tokens[2]
		if p.tokens[0] != "1" {
			op = "and"
		}
		p.tokens = p.tokens[3:]
		start, wild := strings.CutSuffix(pattern, "*")
		var names []string
		for name := range p.selections {
			// "them" leaves out names that start with an underscore.
			if pattern == "them" && !strings.HasPrefix(name, "_") || wild && strings.HasPrefix(name, start) || name == pattern {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			return node{}, fmt.Errorf("the condition names %q, which the rule lacks", pattern)
		}
		slices.Sort(names)
		n := node{op: op}
		for _, name := range names {
			n.parts = append(n.parts, node{name: name})
		}
		return n, nil
	case len(p.tokens) > 0:
		name := p.tokens[0]
		if _, ok := p.selections[name]; !ok {
			return node{}, fmt.Errorf("the condition names %q, which the rule lacks", name)
		}
		p.tokens = p.tokens[1:]
		return node{name: name}, nil
	}
	return node{}, errors.New("the condition is missing or unfinished")
}
