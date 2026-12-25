package detect

import "github.com/sjgmdcx/artexxetra/defensive/internal/store"

// kind is a built-in way of judging events, beyond counting them.
type kind struct {
	// episodes judges one group's events, which match the rule and are in time
	// order. It also returns how close they came to the limit.
	episodes func(Rule, []store.Record) ([]episode, int)
	// relevant picks the new events that are worth looking back from. Nil means all.
	relevant func(store.Record) bool
	// relevantTo does the same when it depends on how the rule is set.
	relevantTo func(Rule, store.Record) bool
	query      func(*store.Records) // narrows what is looked back over
	counted    string               // what the limit counts, in words
	foundAs    string               // the heading for what the attacker got
	actor      string               // for a rule about a whole site, who it blames: source or account
	// keepQuery returns what a saved test keeps of a query string. Nil keeps nothing.
	keepQuery func(string) string
}

var kinds = map[string]kind{}
