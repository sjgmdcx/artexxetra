package detect

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Access control abuse is one account reaching for records that are not its
// own (ATT&CK T1190, T1078). We don't know who owns a record, so three signs
// stand in for it: the application refusing, an account walking along record
// numbers, and an account using records that until then only one other account
// had used. The last two succeeded, so they rank higher.
//
// The limits come from reasoning about ordinary use. They have not been tuned on
// a lab run.
const (
	refusedRecords = "refused-records"
	walkingRecords = "walking-records"
	othersRecords  = "others-records"
)

func accessRules() []Rule {
	app := func(result string) Match { return Match{Log: "app", Result: result} }
	return []Rule{
		{ID: refusedRecords, Name: "Refused other records", Kind: KindCount, Enabled: true, Severity: "medium", Technique: "T1190",
			Next:  "Check whether this account reached any of them, and why it was trying.",
			Match: app(event.Denied), Per: "account", Count: "objects", Window: 600, Threshold: 5},
		{ID: walkingRecords, Name: "Walking through record numbers", Kind: walkingRecords, Enabled: true, Severity: "medium", Technique: "T1190",
			Next:  "Check that the account was entitled to the records on the Succeeded list.",
			Match: app(event.Success), Per: "host", Count: "objects", Window: 600, Threshold: 15},
		{ID: othersRecords, Name: "Using other accounts' records", Kind: othersRecords, Enabled: true, Severity: "high", Technique: "T1078",
			Next:  "Check that the account was entitled to the records on the Succeeded list. If not, end its sessions and fix the check.",
			Match: app(event.Success), Per: "host", Count: "objects", Window: 24 * 3600, Threshold: 5},
	}
}

// numbered is a record with a number, such as order/17.
var numbered = regexp.MustCompile(`^(.*?)([0-9]{1,18})$`)

// neighbours returns the records that have another of their kind right beside
// them among those the account used.
func neighbours(events []store.Record) map[string]bool {
	type record struct {
		kind   string
		number int64
	}
	used := map[record]string{}
	for _, e := range events {
		if m := numbered.FindStringSubmatch(e.Object); m != nil {
			n, _ := strconv.ParseInt(m[2], 10, 64)
			used[record{m[1], n}] = e.Object
		}
	}
	beside := map[string]bool{}
	for r, object := range used {
		_, below := used[record{r.kind, r.number - 1}]
		_, above := used[record{r.kind, r.number + 1}]
		if below || above {
			beside[object] = true
		}
	}
	return beside
}

// objects lists some of the records in an episode.
func objects(found *episode) {
	found.found = []string{}
	for _, e := range found.events {
		if len(found.found) < maxSamples && !slices.Contains(found.found, e.Object) {
			found.found = append(found.found, e.Object)
		}
	}
}

// perAccount judges each account's records after looking at everyone's. A record
// that three or more accounts use, such as a product page, is shared and left out.
func perAccount(r Rule, events []store.Record, counts func(users []string, e store.Record) bool,
	prepare func([]store.Record) []store.Record) (episodes []episode, peak int) {
	users := map[string][]string{} // who has used each record, the first two or three
	kept := map[string][]store.Record{}
	var accounts []string
	for _, e := range events {
		if e.Object == "" || e.User == "" {
			continue
		}
		seen := users[e.Object]
		if !slices.Contains(seen, e.User) && len(seen) < 3 {
			seen = append(seen, e.User)
			users[e.Object] = seen
		}
		if counts(seen, e) {
			if kept[e.User] == nil {
				accounts = append(accounts, e.User)
			}
			kept[e.User] = append(kept[e.User], e)
		}
	}
	for _, account := range accounts {
		own := slices.DeleteFunc(kept[account], func(e store.Record) bool { return len(users[e.Object]) > 2 })
		if prepare != nil {
			own = prepare(own)
		}
		found, most := slide(own, time.Duration(r.Window)*time.Second, r.Threshold, func(_ int, e store.Record) []any {
			return []any{e.Object}
		})
		for i := range found {
			found[i].user = account
			objects(&found[i])
		}
		episodes, peak = append(episodes, found...), max(peak, most)
	}
	return episodes, peak
}

func walkingEpisodes(r Rule, events []store.Record) ([]episode, int) {
	return perAccount(r, events, func([]string, store.Record) bool { return true }, func(own []store.Record) []store.Record {
		beside := neighbours(own)
		return slices.DeleteFunc(own, func(e store.Record) bool { return !beside[e.Object] })
	})
}

// othersEpisodes reads a whole site's events, in time order. A record belongs to
// the first account seen to use it.
func othersEpisodes(r Rule, events []store.Record) ([]episode, int) {
	return perAccount(r, events, func(users []string, e store.Record) bool { return users[0] != e.User }, nil)
}

func init() {
	used := func(e store.Record) bool { return e.Object != "" }
	kinds[walkingRecords] = kind{episodes: walkingEpisodes, relevant: used, actor: "account", counted: "records with neighbouring numbers", foundAs: "Succeeded"}
	kinds[othersRecords] = kind{episodes: othersEpisodes, relevant: used, actor: "account",
		counted: "records that only one other account had used", foundAs: "Succeeded"}
	practices[refusedRecords] = func(p *practiceSet) {
		for i := range 30 {
			p.app(true, time.Duration(i)*2*time.Second, "203.0.113.60", "mallory", "read", fmt.Sprintf("order/%d", 500+i), "denied")
		}
		normalRecordUse(p)
	}
	practices[walkingRecords] = func(p *practiceSet) {
		for i := range 40 {
			p.app(true, time.Duration(i)*3*time.Second, "203.0.113.61", "mallory", "read", fmt.Sprintf("invoice/%d", 700+i), "success")
		}
		normalRecordUse(p)
	}
	practices[othersRecords] = func(p *practiceSet) {
		normalRecordUse(p)
		for i := range 8 {
			p.app(true, time.Hour+time.Duration(i)*time.Minute, "203.0.113.62", "mallory", "read", fmt.Sprintf("order/%d", i*100+1), "success")
		}
	}
}

// normalRecordUse is people reading their own orders and a shared price list.
func normalRecordUse(p *practiceSet) {
	for v := range 8 {
		source, user := fmt.Sprintf("198.51.100.%d", v+1), fmt.Sprintf("shopper%d", v)
		for i := range 4 {
			p.app(false, time.Duration(v*60+i)*time.Second, source, user, "read", fmt.Sprintf("order/%d", v*100+i*3+1), "success")
			p.app(false, time.Duration(v*60+i+10)*time.Second, source, user, "read", "pricelist/1", "success")
		}
		p.app(false, time.Duration(v)*time.Minute, source, user, "read", "order/999999", "denied")
	}
}
