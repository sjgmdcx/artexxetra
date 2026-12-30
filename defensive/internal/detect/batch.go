package detect

import (
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// A batch check sends many altered values in one request, so one request tests
// many values at once (ATT&CK T1190). The values are split on commas or by
// repeating the parameter. ARTEX's batches hold up to 25 values. A request with
// three or more altered values on one parameter counts, and two such requests
// from one source within ten minutes are an episode.
//
// The limit is read from ARTEX's check, not from a lab run.
const (
	batchProbing = "batch-probing"
	batchMinimum = 3
)

func batchRules() []Rule {
	return []Rule{{ID: batchProbing, Name: "Batch of altered values", Kind: batchProbing, Enabled: true, Severity: "high", Technique: "T1190",
		Next:  "Check which values in the batch the application answered, and its errors at those times.",
		Match: Match{Log: "web"}, Per: "source", Count: "events", Window: 600, Threshold: 2}}
}

// alteredPiece is one value of a batch that carries a stray quote, a sum or code.
func alteredPiece(piece string) bool {
	if looksInjected(decode(piece)) {
		return true
	}
	for _, ending := range quoteEndings {
		if base, ok := strings.CutSuffix(piece, ending); ok && base != "" && !strings.HasSuffix(base, "'") && !strings.HasSuffix(base, `"`) {
			return true
		}
	}
	return false
}

// batch is the altered values sent to one parameter in one request.
type batch struct {
	at     string
	pieces []string
}

// batchesIn returns the parameters of one request that hold a batch.
func batchesIn(e store.Record) []batch {
	var names []string
	byName := map[string][]string{}
	for _, param := range strings.Split(e.Query, "&") {
		name, raw, ok := strings.Cut(param, "=")
		if !ok {
			continue
		}
		value, err := url.QueryUnescape(raw)
		if err != nil {
			continue
		}
		for _, piece := range strings.Split(value, ",") {
			if alteredPiece(piece) {
				if _, seen := byName[name]; !seen {
					names = append(names, name)
				}
				byName[name] = append(byName[name], piece)
			}
		}
	}
	var found []batch
	for _, name := range names {
		if len(byName[name]) >= batchMinimum {
			found = append(found, batch{e.Path + " " + name, byName[name]})
		}
	}
	return found
}

func batchEpisodes(r Rule, events []store.Record) ([]episode, int) {
	found, peak := slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(i int, e store.Record) []any {
		if len(batchesIn(e)) == 0 {
			return nil
		}
		return []any{i}
	})
	for i := range found {
		describeBatch(&found[i])
	}
	return merge(found), peak
}

func describeBatch(found *episode) {
	found.examples, found.found = []string{}, []string{}
	for _, e := range found.events {
		for _, b := range batchesIn(e) {
			for _, piece := range b.pieces {
				if len(found.examples) >= maxSamples {
					return
				}
				text := b.at + " = " + piece
				if len(text) > maxExample {
					text = strings.ToValidUTF8(text[:maxExample], "")
				}
				if !slices.Contains(found.examples, text) {
					found.examples = append(found.examples, text)
				}
			}
		}
	}
}

func init() {
	kinds[batchProbing] = kind{
		episodes: batchEpisodes,
		relevant: func(e store.Record) bool { return len(batchesIn(e)) > 0 },
		counted:  "requests with a batch",
		keepQuery: func(q string) string {
			var keep []string
			for _, param := range strings.Split(q, "&") {
				if _, raw, ok := strings.Cut(param, "="); ok {
					if value, err := url.QueryUnescape(raw); err == nil && slices.ContainsFunc(strings.Split(value, ","), alteredPiece) {
						keep = append(keep, param)
					}
				}
			}
			return strings.Join(keep, "&")
		},
	}
	practices[batchProbing] = func(p *practiceSet) {
		// Batches of four altered values, two requests from one address.
		for i, q := range []string{"id=7%27,8%27,9%27,10%27", "id=7-0,8-0,9-0,10-0"} {
			p.web(true, time.Duration(i)*40*time.Second, "203.0.113.60", "GET", "/product", q, 500)
		}
		// Lists of names and ids, which contain quotes and dashes but no altered values.
		for v, q := range []string{"name=O%27Brien,D%27Angelo,O%27Neil", "id=1,2,3,4,5", "q=rock+%27n%27+roll,jazz,blues"} {
			p.web(false, time.Duration(v)*time.Minute, "198.51.100.8", "GET", "/search", q, 200)
		}
	}
}
