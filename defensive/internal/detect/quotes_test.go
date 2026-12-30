package detect

import (
	"net/url"
	"testing"
	"time"
)

// All traffic here is constructed.

func TestQuoteChecksAreDetected(t *testing.T) {
	tests := map[string][]string{
		"text, nothing found":     {"shoes", "shoes'", `shoes"`},
		"number, nothing found":   {"7", "7'", "7-", `7"`},
		"sums, no lone quote":     {"7", "7-", "7-0"},
		"stops when confirmed":    {"7", "7'", "7''", "7'", "7''"},
		"repaired by joining":     {"shoes", "shoes'", "shoes'||'"},
		"repaired by adding":      {"shoes", "shoes'", "shoes'+'"},
		"repaired by a space":     {"shoes", "shoes'", "shoes' '"},
		"double quote was enough": {"shoes", `shoes"`, `shoes""`},
	}
	for name, values := range tests {
		t.Run(name, func(t *testing.T) {
			var tr traffic
			for i, v := range values {
				tr.request(time.Duration(i)*time.Second, "192.0.2.1", "GET", "/item", "id="+url.QueryEscape(v), 200)
			}
			if got := tr.by(t, quoteProbing); len(got) != 1 || len(got[0].Examples) < 2 {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestOrdinaryQuotesStayQuiet(t *testing.T) {
	var tr traffic
	// A search box sending each keystroke, sizes, names and dates.
	for i, v := range []string{"O", "O'", "O'B", "O'Brien", "12'", "5' 10\"", "2026", "2026-", "2026-1", "2026-12-", "2026-12-0",
		"7", "8'", "the 80's", "3-", "3-0"} {
		tr.request(time.Duration(i)*time.Second, "192.0.2.1", "GET", "/search", "q="+url.QueryEscape(v), 200)
	}
	// The same ending on different parameters, or from different people.
	tr.request(time.Minute, "192.0.2.2", "GET", "/search", "a=1%27&b=1%22", 200)
	tr.request(time.Minute, "192.0.2.3", "GET", "/search", "q=9%27", 200)
	tr.request(time.Minute, "192.0.2.4", "GET", "/search", "q=9%22", 200)
	if got := tr.by(t, quoteProbing); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}
