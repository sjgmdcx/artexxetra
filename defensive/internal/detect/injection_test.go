package detect

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// All traffic here is constructed.

func TestInjectionProbingIsDetected(t *testing.T) {
	tests := map[string][]string{
		"one parameter, disguised in different ways": {"id=1%27", "id=1%2527%2520or%25201%253d1", "id=1/**/UnIoN/**/SeLeCt/**/1,2", "id=1+AND+SLEEP(5)"},
		"script in a search box":                     {"q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "q=%22%3E%3Csvg+onload%3Dalert(1)%3E", "q=%26lt%3Bimg+src%3Dx+onerror%3Dalert(1)%26gt%3B"},
		"files outside the site":                     {"file=../../../../etc/passwd", "file=%2e%2e%2f%2e%2e%2fetc%2fpasswd", "file=php://filter/resource=index"},
		"commands and templates":                     {"host=127.0.0.1%3Bid", "host=127.0.0.1%7Ccat+/etc/hosts", "host=%7B%7B7*7%7D%7D"},
		"once each on many parameters":               {"a=1%27", "b=1%27", "c=1%27", "d=1%27", "e=1%27", "f=1%27", "g=1%27", "h=1%27", "i=1%27"},
	}
	for name, queries := range tests {
		t.Run(name, func(t *testing.T) {
			var tr traffic
			for i, q := range queries {
				tr.request(time.Duration(i)*time.Minute, "192.0.2.1", "GET", "/item", q, 200)
			}
			got := tr.by(t, injection)
			if len(got) != 1 || got[0].Count < 3 || len(got[0].Examples) < 3 || len(got[0].Found) == 0 {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestOrdinaryValuesStayQuiet(t *testing.T) {
	var tr traffic
	for i, value := range []string{"O'Brien", "D'Angelo", "rock 'n' roll", "the 80's", "Tom & Jerry", "cats and dogs", "salt or pepper",
		"union members select a new chair", "1 or 2 bedrooms", "order by 5pm", "group by 2", "a<b and c>d", "<3", "5' 10\"", "50% off", "sleep (8 hours)",
		"C++; id cards", "fish; cat food", "R&D | sales", "../images", "{{name}}", "$100", "it's 2 and it's fine", "select your size", "drop-leaf table",
		"https://example.com/a?b=c", "dave@example.com", "2026-12-24T19:13:12Z", "-- not a comment", "12'", "he said \"go\""} {
		for k := range 2 {
			tr.request(time.Duration(i*2+k)*time.Second, "192.0.2.1", "GET", "/search", "q="+url.QueryEscape(value), 200)
		}
	}
	// One odd value on its own is not probing, however often it is sent.
	for i := range 50 {
		tr.request(time.Duration(i)*time.Second, "192.0.2.2", "GET", "/search", "q=1%27", 200)
	}
	if got := tr.detections(t); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

func TestSavedTestsDropOrdinaryValues(t *testing.T) {
	got := kinds[injection].keepQuery("name=Sam+Jones&id=1%27&email=sam%40example.com")
	if strings.Contains(got, "Sam") || strings.Contains(got, "example") || !strings.Contains(got, "id=1%27") {
		t.Errorf("kept %s", fmt.Sprintf("%q", got))
	}
}
