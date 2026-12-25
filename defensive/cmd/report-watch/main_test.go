package main

import (
	"strings"
	"testing"
	"time"
)

var since = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func TestMatchRSS(t *testing.T) {
	const feed = `<rss xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel>
<item><title>New ARTEX build @someone [x](y)</title><link>https://www.example.com/a?utm=1</link><pubDate>Tue, 22 Dec 2026 10:00:00 +0000</pubDate></item>
<item><title>Body only</title><link>https://example.com/b</link><content:encoded>seen with AntiFox</content:encoded></item>
<item><title>Too old ARTEX</title><link>https://example.com/c</link><pubDate>Mon, 2 Nov 2026 10:00:00 GMT</pubDate></item>
<item><title>Unrelated vortex</title><link>https://example.com/d</link></item>
<item><title>ARTEX elsewhere</title><link>https://example.com.evil.test/e</link></item>
<item><title>ARTEX script</title><link>javascript:alert(1)</link></item>
</channel></rss>`
	got, err := match(strings.NewReader(feed), "example.com", since)
	if err != nil {
		t.Fatal(err)
	}
	want := []report{{"New ARTEX build someone x y", "https://www.example.com/a"}, {"Body only", "https://example.com/b"}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMatchAtom(t *testing.T) {
	const feed = `<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>ScopeWeaver notes</title>
<link rel="self" href="https://example.com/self"/><link rel="alternate" href="https://example.com/post"/>
<updated>2026-12-20T10:00:00Z</updated></entry></feed>`
	got, err := match(strings.NewReader(feed), "example.com", since)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].url != "https://example.com/post" {
		t.Fatalf("got %q", got)
	}
}

func TestMatchRejectsPageThatIsNotAFeed(t *testing.T) {
	if _, err := match(strings.NewReader("<html><body>blocked</body></html>"), "example.com", since); err == nil {
		t.Fatal("want an error")
	}
}

func TestSeen(t *testing.T) {
	got := seen(strings.NewReader("- [ ] Title: https://example.com/a\nSee [b](https://example.com/b), and https://example.com/c."))
	for _, u := range []string{"a", "b", "c"} {
		if !got["https://example.com/"+u] {
			t.Errorf("missing %s in %v", u, got)
		}
	}
}

func TestPlainDecodesEntities(t *testing.T) {
	if got := plain("PANDA&rsquo;s &lt;img&gt; `x`"); got != "PANDA's img x" {
		t.Fatalf("got %q", got)
	}
}
