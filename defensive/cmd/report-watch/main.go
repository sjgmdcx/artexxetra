// Command report-watch prints published threat reports about ARTEX that are not
// already recorded. It only reads news feeds.
//
// Feed content is untrusted. Titles are reduced to plain characters, and a link
// is only kept when it points at the site that published the feed.
package main

import (
	"bufio"
	"encoding/xml"
	"flag"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

type feed struct{ url, site string }

// Vendor and government research first, then two news sites to catch the rest.
var feeds = []feed{
	{"https://www.microsoft.com/en-us/security/blog/feed/", "microsoft.com"},
	{"https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/", "cloud.google.com"},
	{"https://unit42.paloaltonetworks.com/feed/", "unit42.paloaltonetworks.com"},
	{"https://blog.talosintelligence.com/rss/", "talosintelligence.com"},
	{"https://research.checkpoint.com/feed/", "checkpoint.com"},
	{"https://www.crowdstrike.com/en-us/blog/feed", "crowdstrike.com"},
	{"https://blog.cloudflare.com/rss/", "blog.cloudflare.com"},
	{"https://aws.amazon.com/blogs/security/feed/", "aws.amazon.com"},
	{"https://www.elastic.co/security-labs/rss/feed.xml", "elastic.co"},
	{"https://www.cisa.gov/cybersecurity-advisories/all.xml", "cisa.gov"},
	{"https://www.bleepingcomputer.com/feed/", "bleepingcomputer.com"},
	{"https://feeds.feedburner.com/TheHackersNews", "thehackernews.com"},
}

// Names are matched as whole words. Short or ordinary words from the list of
// builds, such as TEST or LUCK, are left out.
var subject = regexp.MustCompile(`(?i)\b(artex|antifox|scopeweaver|agentic offensive framework)`)

// Items covers RSS (channel/item) and Atom (entry).
type document struct {
	RSS  []item `xml:"channel>item"`
	Atom []item `xml:"entry"`
}

type item struct {
	Title string `xml:"title"`
	Links []struct {
		Href string `xml:"href,attr"`
		Rel  string `xml:"rel,attr"`
		Text string `xml:",chardata"`
	} `xml:"link"`
	PubDate     string `xml:"pubDate"`
	Published   string `xml:"published"`
	Updated     string `xml:"updated"`
	Description string `xml:"description"`
	Summary     string `xml:"summary"`
	Content     string `xml:"http://purl.org/rss/1.0/modules/content/ encoded"`
	AtomContent string `xml:"http://www.w3.org/2005/Atom content"`
}

type report struct{ title, url string }

func (i item) link() string {
	for _, l := range i.Links {
		if l.Rel != "" && l.Rel != "alternate" {
			continue
		}
		if l.Href != "" {
			return l.Href
		}
		if t := strings.TrimSpace(l.Text); t != "" {
			return t
		}
	}
	return ""
}

// date is zero when the feed gives none we can read.
func (i item) date() time.Time {
	for _, s := range []string{i.PubDate, i.Published, i.Updated} {
		for _, layout := range []string{time.RFC1123Z, time.RFC1123, time.RFC3339, "Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST", "Mon, 02 Jan 06 15:04:05 -0700"} {
			if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
				return t
			}
		}
	}
	return time.Time{}
}

// clean returns the link without its query and fragment, or "" if it is not a
// plain HTTPS address on the site.
func clean(link, site string) string {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" {
		return ""
	}
	if h := u.Hostname(); h != site && !strings.HasSuffix(h, "."+site) {
		return ""
	}
	u.RawQuery, u.Fragment = "", ""
	s := u.String()
	if len(s) > 300 || strings.ContainsAny(s, "()[]<>`'\"") {
		return ""
	}
	return s
}

var unsafe = regexp.MustCompile(`[^A-Za-z0-9 .,:;'?&/+-]+`)

func plain(s string) string {
	// Some feeds escape twice, which leaves entities such as &rsquo; behind.
	s = html.UnescapeString(s)
	s = strings.ReplaceAll(s, "’", "'")
	s = strings.Join(strings.Fields(unsafe.ReplaceAllString(s, " ")), " ")
	if len(s) > 150 {
		s = s[:150]
	}
	return s
}

// match returns the items in a feed that are about ARTEX and new since the
// cut-off. An item with no readable date is kept.
func match(r io.Reader, site string, since time.Time) ([]report, error) {
	var doc document
	d := xml.NewDecoder(r)
	d.Strict = false
	// Feeds here are UTF-8 or close enough for matching ASCII names.
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	if err := d.Decode(&doc); err != nil {
		return nil, err
	}
	items := append(doc.RSS, doc.Atom...)
	if len(items) == 0 {
		return nil, fmt.Errorf("no items")
	}
	var out []report
	for _, i := range items {
		if t := i.date(); !t.IsZero() && t.Before(since) {
			continue
		}
		if !subject.MatchString(strings.Join([]string{i.Title, i.Description, i.Summary, i.Content, i.AtomContent}, "\n")) {
			continue
		}
		if link := clean(i.link(), site); link != "" {
			out = append(out, report{plain(i.Title), link})
		}
	}
	return out, nil
}

func fetch(c *http.Client, f feed, since time.Time) ([]report, error) {
	req, err := http.NewRequest("GET", f.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "report-watch/1.0 (feed reader)")
	res, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	return match(io.LimitReader(res.Body, 20<<20), f.site, since)
}

// seen reads addresses already recorded, one or more per line in any text.
func seen(r io.Reader) map[string]bool {
	found := map[string]bool{}
	address := regexp.MustCompile(`https://[^\s()<>\[\]"'` + "`" + `]+`)
	s := bufio.NewScanner(r)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		for _, a := range address.FindAllString(s.Text(), -1) {
			found[strings.TrimRight(a, ".,")] = true
		}
	}
	return found
}

func main() {
	days := flag.Int("days", 14, "ignore items older than this")
	flag.Parse()

	known := seen(os.Stdin)
	since := time.Now().AddDate(0, 0, -*days)
	client := &http.Client{Timeout: 45 * time.Second}
	failed := 0
	for _, f := range feeds {
		reports, err := fetch(client, f, since)
		if err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "failed\t%s\t%v\n", f.url, err)
			continue
		}
		fmt.Fprintf(os.Stderr, "ok\t%s\t%d matching\n", f.url, len(reports))
		for _, r := range reports {
			if !known[r.url] {
				known[r.url] = true
				fmt.Printf("%s\t%s\n", r.url, r.title)
			}
		}
	}
	// Some sites block automated readers now and then. Half failing means
	// something is wrong, and a quiet run would hide it.
	if failed*2 > len(feeds) {
		fmt.Fprintf(os.Stderr, "%d of %d feeds failed\n", failed, len(feeds))
		os.Exit(1)
	}
}
