package intel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	taxiiType = "application/taxii+json;version=2.1"
	maxPages  = 1000
)

// Collection is one collection of a TAXII 2.1 server.
type Collection struct {
	url    *url.URL
	client *http.Client
	// Token is sent as a bearer token, or else User and Password.
	Token, User, Password string
	after                 string // the newest addition already read
}

// NewCollection takes the address of a collection, such as
// https://opencti.example/taxii2/root/collections/1234/.
func NewCollection(address string) (*Collection, error) {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || !strings.Contains(u.Path, "/collections/") {
		return nil, errors.New("give the address of a TAXII collection, ending in /collections/ and its id")
	}
	// Credentials and what you watch for must not cross a network in the clear.
	if u.Scheme != "https" && !(u.Scheme == "http" && local(u.Hostname())) {
		return nil, errors.New("the TAXII address must start with https://")
	}
	if u.User != nil {
		return nil, errors.New("give TAXII credentials in the environment, not in the address")
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	client := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return &Collection{url: u, client: client}, nil
}

func local(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// Name says which server the collection is on.
func (c *Collection) Name() string {
	host, _, err := net.SplitHostPort(c.url.Host)
	if err != nil {
		host = c.url.Host
	}
	return host
}

// Fetch returns what was added to the collection since the last call that
// Keep confirmed, and keep to call once it has been saved.
func (c *Collection) Fetch(ctx context.Context) (feed Feed, keep func(), err error) {
	after, next := c.after, ""
	newest := after
	for page := 0; ; page++ {
		if page == maxPages {
			return Feed{}, nil, fmt.Errorf("more than %d pages", maxPages)
		}
		u := c.url.JoinPath("objects/")
		// A limit is optional, but the OASIS reference server fails the second
		// page without one.
		q := url.Values{"match[type]": {"indicator"}, "limit": {"500"}}
		if after != "" {
			q.Set("added_after", after)
		}
		if next != "" {
			q.Set("next", next)
		}
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return Feed{}, nil, err
		}
		req.Header.Set("Accept", taxiiType)
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		} else if c.User != "" {
			req.SetBasicAuth(c.User, c.Password)
		}
		res, err := c.client.Do(req)
		if err != nil {
			return Feed{}, nil, err
		}
		if res.StatusCode != http.StatusOK {
			res.Body.Close()
			return Feed{}, nil, fmt.Errorf("the TAXII server answered %s", res.Status)
		}
		e, err := decode(res.Body)
		res.Body.Close()
		if err != nil {
			return Feed{}, nil, err
		}
		feed.add(e.Objects)
		if last := res.Header.Get("X-TAXII-Date-Added-Last"); last != "" {
			newest = last
		}
		if !e.More {
			break
		}
		if e.Next == "" {
			return Feed{}, nil, errors.New("the TAXII server says there is more, but not where")
		}
		next = e.Next
	}
	return feed, func() { c.after = newest }, nil
}
