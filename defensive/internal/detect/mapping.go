package detect

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Before attacking an API, an attacker maps it: they look for the documents that
// describe it, ask GraphQL for its schema, and try each address with other
// methods (ATT&CK T1595.002). Developers and their tools fetch documents that
// are there, and use methods that work, so only refusals are counted.
//
// The limits come from reasoning about ARTEX v0.7.2's API guide and ordinary
// use. They have not been tuned on a lab run.
const (
	apiDocuments = "api-documents"
	apiMethods   = "api-methods"
)

func mappingRules() []Rule {
	return []Rule{
		{ID: apiDocuments, Name: "Looking for API documents", Kind: apiDocuments, Enabled: true, Severity: "low", Technique: "T1595.002",
			Next:  "Check that your API documents and GraphQL schema are not public unless you mean them to be.",
			Match: Match{Log: "web"}, Per: "source", Count: "paths", Window: 600, Threshold: 4},
		{ID: apiMethods, Name: "Trying methods an API refuses", Kind: apiMethods, Enabled: true, Severity: "low", Technique: "T1595.002",
			Next:  "Check what these addresses allow to someone who is not signed in.",
			Match: Match{Log: "web"}, Per: "source", Count: "paths", Window: 600, Threshold: 6},
	}
}

// The names that API documents are usually published under.
var apiDocument = regexp.MustCompile(`(?i)(?:^|/)(?:(?:openapi|swagger)(?:[-_]?(?:ui|resources|config))?(?:\.(?:json|ya?ml|html))?|(?:v[0-9]+/)?api[-_]docs(?:\.(?:json|ya?ml))?|redoc|graphiql|graphql/schema(?:\.(?:json|graphql))?|api/schema(?:\.(?:json|ya?ml))?)/?$`)

// introspection reports whether a query string asks GraphQL to describe itself.
// A schema asked for in a request body does not show in a web log.
func introspection(query string) bool {
	decoded, err := url.QueryUnescape(query)
	if err != nil {
		decoded = query
	}
	return strings.Contains(decoded, "__schema") || strings.Contains(decoded, "__type(")
}

func refused(status int) bool { return status >= 400 && status != 429 }

func soughtDocument(e store.Record) bool {
	return introspection(e.Query) || refused(e.Status) && apiDocument.MatchString(e.Path)
}

// A method is refused with 405 or 501. A missing page is path guessing's concern,
// and browsers send OPTIONS by themselves.
func refusedMethod(e store.Record) bool {
	return (e.Status == 405 || e.Status == 501) && e.Method != "OPTIONS" && e.Method != "HEAD" && e.Path != ""
}

func init() {
	kinds[apiDocuments] = kind{
		relevant: soughtDocument,
		counted:  "API documents that were refused, or schema questions",
		episodes: func(r Rule, events []store.Record) ([]episode, int) {
			return slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(_ int, e store.Record) []any {
				switch {
				case introspection(e.Query):
					return []any{"schema " + e.Query}
				case soughtDocument(e):
					return []any{strings.ToLower(strings.TrimRight(e.Path, "/"))}
				}
				return nil
			})
		},
		keepQuery: func(q string) string {
			if introspection(q) {
				return "query=__schema"
			}
			return ""
		},
	}
	kinds[apiMethods] = kind{
		relevant: refusedMethod,
		counted:  "pairs of method and address that were refused",
		episodes: func(r Rule, events []store.Record) ([]episode, int) {
			return slide(events, time.Duration(r.Window)*time.Second, r.Threshold, func(_ int, e store.Record) []any {
				if !refusedMethod(e) {
					return nil
				}
				return []any{fmt.Sprintf("%s %s", e.Method, pathKey(e.Path))}
			})
		},
	}
	practices[apiDocuments] = func(p *practiceSet) {
		for i, path := range []string{"/openapi.json", "/swagger.json", "/v2/api-docs", "/v3/api-docs", "/swagger-ui.html", "/api/swagger.yaml", "/redoc"} {
			p.web(true, time.Duration(i)*2*time.Second, "203.0.113.40", "GET", path, "", 404)
		}
		normalAPIUse(p)
	}
	practices[apiMethods] = func(p *practiceSet) {
		for i, path := range []string{"/api/users", "/api/orders", "/api/files"} {
			for k, method := range []string{"PUT", "DELETE", "PATCH"} {
				p.web(true, time.Duration(i*3+k)*time.Second, "203.0.113.41", method, path, "", 405)
			}
		}
		normalAPIUse(p)
	}
}

// normalAPIUse is developers reading documents, and an app with one wrong method.
func normalAPIUse(p *practiceSet) {
	for v := range 6 {
		source := fmt.Sprintf("198.51.100.%d", v+1)
		for i, path := range []string{"/swagger-ui.html", "/v3/api-docs", "/v3/api-docs/swagger-config", "/openapi.json"} {
			p.web(false, time.Duration(v*60+i)*time.Second, source, "GET", path, "", 200)
		}
		for i, method := range []string{"GET", "PUT", "DELETE"} {
			p.web(false, time.Duration(v*60+i+10)*time.Second, source, method, "/api/orders/7", "", 200)
		}
		p.web(false, time.Duration(v)*time.Minute, source, "GET", "/swagger.json", "", 404)
		for i := range 20 {
			p.web(false, time.Duration(v*60+i)*time.Second, source, "POST", "/api/search", "", 405)
		}
	}
}
