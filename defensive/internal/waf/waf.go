// Package waf is a web firewall that sits in front of an application. It passes
// each request through the Coraza engine with the OWASP Core Rule Set (both
// Apache 2.0), flags or refuses what looks like an attack, and writes an access
// log that ARTEXXETRA collects. It reads requests only, not responses. It can
// also answer decoy addresses itself, so that an attacker shows themselves.
package waf

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

// What the firewall did with a request, as written to the log.
const (
	Flagged = "flagged" // looks like an attack, and was passed on
	Refused = "refused" // was not passed on
	Limited = "limited" // was not passed on, as its source asked too often
)

// Rules of the Core Rule Set and of Coraza's recommended settings that matter here.
const (
	anomalyExceeded = 949110 // the request scored enough to be an attack
	bodyInspection  = 901340 // only switches body inspection on
	firstOwn        = 200000 // ids below this are left for your own rules
	firstBodyError  = 200002 // to 200006: the body could not be read as its type says
	lastBodyError   = 200006
)

// DefaultBodyLimit is short because the rules take about a second of one core
// for each 256 KiB.
const DefaultBodyLimit = 256 << 10

// The most Coraza takes.
const maxBodyLimit = 1 << 30

// Config says what the firewall protects and how.
type Config struct {
	Upstream *url.URL // the application
	// Block refuses attacks. Without it they are only flagged.
	Block bool
	// Extra is your own rules in the Coraza (SecLang) language, such as a
	// virtual patch. Use ids below 200000.
	Extra string
	// Exclude are ids of rules to switch off, such as one that flags your own
	// application's normal requests.
	Exclude []int
	// BodyLimit is how many bytes of a request body are inspected, or
	// DefaultBodyLimit when zero. Blocking refuses a longer body, and flagging
	// inspects its start and passes all of it on.
	BodyLimit int
	// Trusted are proxies in front of the firewall, whose X-Forwarded-For is
	// believed.
	Trusted []netip.Prefix
	// Rate is how many requests a minute one source may make, with as many at
	// once. Zero is no limit. It applies with or without Block.
	Rate int
	// Unlimited are sources that Rate does not apply to, such as your own
	// monitoring and API clients.
	Unlimited []netip.Prefix
	// Stopped says whether the emergency stop is on, or is nil when there is none.
	// While it is, attacks are flagged but not refused, and Rate is not applied.
	Stopped func() bool
	// Traps are the decoy addresses and bait login, or nil for none.
	Traps *Traps
	Log   io.Writer // one JSON object to a line
}

// New returns the firewall as a handler.
func New(cfg Config) (http.Handler, error) {
	engine, overLimit := "DetectionOnly", "ProcessPartial"
	if cfg.Block {
		engine, overLimit = "On", "Reject"
	}
	if cfg.Traps != nil {
		if err := cfg.Traps.check(); err != nil {
			return nil, fmt.Errorf("the decoys: %w", err)
		}
	}
	if cfg.BodyLimit == 0 {
		cfg.BodyLimit = DefaultBodyLimit
	}
	if cfg.BodyLimit < 0 || cfg.BodyLimit > maxBodyLimit {
		return nil, fmt.Errorf("the body limit must be between 1 and %d bytes", maxBodyLimit)
	}
	directives := []string{
		"Include @coraza.conf-recommended",
		"Include @crs-setup.conf.example",
		"SecRuleEngine " + engine,
		"SecResponseBodyAccess Off",
		"SecAuditEngine Off",
		"SecRequestBodyLimit " + strconv.Itoa(cfg.BodyLimit),
		"SecRequestBodyInMemoryLimit " + strconv.Itoa(cfg.BodyLimit),
		"SecRequestBodyLimitAction " + overLimit,
		// Ahead of the Core Rule Set, so your rules can change its settings.
		cfg.Extra,
		"Include @owasp_crs/*.conf",
	}
	for _, id := range cfg.Exclude {
		directives = append(directives, "SecRuleRemoveById "+strconv.Itoa(id))
	}
	load := func(directives []string) (coraza.WAF, error) {
		rules, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(strings.Join(directives, "\n")))
		if err != nil {
			return nil, fmt.Errorf("load the rules: %w", err)
		}
		return rules, nil
	}
	rules, err := load(directives)
	if err != nil {
		return nil, err
	}
	f := &firewall{cfg: cfg, rules: rules, limit: newLimiter(cfg.Rate)}
	// The same rules, only flagging, for while the emergency stop is on.
	if cfg.Block && cfg.Stopped != nil {
		flagging := slices.Clone(directives)
		for i, d := range flagging {
			switch d {
			case "SecRuleEngine On":
				flagging[i] = "SecRuleEngine DetectionOnly"
			case "SecRequestBodyLimitAction Reject":
				flagging[i] = "SecRequestBodyLimitAction ProcessPartial"
			}
		}
		if f.flagging, err = load(flagging); err != nil {
			return nil, err
		}
	}
	f.proxy = &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(cfg.Upstream)
		r.Out.Host = r.In.Host
		// The application is told the visitor the firewall itself settled on.
		if from := f.visitor(r.In); from.IsValid() {
			r.Out.Header.Set("X-Forwarded-For", from.String())
		}
		r.Out.Header.Set("X-Forwarded-Host", r.In.Host)
		proto := "http"
		if r.In.TLS != nil {
			proto = "https"
		}
		r.Out.Header.Set("X-Forwarded-Proto", proto)
	}}
	return f, nil
}

type firewall struct {
	cfg   Config
	rules coraza.WAF
	// flagging is used in place of rules while stopped, and is nil unless blocking.
	flagging coraza.WAF
	proxy    *httputil.ReverseProxy
	mu       sync.Mutex // one log line at a time
	limit    *limiter
}

func (f *firewall) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	from := f.visitor(r)
	// Taken before the request is passed on, which changes it.
	line := entry{
		Time: started.UTC().Format("2006-01-02T15:04:05.000Z"), Source: from.String(),
		Method: r.Method, URI: r.RequestURI, Protocol: r.Proto,
		Referer: r.Referer(), UserAgent: r.UserAgent(),
		ContentType: r.Header.Get("Content-Type"), ContentLength: r.Header.Get("Content-Length"),
		TransferEncoding: strings.Join(r.TransferEncoding, ", "),
	}
	rec := &recorder{ResponseWriter: w}
	// Before the rules, which take the body.
	line.Trap = f.cfg.Traps.touched(r)
	stopped := f.cfg.Stopped != nil && f.cfg.Stopped()
	// Before the rules, which cost far more than counting does.
	if wait := f.tooSoon(from, started); wait > 0 && !stopped {
		line.Firewall = Limited
		rec.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		http.Error(rec, "Too many requests", http.StatusTooManyRequests)
		line.Status, line.Bytes = rec.status(), rec.bytes
		f.write(line)
		return
	}

	// A decoy is answered before the rules see it. Nothing real is behind it, and
	// they would refuse a file such as settings.old, which is the bait.
	if f.cfg.Traps.serve(rec, r) {
		line.Status, line.Bytes = rec.status(), rec.bytes
		f.write(line)
		return
	}

	rules := f.rules
	if stopped && f.flagging != nil {
		rules = f.flagging
	}
	tx := rules.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		if err := tx.Close(); err != nil {
			slog.Warn("could not clean up after a request", "error", err)
		}
	}()
	stop, cut, shape, err := f.inspect(tx, r, from)
	// The start of a longer body is not expected to read as its type says.
	line.Firewall, line.FirewallRules = verdict(tx, cut)
	line.BodyShape = shape
	switch {
	case err != nil:
		// Part of the body may be gone, so it can't be passed on.
		slog.Warn("refused a request that could not be inspected", "error", err)
		line.Firewall = Refused
		http.Error(rec, "Bad request", http.StatusBadRequest)
	case stop != nil:
		status := stop.Status
		if status == 0 {
			status = http.StatusForbidden
		}
		line.Firewall = Refused
		if status == http.StatusRequestEntityTooLarge && line.FirewallRules == "" {
			line.FirewallRules = "body-limit"
		}
		http.Error(rec, http.StatusText(status), status)
	default:
		f.proxy.ServeHTTP(rec, r)
	}
	line.Status, line.Bytes = rec.status(), rec.bytes
	f.write(line)
}

// inspect puts the request through the rules. It returns an interruption when
// the request is to be refused, which happens only when blocking, whether only
// the start of the body was looked at, and the body's shape (see bodyShape).
func (f *firewall) inspect(tx types.Transaction, r *http.Request, from netip.Addr) (stop *types.Interruption, cut bool, shape string, err error) {
	port := 0
	if _, p, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		port, _ = strconv.Atoi(p)
	}
	tx.ProcessConnection(from.String(), port, "", 0)
	tx.ProcessURI(r.URL.String(), r.Method, r.Proto)
	for name, values := range r.Header {
		for _, v := range values {
			tx.AddRequestHeader(name, v)
		}
	}
	// Go takes these two out of the headers, and rules look at them.
	tx.AddRequestHeader("Host", r.Host)
	tx.SetServerName(r.Host)
	for _, te := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", te)
	}
	if stop := tx.ProcessRequestHeaders(); stop != nil {
		return stop, false, "", nil
	}
	if tx.IsRequestBodyAccessible() && r.Body != nil && r.Body != http.NoBody {
		stop, n, err := tx.ReadRequestBodyFrom(r.Body)
		cut = n >= f.cfg.BodyLimit
		if stop != nil || err != nil {
			return stop, cut, "", err
		}
		read, err := tx.RequestBodyReader()
		if err != nil {
			return nil, cut, "", err
		}
		// What was read is kept in memory, so the shape can be read before the
		// application gets it, then whatever was past the limit.
		body, err := io.ReadAll(read)
		if err != nil {
			return nil, cut, "", err
		}
		shape = bodyShape(r.Header.Get("Content-Type"), body)
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
		// Trailers have not been inspected.
		r.Trailer = nil
	}
	stop, err = tx.ProcessRequestBody()
	return stop, cut, shape, err
}

// bodyShape names the ways a body was written that ordinary clients rarely use.
// It sees what the firewall received, before the application parses it. Go's
// server takes chunk extensions out of the framing before any handler reads the
// body, so they cannot be seen here, and no access log records them either.
//
// A JSON escape for a plain ASCII character, such as \u0027, counts. Some
// encoders write < > & and quotes that way, so on its own it means little. The
// rewrite rule counts it only when a refused request comes back in that form.
//
// A multipart part counts when it has a Content-Transfer-Encoding header or a
// header other than Content-Disposition and Content-Type, which browsers send.
func bodyShape(contentType string, body []byte) string {
	mediaType, params, _ := mime.ParseMediaType(contentType)
	var shapes []string
	if mediaType == "application/json" && jsonASCIIEscape.Match(body) {
		shapes = append(shapes, "json-escape")
	}
	if strings.HasPrefix(mediaType, "multipart/") && oddMultipart(body, params["boundary"]) {
		shapes = append(shapes, "multipart-odd")
	}
	return strings.Join(shapes, ",")
}

// jsonASCIIEscape is a \u escape for a character in the ASCII range.
var jsonASCIIEscape = regexp.MustCompile(`\\u00[0-7][0-9a-fA-F]`)

// oddMultipart reports whether a part of the body has a header browsers don't send.
func oddMultipart(body []byte, boundary string) bool {
	if boundary == "" {
		return false
	}
	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	for range 64 {
		part, err := reader.NextRawPart()
		if err != nil {
			return false
		}
		for name := range part.Header {
			if name != "Content-Disposition" && name != "Content-Type" {
				return true
			}
		}
	}
	return false
}

// verdict says whether the request looked like an attack, and which rules said so.
func verdict(tx types.Transaction, cut bool) (flag, rules string) {
	var ids []string
	attack := false
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if id == anomalyExceeded {
			attack = true
			continue
		}
		bodyError := id >= firstBodyError && id <= lastBodyError
		if m.Message() == "" || id == bodyInspection || bodyError && cut {
			continue
		}
		if id < firstOwn || bodyError {
			attack = true
		}
		if text := strconv.Itoa(id); !slices.Contains(ids, text) && len(ids) < 10 {
			ids = append(ids, text)
		}
	}
	if !attack {
		return "", ""
	}
	return Flagged, strings.Join(ids, ",")
}

// visitor is the address the request came from: that of the connection, or,
// behind trusted proxies, the last address in X-Forwarded-For that is not one.
func (f *firewall) visitor(r *http.Request) netip.Addr {
	at, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	from := at.Addr().Unmap().WithZone("")
	trusted := func(a netip.Addr) bool {
		return slices.ContainsFunc(f.cfg.Trusted, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	forwarded := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(forwarded) - 1; i >= 0 && trusted(from); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(forwarded[i]))
		if err != nil {
			break
		}
		from = next.Unmap().WithZone("")
	}
	return from
}

// entry is one line of the log, in the JSON form that -web-log reads.
type entry struct {
	Time             string `json:"time"`
	Source           string `json:"source"`
	Method           string `json:"method"`
	URI              string `json:"uri"`
	Protocol         string `json:"protocol"`
	Status           int    `json:"status"`
	Bytes            int64  `json:"bytes"`
	Referer          string `json:"referer"`
	UserAgent        string `json:"userAgent"`
	ContentLength    string `json:"contentLength"`
	TransferEncoding string `json:"transferEncoding"`
	ContentType      string `json:"contentType"`
	BodyShape        string `json:"bodyShape,omitempty"`
	Firewall         string `json:"firewall,omitempty"`
	FirewallRules    string `json:"firewallRules,omitempty"`
	Trap             string `json:"trap,omitempty"`
}

func (f *firewall) write(line entry) {
	data, err := json.Marshal(line)
	if err == nil {
		f.mu.Lock()
		defer f.mu.Unlock()
		_, err = f.cfg.Log.Write(append(data, '\n'))
	}
	if err != nil {
		slog.Error("could not write the log", "error", err)
	}
}

// recorder notes the status and size of an answer.
type recorder struct {
	http.ResponseWriter
	code  int
	bytes int64
}

func (r *recorder) WriteHeader(code int) {
	if r.code == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		r.code = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(p []byte) (int, error) {
	n, err := r.ResponseWriter.Write(p)
	r.bytes += int64(n)
	return n, err
}

func (r *recorder) status() int {
	if r.code == 0 {
		return http.StatusOK
	}
	return r.code
}

// Hijack notes that the connection was taken over, as for a WebSocket, which
// does not go through WriteHeader.
func (r *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(r.ResponseWriter).Hijack()
	if err == nil && r.code == 0 {
		r.code = http.StatusSwitchingProtocols
	}
	return conn, rw, err
}

// Unwrap lets the proxy flush a stream and take over a WebSocket connection.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// ParseProxy reads one trusted proxy: an address or a network.
func ParseProxy(text string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(text); err == nil {
		return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
	}
	p, err := netip.ParsePrefix(text)
	if err != nil {
		return p, errors.New("must be an address or a network")
	}
	return p.Masked(), nil
}
