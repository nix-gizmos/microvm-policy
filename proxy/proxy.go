package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

type Proxy struct {
	mode      string // "enforce" or "log"
	allow     *Allowlist
	endpoints []*Endpoint
	audit     *slog.Logger
	// auditLog is audit's writer, which caps the file (audit.go); nil in
	// tests that log to a buffer.
	auditLog  *auditLog
	transport http.RoundTripper
	// upstreamProxy picks the proxy the tunnel leg chains through (nil: dial
	// direct). Production uses http.ProxyFromEnvironment, which reads the
	// environment once per process, so tests inject their own.
	upstreamProxy func(*http.Request) (*url.URL, error)
	// usageFile receives each endpoint's spend (Config.UsageFile).
	usageFile string
	usageMu   sync.Mutex
	// allowHostLocal turns the host-local refusal (hostlocal.go) off. Tests
	// only: their backends listen on loopback.
	allowHostLocal bool
	// lookupIP resolves a chained target's name (nil: the default
	// resolver). Tests inject their own.
	lookupIP func(ctx context.Context, host string) ([]netip.Addr, error)
}

// decide maps an allowlist verdict to this mode's action. Log mode is the
// shadow rung: the denial is recorded, nothing is blocked.
func (p *Proxy) decide(allowed bool) string {
	if allowed {
		return "allow"
	}
	if p.mode == "log" {
		return "would_deny"
	}
	return "deny"
}

func (p *Proxy) log(kind, host string, port int, pathStr, decision string) {
	p.audit.LogAttrs(context.Background(), slog.LevelInfo, "decision",
		slog.String("kind", kind),
		slog.String("host", host),
		slog.Int("port", port),
		slog.String("path", pathStr),
		slog.String("decision", decision),
		slog.String("mode", p.mode),
	)
}

// Rule 2 of the policy track: every denial is loud, actionable, and legible
// to whatever reads it — a person or an agent acting on the error.
func denyMsg(what, host string) string {
	return fmt.Sprintf("egress-proxy: %s denied: %s is not in the allowlist — add a line to the allowlist file or EGRESS_ALLOW=%s, or launch with EGRESS_POLICY=open", what, host, host)
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r)
		return
	}
	// Absolute-form means the client is using us as its HTTP proxy for a
	// plain-http URL. Origin-form means a BASE_URL pointed directly here —
	// the deployment sets NO_PROXY for the proxy's own address, so endpoint
	// traffic never arrives absolute-form.
	if r.URL.IsAbs() {
		p.serveForwardHTTP(w, r)
		return
	}
	for _, ep := range p.endpoints {
		if r.URL.Path == ep.Prefix || strings.HasPrefix(r.URL.Path, ep.Prefix+"/") {
			p.serveEndpoint(ep, w, r)
			return
		}
	}
	prefixes := make([]string, len(p.endpoints))
	for i, ep := range p.endpoints {
		prefixes[i] = ep.Prefix
	}
	http.Error(w, "egress-proxy: unknown path "+r.URL.Path+" — reverse-proxied endpoints are "+strings.Join(prefixes, ", "), http.StatusNotFound)
}

// admitHost decides a request for host:port that bypasses the endpoints (a
// CONNECT tunnel, a plain-HTTP forward), audits the decision and answers a
// denial; it reports whether the request may go on. A target that is not
// plain ASCII (400) and a host-local one are refused first, in BOTH modes:
// no allowlist entry grants them. Then the allowlist decides, except for
// the host of an endpoint whose tunnel is closed: there the guest could use
// a credential of its own, outside the endpoint's rules and budget, so it
// is refused on every port — or, in log mode, forwarded and audited
// would_deny.
func (p *Proxy) admitHost(w http.ResponseWriter, kind, host string, port int, pathStr, what string) bool {
	if !asciiTarget(host) {
		p.log(kind, host, port, pathStr, "deny")
		http.Error(w, nonASCIIMsg(what, host), http.StatusBadRequest)
		return false
	}
	if p.hostLocalTarget(host) {
		p.log(kind, host, port, pathStr, "host_local")
		http.Error(w, hostLocalMsg(what, host), http.StatusForbidden)
		return false
	}
	closedBy := p.closingEndpoint(host)
	decision := p.decide(closedBy == nil && p.allow.Allowed(host, port))
	p.log(kind, host, port, pathStr, decision)
	if decision != "deny" {
		return true
	}
	msg := denyMsg(what, host)
	if closedBy != nil {
		msg = fmt.Sprintf("egress-proxy: %s denied: %s is the upstream of the credentialed endpoint at %s on this proxy, and its tunnel is closed — send the request there, where the endpoint's rules apply", what, host, closedBy.Prefix)
	}
	http.Error(w, msg, http.StatusForbidden)
	return false
}

// closingEndpoint is the endpoint whose closed tunnel covers host, or nil.
func (p *Proxy) closingEndpoint(host string) *Endpoint {
	for _, ep := range p.endpoints {
		if ep.closesHost(host) {
			return ep
		}
	}
	return nil
}

// --- opaque CONNECT tunnel, never decrypted ---

func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	host, port := splitHostPort(r.Host, 443)
	if !p.admitHost(w, "connect", host, port, "", "CONNECT "+r.Host) {
		return
	}
	upstream, err := p.dialContext(r.Context(), host, port)
	if errors.Is(err, errHostLocal) {
		// A name that resolved to a host-local address, at connect time.
		p.log("connect", host, port, "", "host_local")
		http.Error(w, hostLocalMsg("CONNECT "+r.Host, host)+": "+err.Error(), http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "egress-proxy: cannot reach "+r.Host+": "+err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "egress-proxy: connection cannot be hijacked", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	_, err = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	if err == nil {
		err = buf.Flush()
	}
	if err != nil {
		// The client hung up before the tunnel opened.
		_ = upstream.Close()
		_ = client.Close()
		return
	}
	// Copy errors only mean one side hung up; either way the tunnel is over,
	// and closing both ends is all there is to do.
	go func() {
		// buf's read side drains bytes the client sent early, then the conn.
		_, _ = io.Copy(upstream, buf)
		_ = upstream.Close()
	}()
	_, _ = io.Copy(client, upstream)
	_ = client.Close()
}

// dialContext opens the raw tunnel leg, chaining through the host's own
// proxy environment when one is set, so corporate upstream proxies work.
func (p *Proxy) dialContext(ctx context.Context, host string, port int) (net.Conn, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	paddr := p.upstreamProxyAddr(addr)
	if paddr == "" {
		conn, err := p.targetDialer().DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("direct: %w", err)
		}
		return conn, nil
	}
	// The upstream proxy resolves and connects: vet the target here, and
	// dial the proxy itself unguarded — it may listen on loopback.
	if p.chainedTargetHostLocal(ctx, host) {
		return nil, fmt.Errorf("via upstream proxy %s: %s is %w", paddr, host, errHostLocal)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", paddr)
	if err != nil {
		return nil, fmt.Errorf("upstream proxy %s: %w", paddr, err)
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream proxy %s: %w", paddr, err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream proxy %s: %w", paddr, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream proxy %s refused CONNECT %s: %s", paddr, addr, resp.Status)
	}
	return &bufferedConn{Conn: conn, r: br}, nil
}

// upstreamProxyAddr is the host:port of the proxy a tunnel to addr chains
// through, or "" to dial direct.
func (p *Proxy) upstreamProxyAddr(addr string) string {
	if p.upstreamProxy == nil {
		return ""
	}
	proxyURL, err := p.upstreamProxy(&http.Request{URL: &url.URL{Scheme: "https", Host: addr}})
	if err != nil || proxyURL == nil {
		return ""
	}
	return proxyHostPort(proxyURL)
}

// bufferedConn keeps bytes the upstream proxy's reader buffered past its
// CONNECT response from being lost.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.r.Read(b) //nolint:wrapcheck // io.Reader contract: io.EOF must arrive unwrapped
}

// --- reverse-proxied LLM endpoints ---

var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Te",
	"Trailer", "Transfer-Encoding", "Upgrade",
}

// Client-supplied credentials never pass through: in Anthropic's containment
// disclosure an attacker planted a key in the workspace and rode out over an
// allowed host. Strip everything credential-shaped, then inject our own.
var credentialHeaders = []string{
	"Authorization", "X-Api-Key", "Proxy-Authorization", "Cookie",
}

func (p *Proxy) serveEndpoint(ep *Endpoint, w http.ResponseWriter, r *http.Request) {
	// A path the rules would have to be matched against after rewriting is
	// refused, in both modes: a /../ hop, an encoded slash or dot can mean
	// one thing here and another upstream. Shadow does not forward it either.
	rest, err := canonicalPath(r, ep.Prefix)
	if err != nil {
		p.log("api", ep.upstreamURL.Host, 0, strings.TrimPrefix(r.URL.EscapedPath(), ep.Prefix), "deny")
		http.Error(w, fmt.Sprintf("egress-proxy: %s %s refused: %v — send the canonical path", r.Method, r.URL.EscapedPath(), err), http.StatusBadRequest)
		return
	}
	// The budget, once the path is granted: a request it refuses never goes
	// upstream.
	decision, refusal := ep.budgetDecision(rest, p.decide(pathAllowed(ep.AllowedPaths, r.Method, rest)))
	p.log("api", ep.upstreamURL.Host, 0, rest, decision)
	switch decision {
	case "deny":
		http.Error(w, fmt.Sprintf(
			"egress-proxy: %s %s denied: the rules on %s are %s — the path allowlist is a capability grant; extend the proxy config if this endpoint is genuinely needed",
			r.Method, rest, ep.upstreamURL.Host, strings.Join(ep.AllowedPaths, ", ")),
			http.StatusForbidden)
		return
	case "over_budget":
		// 403, not 429: API clients retry a 429, and this does not come back.
		p.writeUsage()
		http.Error(w, refusal, http.StatusForbidden)
		return
	}
	out := r.Clone(r.Context())
	out.URL = &url.URL{
		Scheme:   ep.upstreamURL.Scheme,
		Host:     ep.upstreamURL.Host,
		Path:     rest,
		RawQuery: r.URL.RawQuery,
	}
	out.Host = ep.upstreamURL.Host
	out.RequestURI = "" // outgoing requests must not carry the server form
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	// Proxy-directed auth never travels upstream in either mode.
	out.Header.Del("Proxy-Authorization")
	if decision == "would_deny" {
		// Shadow forwards what the rules do not grant, but the host's
		// credential goes only where they do: with one that can write, a
		// shadow run would otherwise hand the agent its full power. The
		// request goes on without it, and an upstream that needs one
		// refuses it.
		ep.withholdCredential(out)
	} else if err := ep.injectCredential(out); err != nil {
		// ⛔ A granted request is refused in BOTH modes, and never sent on
		// without a credential:
		// with no usable file there is nothing to inject, and falling through
		// to passthrough would carry the client's own token instead. It never
		// went upstream, so it spends nothing.
		ep.unadmit()
		p.writeUsage()
		p.log("api", ep.upstreamURL.Host, 0, rest, "deny")
		http.Error(w, fmt.Sprintf("egress-proxy: %s: credential unavailable: %v", ep.Prefix, err), http.StatusServiceUnavailable)
		return
	}
	p.forwardMetered(ep, w, out, rest)
}

// injectCredential replaces the client's credentials with the endpoint's
// own: the key from keyEnv, or the one keyFile holds now. With no key held
// (OAuth mode) the client's own token passes through: the path allowlist
// still applies, but a planted credential cannot be stripped when the
// legitimate one travels in the same header. API-key mode gets the full
// guarantee; say so rather than imply otherwise.
func (ep *Endpoint) injectCredential(out *http.Request) error {
	key := ep.key
	if ep.KeyFile != "" {
		k, err := ep.fileKey()
		if err != nil {
			return err
		}
		key = k
	}
	if key == "" {
		return nil
	}
	ep.stripCredentials(out)
	if ep.Header == "authorization" {
		out.Header.Set("Authorization", ep.authorization(key))
	} else {
		out.Header.Set(ep.Header, key) // Set canonicalises the name
	}
	return nil
}

// withholdCredential readies a request the rules do not grant for shadow
// forwarding: the client's credentials are stripped as for a granted one,
// and the host's is not added. With no key held (OAuth mode) there is
// nothing to withhold, and the client's own token passes as it would on a
// granted path.
func (ep *Endpoint) withholdCredential(out *http.Request) {
	if ep.key != "" || ep.KeyFile != "" {
		ep.stripCredentials(out)
	}
}

// stripCredentials removes every credential the client sent: the
// credential-shaped headers, and the endpoint's own header (a custom one
// like x-goog-api-key is not among them).
func (ep *Endpoint) stripCredentials(out *http.Request) {
	for _, h := range credentialHeaders {
		out.Header.Del(h)
	}
	out.Header.Del(ep.Header)
}

// forwardMetered sends an admitted request upstream and, on a metered path,
// charges what the response reports. A request that provably never left
// (its connection was never made) gives its reservation back.
func (p *Proxy) forwardMetered(ep *Endpoint, w http.ResponseWriter, out *http.Request, rest string) {
	defer p.writeUsage()
	var tap func(*http.Response) io.Writer
	var parser usageParser
	status := 0
	metered := ep.pathClass(rest) == pathMetered
	if metered {
		// Usage is read from the body as it passes, so it must arrive as
		// text. Without the client's Accept-Encoding — or a Range, which
		// means nothing on a Messages POST — the transport asks for gzip
		// itself and hands on the body decompressed.
		out.Header.Del("Accept-Encoding")
		out.Header.Del("Range")
		tap = func(resp *http.Response) io.Writer {
			status = resp.StatusCode
			// An encoding the transport did not undo cannot be read: the
			// response's usage stays unknown.
			if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
				return nil
			}
			parser = usageFormats[ep.Usage].parser(resp.Header.Get("Content-Type"))
			return parser
		}
	}
	if err := p.roundTrip(w, out, tap); err != nil {
		p.auditHostLocal(err, "api", ep.upstreamURL.Host, 0, rest)
		if notSent(err) {
			ep.unadmit()
		}
		return
	}
	// Only a successful response is billed. Charged even when the copy was
	// cut short — what streamed was spent — and unknown when no usage came
	// through at all.
	if metered && status >= 200 && status < 300 {
		t, ok := Tokens{}, false
		if parser != nil {
			t, ok = parser.result()
		}
		ep.charge(t, ok)
	}
}

// notSent tells a request that never reached the upstream — its connection
// was never made, or was refused as host-local before it was — from one
// whose fate is unknown.
func notSent(err error) bool {
	var op *net.OpError
	return errors.Is(err, errHostLocal) || (errors.As(err, &op) && op.Op == "dial")
}

// --- plain-HTTP forward proxying (absolute-form requests) ---

func (p *Proxy) serveForwardHTTP(w http.ResponseWriter, r *http.Request) {
	host, port := splitHostPort(r.URL.Host, 80)
	if !p.admitHost(w, "http", host, port, r.URL.Path, r.Method+" "+r.URL.String()) {
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	// No credential handling here: like the CONNECT tunnel, third-party
	// traffic passes untouched — the proxy manages credentials only for the
	// endpoints it owns.
	p.auditHostLocal(p.roundTrip(w, out, nil), "http", host, port, r.URL.Path)
}

// roundTrip sends out and streams the response back; its error is the
// transport's, when no response came. tap, when set, may name a writer that
// sees the response body too, as it passes.
func (p *Proxy) roundTrip(w http.ResponseWriter, out *http.Request, tap func(*http.Response) io.Writer) error {
	resp, err := p.transport.RoundTrip(out)
	if errors.Is(err, errHostLocal) {
		// The caller audits it as host_local.
		http.Error(w, hostLocalMsg(out.Method+" "+out.URL.String(), out.URL.Hostname())+": "+err.Error(), http.StatusForbidden)
		return fmt.Errorf("round trip: %w", err)
	}
	if err != nil {
		http.Error(w, "egress-proxy: upstream error: "+err.Error(), http.StatusBadGateway)
		return fmt.Errorf("round trip: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	for _, h := range hopHeaders {
		resp.Header.Del(h)
	}
	hdr := w.Header()
	for k, vv := range resp.Header {
		for _, v := range vv {
			hdr.Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	// The Claude API streams SSE: hand chunks on as they arrive. A copy error
	// mid-stream means the client or upstream went away after the status was
	// sent; there is no way left to report it.
	var body io.Reader = resp.Body
	if tap != nil {
		if sink := tap(resp); sink != nil {
			body = io.TeeReader(resp.Body, sink)
		}
	}
	_, _ = io.Copy(&flushWriter{w: w}, body)
	return nil
}

type flushWriter struct{ w http.ResponseWriter }

func (f *flushWriter) Write(b []byte) (int, error) {
	n, err := f.w.Write(b)
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
	return n, err //nolint:wrapcheck // io.Writer passthrough: io.Copy inspects the error as-is
}

func splitHostPort(hostport string, def int) (string, int) {
	h, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport, def
	}
	n, err := strconv.Atoi(ps)
	if err != nil {
		return h, def
	}
	return h, n
}
