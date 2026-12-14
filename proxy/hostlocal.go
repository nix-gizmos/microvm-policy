package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
)

// The proxy runs on the host, so whatever it connects to, it connects to
// from the host. The host's own addresses — its loopback services, the
// link-local cloud metadata service handing out instance credentials — are
// never a destination, in any mode: the allowlist cannot grant them and the
// shadow rung does not relax it, the way a budget holds in both modes.
// Private ranges are not host-local: intranet hosts are legitimate
// allowlist entries.
//
// The check that counts is made on the address actually dialed, at connect
// time (refuseHostLocal, a net.Dialer Control hook): it covers names, IP
// literals and a name whose resolution changes between the allowlist check
// and the connection (DNS rebinding) alike.
var errHostLocal = errors.New("one of the host's own addresses (loopback, link-local or unspecified)")

// isHostLocal holds for loopback (127.0.0.0/8, ::1), unspecified (0.0.0.0,
// which Linux connects to as loopback, with the rest of 0.0.0.0/8; ::) and
// link-local unicast (169.254.0.0/16, fe80::/10) addresses, and for their
// IPv4-mapped IPv6 forms.
func isHostLocal(a netip.Addr) bool {
	a = a.Unmap()
	if a.Is4() && a.As4()[0] == 0 {
		return true
	}
	return a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast()
}

// refuseHostLocal is the dialer's Control hook: it sees the resolved
// ip:port about to be connected to.
func refuseHostLocal(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		// Fail closed: an address that cannot be vetted is not dialed.
		return fmt.Errorf("cannot vet %q, refused as possibly %w", address, errHostLocal)
	}
	if isHostLocal(ap.Addr()) {
		return fmt.Errorf("%s is %w", ap.Addr(), errHostLocal)
	}
	return nil
}

// targetDialer dials a destination on a client's behalf: host-local
// addresses are refused at connect time. The leg to an upstream proxy does
// not use it — that proxy may well listen on 127.0.0.1 (cntlm, px).
func (p *Proxy) targetDialer() *net.Dialer {
	d := &net.Dialer{}
	if !p.allowHostLocal {
		d.Control = refuseHostLocal
	}
	return d
}

// isLocalName holds for "localhost" and names below it (RFC 6761), which
// resolvers answer with loopback without asking DNS.
func isLocalName(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

// parseHostIP reads host as an IP literal: the standard forms, bracketed or
// not, and the legacy IPv4 forms inet_aton still accepts ("127.1",
// "2130706433", "0x7f.0.0.1", "0177.0.0.1"), which an upstream proxy's
// resolver may turn into an address.
func parseHostIP(host string) (netip.Addr, bool) {
	h := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	// A trailing dot makes no difference to a resolver that reads it as a
	// number.
	h = strings.TrimSuffix(h, ".")
	if a, err := netip.ParseAddr(h); err == nil {
		return a, true
	}
	return parseLegacyIPv4(h)
}

func parseLegacyIPv4(s string) (netip.Addr, bool) {
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	vals := make([]uint32, len(parts))
	for i, part := range parts {
		v, ok := parseAtonNumber(part)
		if !ok {
			return netip.Addr{}, false
		}
		vals[i] = v
	}
	// a.b.c.d, a.b.c (c: 16 bits), a.b (b: 24 bits), a (32 bits).
	last := len(vals) - 1
	var n uint32
	for i, v := range vals[:last] {
		if v > 0xff {
			return netip.Addr{}, false
		}
		n |= v << (24 - 8*i)
	}
	if bits := 8 * (4 - last); bits < 32 && vals[last] >= 1<<bits {
		return netip.Addr{}, false
	}
	n |= vals[last]
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b), true
}

// parseAtonNumber reads one inet_aton part: 0x hex, leading-0 octal, or
// decimal, at most 32 bits. With an explicit base, ParseUint takes no sign,
// prefix or underscore.
func parseAtonNumber(s string) (uint32, bool) {
	base, digits := 10, s
	switch {
	case len(s) > 2 && (s[:2] == "0x" || s[:2] == "0X"):
		base, digits = 16, s[2:]
	case len(s) > 1 && s[0] == '0':
		base, digits = 8, s[1:]
	}
	n, err := strconv.ParseUint(digits, base, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
}

// hostLocalTarget holds when the target names a host-local address without
// any resolution: an IP literal, or localhost.
func (p *Proxy) hostLocalTarget(host string) bool {
	if p.allowHostLocal {
		return false
	}
	if isLocalName(host) {
		return true
	}
	a, ok := parseHostIP(host)
	return ok && isHostLocal(a)
}

// chainedTargetHostLocal is the check for a target an upstream proxy will
// resolve and connect to, where the dialer only ever sees the upstream
// proxy's address. On top of hostLocalTarget, a name resolving to a
// host-local address here is refused — best effort: the upstream proxy may
// resolve differently, and a name that does not resolve here passes, as the
// upstream may know names this host does not.
func (p *Proxy) chainedTargetHostLocal(ctx context.Context, host string) bool {
	if p.allowHostLocal {
		return false
	}
	if p.hostLocalTarget(host) {
		return true
	}
	if _, ok := parseHostIP(host); ok {
		return false
	}
	lookup := p.lookupIP
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host) //nolint:wrapcheck // only success matters
		}
	}
	addrs, err := lookup(ctx, host)
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if isHostLocal(a) {
			return true
		}
	}
	return false
}

func hostLocalMsg(what, host string) string {
	return fmt.Sprintf("egress-proxy: %s refused: %s is one of the host's own addresses (loopback, link-local or unspecified) — the proxy never connects there, in any mode, and no allowlist entry grants it", what, host)
}

// --- the transport for reverse-proxied endpoints and plain-HTTP forwarding ---

// legKey carries a *leg in a request's context, so the transport's dialer
// can tell the leg to the upstream proxy (exempt) from a dial to the target
// itself (guarded).
type legKey struct{}

type leg struct{ proxyAddr string }

type guardedTransport struct{ *http.Transport }

func (t guardedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.WithContext(context.WithValue(r.Context(), legKey{}, &leg{}))
	return t.Transport.RoundTrip(r) //nolint:wrapcheck // a RoundTripper passes its transport's error on
}

// newTransport chains through p.upstreamProxy like the tunnel leg does, and
// refuses host-local destinations: at connect time when dialing direct, and
// by chainedTargetHostLocal when an upstream proxy will connect for us.
func (p *Proxy) newTransport() http.RoundTripper {
	plain := &net.Dialer{}
	target := p.targetDialer()
	return guardedTransport{&http.Transport{
		// A custom DialContext would otherwise turn HTTP/2 off.
		ForceAttemptHTTP2: true,
		Proxy: func(r *http.Request) (*url.URL, error) {
			// A host-local name or literal is refused here, direct or
			// chained, so it is answered host_local even when it does not
			// resolve (the dial-time check needs an address).
			if p.hostLocalTarget(r.URL.Hostname()) {
				return nil, fmt.Errorf("%s is %w", r.URL.Hostname(), errHostLocal)
			}
			if p.upstreamProxy == nil {
				return nil, nil
			}
			u, err := p.upstreamProxy(r)
			if err != nil || u == nil {
				return u, err
			}
			if p.chainedTargetHostLocal(r.Context(), r.URL.Hostname()) {
				return nil, fmt.Errorf("via upstream proxy %s: %s is %w", u.Host, r.URL.Hostname(), errHostLocal)
			}
			if l, ok := r.Context().Value(legKey{}).(*leg); ok {
				l.proxyAddr = proxyHostPort(u)
			}
			return u, nil
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if l, ok := ctx.Value(legKey{}).(*leg); ok && l.proxyAddr != "" && addr == l.proxyAddr {
				return plain.DialContext(ctx, network, addr)
			}
			return target.DialContext(ctx, network, addr)
		},
	}}
}

// proxyHostPort is the host:port a proxy URL is dialed at, the default port
// filled in by scheme as net/http does.
func proxyHostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// auditHostLocal records a round trip the transport refused as host-local;
// roundTrip has answered the client already.
func (p *Proxy) auditHostLocal(err error, kind, host string, port int, pathStr string) {
	if errors.Is(err, errHostLocal) {
		p.log(kind, host, port, pathStr, "host_local")
	}
}

// asciiTarget holds when a CONNECT or forwarding target is plain printable
// ASCII. net/http maps a non-ASCII name to ASCII (IDNA) only after the proxy
// has judged it — fullwidth digits become an IP literal such as
// 169.254.169.254 in the CONNECT line an upstream proxy receives — so the
// allowlist and the host-local check would judge one name and the upstream
// would be sent another. Clients send internationalised names as A-labels
// (punycode), which are ASCII.
func asciiTarget(host string) bool {
	for i := range len(host) {
		if c := host[i]; c <= ' ' || c >= 0x7f {
			return false
		}
	}
	return true
}

func nonASCIIMsg(what, host string) string {
	return fmt.Sprintf("egress-proxy: %s refused: the target %q is not plain ASCII — send an internationalised name in its A-label (punycode) form", what, host)
}
