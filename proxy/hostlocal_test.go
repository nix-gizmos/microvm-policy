package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestIsHostLocal(t *testing.T) {
	cases := map[string]bool{
		// loopback
		"127.0.0.1": true, "127.0.0.53": true, "127.255.255.254": true, "::1": true,
		// unspecified, and the rest of 0.0.0.0/8
		"0.0.0.0": true, "0.1.2.3": true, "::": true,
		// link-local, the cloud metadata service among them
		"169.254.169.254": true, "169.254.0.1": true, "fe80::1": true, "fe80::1%eth0": true, "febf::1": true,
		// IPv4-mapped IPv6 forms
		"::ffff:127.0.0.1": true, "::ffff:0.0.0.0": true, "::ffff:169.254.169.254": true,
		// private ranges stay with the allowlist
		"10.0.0.1": false, "172.16.0.1": false, "192.168.1.1": false, "fc00::1": false, "fd12::1": false,
		"::ffff:10.0.0.1": false,
		// public, and the neighbours of the ranges
		"8.8.8.8": false, "2001:db8::1": false, "128.0.0.1": false, "1.0.0.0": false,
		"169.253.255.255": false, "169.255.0.1": false, "fec0::1": false, "::2": false,
	}
	for s, want := range cases {
		if got := isHostLocal(netip.MustParseAddr(s)); got != want {
			t.Errorf("isHostLocal(%s) = %v, want %v", s, got, want)
		}
	}
}

func TestParseHostIP(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1":           "127.0.0.1",
		"127.0.0.1.":          "127.0.0.1",
		"[::1]":               "::1",
		"::ffff:127.0.0.1":    "::ffff:127.0.0.1",
		"127.1":               "127.0.0.1",
		"127.0.1":             "127.0.0.1",
		"2130706433":          "127.0.0.1",
		"0x7f000001":          "127.0.0.1",
		"0x7f.0.0.1":          "127.0.0.1",
		"0177.0.0.1":          "127.0.0.1",
		"0":                   "0.0.0.0",
		"169.254.43518":       "169.254.169.254",
		"0xa9.0xfe.0xa9.0xfe": "169.254.169.254",
		// not literals
		"example.com": "", "localhost": "", "1.2.3.4.5": "", "256.0.0.1": "", "1.2.65536": "",
		"08.0.0.1": "", "0x": "", "1..2": "", "4294967296": "", "cafe": "", "": "",
	}
	for in, want := range cases {
		a, ok := parseHostIP(in)
		got := ""
		if ok {
			got = a.String()
		}
		if got != want {
			t.Errorf("parseHostIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHostLocalTarget(t *testing.T) {
	p := &Proxy{}
	for _, h := range []string{
		"127.0.0.1", "::1", "0.0.0.0", "::", "169.254.169.254", "fe80::1", "::ffff:127.0.0.1",
		"127.1", "2130706433", "localhost", "LocalHost.", "foo.localhost", "a.b.localhost",
	} {
		if !p.hostLocalTarget(h) {
			t.Errorf("hostLocalTarget(%q) = false, want true", h)
		}
	}
	for _, h := range []string{
		"example.com", "localhost.example.com", "notlocalhost", "10.0.0.1", "192.168.1.1", "fc00::1",
	} {
		if p.hostLocalTarget(h) {
			t.Errorf("hostLocalTarget(%q) = true, want false", h)
		}
	}
	if (&Proxy{allowHostLocal: true}).hostLocalTarget("127.0.0.1") {
		t.Error("allowHostLocal did not turn the refusal off")
	}
}

// newGuardedProxy is newTestProxy with the host-local refusal on, as in
// production, and the production transport.
func newGuardedProxy(t *testing.T, mode, allowlist string, endpoints []*Endpoint) (*httptest.Server, *syncBuf, *Proxy) {
	t.Helper()
	ts, audit := newTestProxy(t, mode, allowlist, endpoints)
	p, ok := ts.Config.Handler.(*Proxy)
	if !ok {
		t.Fatal("test server is not serving a *Proxy")
	}
	p.allowHostLocal = false
	p.transport = p.newTransport()
	return ts, audit, p
}

// startCounting listens on loopback and counts the connections it accepts:
// a host-local refusal must never reach it.
func startCounting(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			_ = c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort().String(), &n
}

func TestConnectRefusesHostLocal(t *testing.T) {
	addr, accepted := startCounting(t)
	_, port, _ := net.SplitHostPort(addr)
	targets := []string{
		"127.0.0.1", "127.0.0.2", "[::1]", "0.0.0.0", "[::]", "169.254.169.254", "[fe80::1]",
		"[::ffff:127.0.0.1]", "[::ffff:169.254.169.254]", "127.1", "2130706433",
		"localhost", "LOCALHOST", "api.localhost",
	}
	// The allowlist names every target: the refusal is not an allowlist deny.
	var allow strings.Builder
	for _, h := range targets {
		fmt.Fprintf(&allow, "%s:%s\n", strings.Trim(h, "[]"), port)
	}
	for _, mode := range []string{"enforce", "log"} {
		t.Run(mode, func(t *testing.T) {
			ts, audit, _ := newGuardedProxy(t, mode, allow.String(), nil)
			for _, h := range targets {
				target := h + ":" + port
				resp, _, _ := connectVia(t, ts.URL, target)
				body, _ := io.ReadAll(resp.Body)
				if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "host's own addresses") {
					t.Errorf("CONNECT %s = %d %q, want 403 naming the host's own addresses", target, resp.StatusCode, body)
				}
			}
			log := audit.String()
			if n := strings.Count(log, `"decision":"host_local"`); n != len(targets) {
				t.Errorf("host_local audited %d times, want %d:\n%s", n, len(targets), log)
			}
			if strings.Contains(log, `"decision":"allow"`) || strings.Contains(log, `"decision":"would_deny"`) {
				t.Errorf("a host-local target reached the allowlist decision:\n%s", log)
			}
		})
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("the loopback listener accepted %d connections, want 0", n)
	}
}

// A name is vetted on the address it resolves to, at connect time — the
// Control hook, not the literal check, refuses it here.
func TestDialRefusesNameResolvingHostLocal(t *testing.T) {
	addr, accepted := startCounting(t)
	_, port, _ := net.SplitHostPort(addr)
	p := &Proxy{}
	n, _ := netip.ParseAddrPort(addr)
	_, err := p.dialContext(context.Background(), "localhost", int(n.Port()))
	if !errors.Is(err, errHostLocal) {
		t.Fatalf("dialContext(localhost:%s) error = %v, want errHostLocal", port, err)
	}
	if accepted.Load() != 0 {
		t.Error("the loopback listener was reached")
	}
	// The hook itself, on every family of address.
	for _, a := range []string{"127.0.0.1:80", "[::1]:80", "[::ffff:127.0.0.1]:80", "169.254.169.254:80", "[fe80::1%eth0]:80", "0.0.0.0:80", "nonsense"} {
		if err := refuseHostLocal("tcp", a, nil); !errors.Is(err, errHostLocal) {
			t.Errorf("refuseHostLocal(%s) = %v, want errHostLocal", a, err)
		}
	}
	for _, a := range []string{"10.0.0.1:80", "93.184.216.34:443", "[2001:db8::1]:443"} {
		if err := refuseHostLocal("tcp", a, nil); err != nil {
			t.Errorf("refuseHostLocal(%s) = %v, want nil", a, err)
		}
	}
}

func TestEndpointRefusesHostLocalUpstream(t *testing.T) {
	addr, accepted := startCounting(t)
	_, port, _ := net.SplitHostPort(addr)
	for _, mode := range []string{"enforce", "log"} {
		for _, host := range []string{"127.0.0.1", "localhost"} {
			t.Run(mode+"/"+host, func(t *testing.T) {
				ep := anthropicEndpoint(t, "http://"+net.JoinHostPort(host, port))
				ep.Budget = &Budget{MaxRequests: 1}
				ts, audit, _ := newGuardedProxy(t, mode, "", []*Endpoint{ep})
				// Twice: a refusal never went upstream, so it spends nothing,
				// and the second is host_local again, not over_budget.
				for range 2 {
					code, body := get(t, ts.URL+"/anthropic/v1/messages")
					if code != http.StatusForbidden || !strings.Contains(body, "host's own addresses") {
						t.Errorf("endpoint on %s = %d %q, want 403 naming the host's own addresses", host, code, body)
					}
				}
				if n := strings.Count(audit.String(), `"decision":"host_local"`); n != 2 {
					t.Errorf("host_local audited %d times, want 2:\n%s", n, audit)
				}
			})
		}
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("the loopback listener accepted %d connections, want 0", n)
	}
}

func TestForwardHTTPRefusesHostLocal(t *testing.T) {
	addr, accepted := startCounting(t)
	for _, mode := range []string{"enforce", "log"} {
		t.Run(mode, func(t *testing.T) {
			ts, audit, _ := newGuardedProxy(t, mode, addr+"\n", nil)
			proxyURL, _ := url.Parse(ts.URL)
			client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
			resp, err := client.Get("http://" + addr + "/x")
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("forward to %s = %d, want 403", addr, resp.StatusCode)
			}
			if !strings.Contains(audit.String(), `"kind":"http"`) || !strings.Contains(audit.String(), `"decision":"host_local"`) {
				t.Errorf("forward not audited host_local:\n%s", audit)
			}
		})
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("the loopback listener accepted %d connections, want 0", n)
	}
}

// fakeUpstreamProxy stands in for cntlm on loopback: it records each request
// line it is sent and answers 200 — a tunnel that echoes, or a body.
func fakeUpstreamProxy(t *testing.T) (*httptest.Server, *syncBuf) {
	t.Helper()
	seen := &syncBuf{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			_, _ = fmt.Fprintf(seen, "%s %s\n", r.Method, r.URL)
			_, _ = io.WriteString(w, "via-upstream")
			return
		}
		_, _ = fmt.Fprintf(seen, "CONNECT %s\n", r.Host)
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("cannot hijack")
			return
		}
		c, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = buf.Flush()
		_, _ = io.Copy(c, buf)
		_ = c.Close()
	}))
	t.Cleanup(ts.Close)
	return ts, seen
}

// fakeLookup resolves the test's names the way a local resolver would.
func fakeLookup(_ context.Context, host string) ([]netip.Addr, error) {
	switch host {
	case "public.test":
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	case "rebind.test":
		return []netip.Addr{netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("127.0.0.1")}, nil
	case "metadata.test":
		return []netip.Addr{netip.MustParseAddr("::ffff:169.254.169.254")}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// With an upstream proxy the dialer only sees that proxy's address, which
// may be loopback itself: the leg to it is not refused, the target is vetted
// before CONNECT goes upstream.
func TestChainedRefusesHostLocalTargets(t *testing.T) {
	allow := "public.test:443\nrebind.test:443\nmetadata.test:443\nunknown.test:443\n127.0.0.1:443\nlocalhost:443\n"
	for _, mode := range []string{"enforce", "log"} {
		t.Run(mode, func(t *testing.T) {
			upstream, seen := fakeUpstreamProxy(t)
			ts, audit, p := newGuardedProxy(t, mode, allow, nil)
			chainThrough(t, ts, upstream.URL)
			p.lookupIP = fakeLookup

			// Allowed through the loopback upstream, and a name this host
			// cannot resolve is left to it.
			for _, target := range []string{"public.test:443", "unknown.test:443"} {
				resp, conn, br := connectVia(t, ts.URL, target)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("CONNECT %s = %d, want 200 through the loopback upstream", target, resp.StatusCode)
				}
				_, _ = io.WriteString(conn, "ping\n")
				if line, err := br.ReadString('\n'); err != nil || line != "ping\n" {
					t.Fatalf("echo through chained tunnel = %q, %v", line, err)
				}
			}
			for _, target := range []string{"rebind.test:443", "metadata.test:443", "127.0.0.1:443", "localhost:443"} {
				resp, _, _ := connectVia(t, ts.URL, target)
				if resp.StatusCode != http.StatusForbidden {
					t.Errorf("chained CONNECT %s = %d, want 403", target, resp.StatusCode)
				}
			}
			got := seen.String()
			if got != "CONNECT public.test:443\nCONNECT unknown.test:443\n" {
				t.Errorf("upstream proxy saw %q, want only the two allowed CONNECTs", got)
			}
			if n := strings.Count(audit.String(), `"decision":"host_local"`); n != 4 {
				t.Errorf("host_local audited %d times, want 4:\n%s", n, audit)
			}
		})
	}
}

func TestChainedEndpointRefusesHostLocalUpstream(t *testing.T) {
	upstream, seen := fakeUpstreamProxy(t)
	good := anthropicEndpoint(t, "http://public.test")
	bad := anthropicEndpoint(t, "http://rebind.test")
	bad.Prefix = "/rebind"
	ts, audit, p := newGuardedProxy(t, "log", "", []*Endpoint{good, bad})
	chainThrough(t, ts, upstream.URL)
	p.lookupIP = fakeLookup

	if code, body := get(t, ts.URL+"/anthropic/v1/messages"); code != http.StatusOK || body != "via-upstream" {
		t.Fatalf("endpoint through the loopback upstream = %d %q, want 200 via-upstream", code, body)
	}
	if code, _ := get(t, ts.URL+"/rebind/v1/messages"); code != http.StatusForbidden {
		t.Errorf("endpoint resolving host-local = %d, want 403", code)
	}
	if got := seen.String(); got != "GET http://public.test/v1/messages\n" {
		t.Errorf("upstream proxy saw %q, want only the allowed endpoint", got)
	}
	if !strings.Contains(audit.String(), `"host":"rebind.test","port":0,"path":"/v1/messages","decision":"host_local"`) {
		t.Errorf("chained endpoint not audited host_local:\n%s", audit)
	}
}

// net/http maps a non-ASCII target to ASCII (IDNA) only after the proxy has
// judged it: fullwidth digits become 169.254.169.254 in the CONNECT line an
// upstream proxy receives. A target that is not plain ASCII is refused, in
// both modes, before anything is sent upstream.
func TestNonASCIITargetRefused(t *testing.T) {
	const fullwidth = "１６９.２５４.１６９.２５４"
	for _, mode := range []string{"enforce", "log"} {
		t.Run(mode, func(t *testing.T) {
			upstream, seen := fakeUpstreamProxy(t)
			ts, audit, p := newGuardedProxy(t, mode, fullwidth+":443\n"+fullwidth+":80\n", nil)
			chainThrough(t, ts, upstream.URL)
			p.lookupIP = fakeLookup

			// The Host header is ASCII: net/http's server only validates
			// that one, not the request target.
			for _, req := range []struct{ raw, method string }{
				{"CONNECT " + fullwidth + ":443 HTTP/1.1\r\nHost: x\r\n\r\n", http.MethodConnect},
				{"GET http://" + fullwidth + "/latest/meta-data/ HTTP/1.1\r\nHost: x\r\n\r\n", http.MethodGet},
			} {
				resp, _, _ := rawConn(t, ts.URL, req.raw, &http.Request{Method: req.method})
				if resp.StatusCode != http.StatusBadRequest {
					t.Errorf("%s to %s = %d, want 400", req.method, fullwidth, resp.StatusCode)
				}
			}
			if got := seen.String(); got != "" {
				t.Errorf("upstream proxy was sent %q, want nothing", got)
			}
			if n := strings.Count(audit.String(), `"decision":"deny"`); n != 2 {
				t.Errorf("deny audited %d times, want 2:\n%s", n, audit)
			}
		})
	}
}

// Direct routing (no upstream proxy) answers a host-local endpoint name with
// 403 host_local even when it does not resolve, as with an upstream proxy.
func TestEndpointHostLocalNameWithoutResolution(t *testing.T) {
	for _, host := range []string{"api.localhost", "127.1"} {
		t.Run(host, func(t *testing.T) {
			ep := anthropicEndpoint(t, "http://"+host)
			ts, audit, _ := newGuardedProxy(t, "enforce", "", []*Endpoint{ep})
			code, body := get(t, ts.URL+"/anthropic/v1/messages")
			if code != http.StatusForbidden || !strings.Contains(body, "host's own addresses") {
				t.Errorf("endpoint on %s = %d %q, want 403 naming the host's own addresses", host, code, body)
			}
			if !strings.Contains(audit.String(), `"decision":"host_local"`) {
				t.Errorf("endpoint on %s not audited host_local:\n%s", host, audit)
			}
		})
	}
}
