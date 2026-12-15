package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
)

// The upstream proxy is the host's own (HTTPS_PROXY, HTTP_PROXY): the
// tunnel leg, the endpoints' upstreams and plain-HTTP forwarding chain
// through it. The tunnel leg speaks CONNECT itself (dialContext); the other
// two go through net/http's transport (newTransport).

// dialContext opens the raw tunnel leg, chaining through the host's own
// proxy environment when one is set, so corporate upstream proxies work.
func (p *Proxy) dialContext(ctx context.Context, host string, port int) (net.Conn, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	pu, err := p.upstreamProxyURL(addr)
	if err != nil {
		return nil, err
	}
	if pu == nil {
		conn, err := p.targetDialer().DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("direct: %w", err)
		}
		return conn, nil
	}
	// The upstream proxy resolves and connects: vet the target here, and
	// dial the proxy itself unguarded — it may listen on loopback.
	if p.chainedTargetHostLocal(ctx, host) {
		return nil, fmt.Errorf("via upstream proxy %s: %s is %w", proxyHostPort(pu), host, errHostLocal)
	}
	return p.connectVia(ctx, pu, addr)
}

// upstreamProxyURL is the proxy a tunnel to addr chains through, or nil to
// dial direct. A proxy environment that cannot be read refuses the tunnel
// rather than dialing direct past it.
func (p *Proxy) upstreamProxyURL(addr string) (*url.URL, error) {
	if p.upstreamProxy == nil {
		return nil, nil
	}
	u, err := p.upstreamProxy(&http.Request{URL: &url.URL{Scheme: "https", Host: addr}})
	if err != nil {
		return nil, fmt.Errorf("upstream proxy: %w", err)
	}
	if u != nil && u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("upstream proxy %s: %w", u.Redacted(), errProxyScheme)
	}
	return u, nil
}

var errProxyScheme = errors.New("only http:// and https:// upstream proxies are supported")

// connectVia opens a tunnel to addr through the upstream proxy pu: TLS to
// the proxy itself for https://, and the URL's credentials, if any, as
// Proxy-Authorization (Basic) — as net/http does for the other legs.
func (p *Proxy) connectVia(ctx context.Context, pu *url.URL, addr string) (net.Conn, error) {
	paddr := proxyHostPort(pu)
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", paddr)
	if err != nil {
		return nil, fmt.Errorf("upstream proxy %s: %w", paddr, err)
	}
	if pu.Scheme == "https" {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if p.upstreamProxyTLS != nil {
			cfg = p.upstreamProxyTLS.Clone()
		}
		cfg.ServerName = pu.Hostname()
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream proxy %s: TLS: %w", paddr, err)
		}
		conn = tc
	}
	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
	if auth := proxyAuthorization(pu); auth != "" {
		req += "Proxy-Authorization: " + auth + "\r\n"
	}
	if _, err := conn.Write([]byte(req + "\r\n")); err != nil {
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

// proxyAuthorization is the Basic credential in a proxy URL's userinfo, or
// "" without one.
func proxyAuthorization(u *url.URL) string {
	if u.User == nil {
		return ""
	}
	pass, _ := u.User.Password()
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pass))
}

// checkProxyEnv refuses, at startup, an upstream proxy the tunnel leg could
// not speak to. Tunnels are https requests to net/http's proxy selection, so
// the proxy is HTTPS_PROXY's (https_proxy's when that is unset), read as
// net/http reads it: a value without a scheme is http://. Anything but
// http:// and https:// is refused — socks5:// and socks5h:// among them:
// CONNECT sent to a SOCKS proxy would fail every tunnel at its first
// request, long after the launch looked fine. HTTP_PROXY serves only
// plain-HTTP forwarding, which net/http chains through SOCKS itself.
func checkProxyEnv(getenv func(string) string) error {
	name, v := "HTTPS_PROXY", getenv("HTTPS_PROXY")
	if v == "" {
		name, v = "https_proxy", getenv("https_proxy")
	}
	if v == "" {
		return nil
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" || u.Host == "" {
		if u2, err2 := url.Parse("http://" + v); err2 == nil {
			u, err = u2, nil
		}
	}
	if err != nil {
		return fmt.Errorf("upstream proxy %s: cannot read it as a proxy URL", name)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("upstream proxy %s=%s: %w; SOCKS is not, CONNECT tunnels cannot chain through it", name, u.Redacted(), errProxyScheme)
	}
	return nil
}
