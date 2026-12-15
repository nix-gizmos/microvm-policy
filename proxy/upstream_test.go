package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

// authRecordingProxy is an upstream proxy that answers CONNECT with a
// tunnel that echoes, and records each CONNECT's Proxy-Authorization ("-"
// for none).
func authRecordingProxy(t *testing.T, useTLS bool) (*httptest.Server, *syncBuf) {
	t.Helper()
	seen := &syncBuf{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Proxy-Authorization")
		if auth == "" {
			auth = "-"
		}
		_, _ = fmt.Fprintf(seen, "%s %s %s\n", r.Method, r.Host, auth)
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
	})
	ts := httptest.NewUnstartedServer(h)
	if useTLS {
		ts.StartTLS()
	} else {
		ts.Start()
	}
	t.Cleanup(ts.Close)
	return ts, seen
}

// echoThrough opens a tunnel to target through ts and checks it echoes.
func echoThrough(t *testing.T, ts *httptest.Server, target string) {
	t.Helper()
	resp, conn, br := connectVia(t, ts.URL, target)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("CONNECT = %d %s, want 200", resp.StatusCode, body)
	}
	if _, err := io.WriteString(conn, "ping\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := br.ReadString('\n'); err != nil || line != "ping\n" {
		t.Fatalf("echo through chained tunnel = %q, %v", line, err)
	}
}

func TestConnectSendsUpstreamProxyCredentials(t *testing.T) {
	target := startEcho(t)
	upstream, seen := authRecordingProxy(t, false)
	u, _ := url.Parse(upstream.URL)

	ts, _ := newTestProxy(t, "enforce", target+"\n", nil)
	// A password with characters the URL must escape: sent decoded.
	chainThrough(t, ts, "http://corp%5Cuser:p%40ss:w@"+u.Host)
	echoThrough(t, ts, target)
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(`corp\user:p@ss:w`))
	if !strings.Contains(seen.String(), "CONNECT "+target+" "+want+"\n") {
		t.Errorf("upstream saw %q, want CONNECT with %s", seen.String(), want)
	}

	ts2, _ := newTestProxy(t, "enforce", target+"\n", nil)
	chainThrough(t, ts2, upstream.URL)
	echoThrough(t, ts2, target)
	if !strings.Contains(seen.String(), "CONNECT "+target+" -\n") {
		t.Errorf("upstream saw %q, want a CONNECT without credentials", seen.String())
	}
}

func TestConnectThroughHTTPSUpstreamProxy(t *testing.T) {
	target := startEcho(t)
	upstream, seen := authRecordingProxy(t, true)
	u, _ := url.Parse(upstream.URL)
	ts, _ := newTestProxy(t, "enforce", target+"\n", nil)
	chainThrough(t, ts, "https://agent:secret@"+u.Host)
	p, _ := ts.Config.Handler.(*Proxy)
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	p.upstreamProxyTLS = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}

	echoThrough(t, ts, target)
	if !strings.Contains(seen.String(), "Basic "+base64.StdEncoding.EncodeToString([]byte("agent:secret"))) {
		t.Errorf("upstream saw %q, want the credentials over TLS", seen.String())
	}

	// Without its roots the proxy's certificate is not trusted: no tunnel.
	p.upstreamProxyTLS = nil
	if resp, _, _ := connectVia(t, ts.URL, target); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("untrusted upstream proxy: CONNECT = %d, want 502", resp.StatusCode)
	}
}

func TestConnectRefusesUnusableUpstreamProxy(t *testing.T) {
	target := startEcho(t)
	for name, pick := range map[string]func(*http.Request) (*url.URL, error){
		"socks5": http.ProxyURL(&url.URL{Scheme: "socks5", Host: "127.0.0.1:1080"}),
		// An environment that cannot be read must not mean "dial direct".
		"error": func(*http.Request) (*url.URL, error) { return nil, errors.New("bad proxy env") },
	} {
		t.Run(name, func(t *testing.T) {
			ts, _ := newTestProxy(t, "enforce", target+"\n", nil)
			p, _ := ts.Config.Handler.(*Proxy)
			p.upstreamProxy = pick
			resp, _, _ := connectVia(t, ts.URL, target)
			if resp.StatusCode != http.StatusBadGateway {
				t.Errorf("CONNECT = %d, want 502", resp.StatusCode)
			}
		})
	}
}

func TestCheckProxyEnv(t *testing.T) {
	cases := []struct {
		env map[string]string
		ok  bool
	}{
		{map[string]string{}, true},
		{map[string]string{"HTTPS_PROXY": "http://proxy.corp:3128"}, true},
		{map[string]string{"HTTPS_PROXY": "https://u:p@proxy.corp"}, true}, //nolint:gosec // a test URL, no real credential
		{map[string]string{"HTTPS_PROXY": "proxy.corp:3128"}, true},        // http://, as net/http reads it
		{map[string]string{"HTTPS_PROXY": "socks5://127.0.0.1:1080"}, false},
		{map[string]string{"HTTPS_PROXY": "socks5h://u:secret@127.0.0.1:1080"}, false},
		{map[string]string{"https_proxy": "socks5://127.0.0.1:1080"}, false},
		// The upper-case one wins, as in net/http.
		{map[string]string{"HTTPS_PROXY": "http://proxy.corp:3128", "https_proxy": "socks5://x:1"}, true},
		{map[string]string{"HTTPS_PROXY": "ftp://proxy.corp"}, false},
		// Plain-HTTP forwarding only: net/http speaks SOCKS there itself.
		{map[string]string{"HTTP_PROXY": "socks5://127.0.0.1:1080"}, true},
	}
	for _, c := range cases {
		err := checkProxyEnv(func(k string) string { return c.env[k] })
		if (err == nil) != c.ok {
			t.Errorf("%v: err = %v, want ok=%v", c.env, err, c.ok)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("the error shows the proxy's password: %v", err)
		}
	}
}

func TestLoadRefusesSOCKSUpstreamProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "socks5h://127.0.0.1:1080")
	_, _, err := load(writeMinimalConfig(t))
	if err == nil || !strings.Contains(err.Error(), "HTTPS_PROXY") {
		t.Errorf("load with a SOCKS HTTPS_PROXY: %v, want a refusal naming it", err)
	}
}

// writeMinimalConfig writes a valid config (empty allowlist, no endpoints)
// and returns its path.
func writeMinimalConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	allowlist := filepath.Join(dir, "allow.txt")
	mustWrite(t, allowlist, "")
	config := filepath.Join(dir, "config.json")
	mustWrite(t, config, fmt.Sprintf(`{"mode":"enforce","allowlistFile":%q}`, allowlist))
	return config
}
