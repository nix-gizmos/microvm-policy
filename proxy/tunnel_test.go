package main

import (
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func closedEndpoint(t *testing.T, upstream, tunnel string) *Endpoint {
	t.Helper()
	ep := &Endpoint{
		Prefix: "/forge", Upstream: upstream, Header: "authorization",
		AllowedPaths: []string{"/team"}, Tunnel: tunnel,
	}
	if err := ep.init(); err != nil {
		t.Fatal(err)
	}
	return ep
}

func TestClosesHost(t *testing.T) {
	ep := closedEndpoint(t, "https://forge.example", tunnelClosed)
	for host, want := range map[string]bool{
		"forge.example":     true,
		"FORGE.Example.":    true,  // as the allowlist normalises
		"api.forge.example": false, // subdomains are not affected
		"forge.example.com": false,
		"evilforge.example": false,
		"other.example":     false,
	} {
		if got := ep.closesHost(host); got != want {
			t.Errorf("closesHost(%q) = %v, want %v", host, got, want)
		}
	}
	for _, tunnel := range []string{"", tunnelOpen} {
		if closedEndpoint(t, "https://forge.example", tunnel).closesHost("forge.example") {
			t.Errorf("tunnel %q must leave the host to the allowlist", tunnel)
		}
	}
	for _, bad := range []string{"Closed", "shut", "yes"} {
		ep := &Endpoint{Prefix: "/forge", Upstream: "https://forge.example", Header: "authorization", AllowedPaths: []string{"/team"}, Tunnel: bad}
		if err := ep.init(); err == nil {
			t.Errorf("init accepted tunnel %q", bad)
		}
	}
}

// closedTargets starts two echo servers on one host, allowlisted both.
func closedTargets(t *testing.T) (target, other, host, allow string) {
	t.Helper()
	target = startEcho(t)
	host, _ = splitHostPort(target, 0)
	other = startEcho(t) // the same host, another port
	return target, other, host, target + "\n" + other + "\n"
}

func TestConnectClosedRefusedOnEveryPort(t *testing.T) {
	target, other, host, allow := closedTargets(t)
	ts, audit := newTestProxy(t, "enforce", allow, []*Endpoint{closedEndpoint(t, "http://"+host+":1", tunnelClosed)})
	for _, to := range []string{target, other} {
		resp, _, _ := connectVia(t, ts.URL, to)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("CONNECT %s = %d, want 403: the tunnel is closed", to, resp.StatusCode)
		}
		body, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(body), "tunnel is closed") || !strings.Contains(string(body), "/forge") {
			t.Errorf("denial must name the endpoint and why: %q", body)
		}
	}
	if !strings.Contains(audit.String(), `"kind":"connect"`) || !strings.Contains(audit.String(), `"decision":"deny"`) {
		t.Errorf("audit log missing the denial: %s", audit.String())
	}
}

func TestConnectOpenTunnelLeftToAllowlist(t *testing.T) {
	target, _, host, allow := closedTargets(t)
	for _, tunnel := range []string{"", tunnelOpen} {
		ts, _ := newTestProxy(t, "enforce", allow, []*Endpoint{closedEndpoint(t, "http://"+host+":1", tunnel)})
		if resp, _, _ := connectVia(t, ts.URL, target); resp.StatusCode != http.StatusOK {
			t.Errorf("tunnel %q: CONNECT = %d, want 200", tunnel, resp.StatusCode)
		}
	}
}

func TestConnectClosedShadowForwards(t *testing.T) {
	target, _, host, allow := closedTargets(t)
	ts, audit := newTestProxy(t, "log", allow, []*Endpoint{closedEndpoint(t, "http://"+host+":1", tunnelClosed)})
	resp, conn, br := connectVia(t, ts.URL, target)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %d, want 200 in log mode", resp.StatusCode)
	}
	if _, err := io.WriteString(conn, "ping\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := br.ReadString('\n'); err != nil || line != "ping\n" {
		t.Fatalf("echo through tunnel = %q, %v", line, err)
	}
	if !strings.Contains(audit.String(), `"decision":"would_deny"`) {
		t.Errorf("audit log missing would_deny: %s", audit.String())
	}
}

func TestForwardHTTPToClosedEndpointHost(t *testing.T) {
	_, _, host, allow := closedTargets(t)
	// Port 80 on the allowlist: the closed tunnel must be the only reason
	// for the 403.
	allow += net.JoinHostPort(host, "80") + "\n"
	ts, _ := newTestProxy(t, "enforce", allow, []*Endpoint{closedEndpoint(t, "http://"+host+":1", tunnelClosed)})
	proxyURL, _ := url.Parse(ts.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get("http://" + net.JoinHostPort(host, "80") + "/team/x")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("forward = %d, want 403", resp.StatusCode)
	}
	if !strings.Contains(string(body), "tunnel is closed") {
		t.Errorf("denial must name the closed tunnel: %q", body)
	}
}
