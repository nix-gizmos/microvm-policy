package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseRule(t *testing.T) {
	valid := map[string]pathRule{
		"/v1/messages":                          {segs: []string{"v1", "messages"}},
		"/v1/messages$":                         {segs: []string{"v1", "messages"}, exact: true},
		"POST /v1/messages$":                    {method: "POST", segs: []string{"v1", "messages"}, exact: true},
		"GET  /team/app.git/info/refs":          {method: "GET", segs: []string{"team", "app.git", "info", "refs"}},
		"GET\t/x":                               {method: "GET", segs: []string{"x"}},
		"POST /team/*/git-upload-pack$":         {method: "POST", segs: []string{"team", "*", "git-upload-pack"}, exact: true},
		"/*/*/info/refs":                        {segs: []string{"*", "*", "info", "refs"}},
		"/v1beta/models/gemini:generateContent": {segs: []string{"v1beta", "models", "gemini:generateContent"}},
	}
	for in, want := range valid {
		got, err := parseRule(in)
		if err != nil {
			t.Errorf("parseRule(%q): %v", in, err)
			continue
		}
		if got.method != want.method || got.exact != want.exact || strings.Join(got.segs, "|") != strings.Join(want.segs, "|") {
			t.Errorf("parseRule(%q) = %+v, want %+v", in, got, want)
		}
	}
	invalid := []string{
		"", "/", "/$", "v1/messages", "/v1/messages/", "/v1/../files", "/v1//x", "/v1/./x",
		"/v1$/messages", "/v1/messages$$", "get /v1/messages", "Post /x", "GET", "GET ",
		"GET /x extra", "POST v1/messages", " /v1/messages", "/v1/messages ", "/team/a*/x",
		"/team/**/x", "/v1/%2e%2e/x", "/a\\b", "1GET /x", "G-T /x",
	}
	for _, in := range invalid {
		if r, err := parseRule(in); err == nil {
			t.Errorf("parseRule(%q) = %+v, want an error", in, r)
		}
	}
}

func TestRuleMatches(t *testing.T) {
	rules := []string{
		"GET /team/*/info/refs",
		"POST /team/*/git-upload-pack$",
		"/v1/messages$",
		"/v1/models",
	}
	cases := []struct {
		method, path string
		want         bool
	}{
		{"GET", "/team/app.git/info/refs", true},
		{"POST", "/team/app.git/info/refs", false}, // method-limited
		{"GET", "/team/app.git/info/refs/x", true}, // subtree
		{"GET", "/team/info/refs", false},          // * is one segment, not zero
		{"GET", "/team/a/b/info/refs", false},      // nor two
		{"POST", "/team/app.git/git-upload-pack", true},
		{"POST", "/team/app.git/git-upload-pack/x", false}, // exact
		{"GET", "/team/app.git/git-upload-pack", false},
		{"POST", "/Team/app.git/git-upload-pack", false}, // case-sensitive
		{"post", "/team/app.git/git-upload-pack", false}, // methods too
		{"DELETE", "/v1/messages", true},                 // no method: any
		{"GET", "/v1/messages/batches", false},
		{"GET", "/v1/models", true},
		{"GET", "/v1/models/claude", true},
		{"GET", "/v1/modelsx", false},
		{"GET", "/", false},
	}
	for _, c := range cases {
		if got := pathAllowed(rules, c.method, c.path); got != c.want {
			t.Errorf("%s %s: allowed = %v, want %v", c.method, c.path, got, c.want)
		}
	}
	if pathAllowed([]string{"not a rule"}, "GET", "/x") {
		t.Error("an unparseable rule must grant nothing")
	}
}

func gitEndpoint(t *testing.T, upstream string) *Endpoint {
	t.Helper()
	ep := anthropicEndpoint(t, upstream)
	ep.Prefix = "/forge"
	ep.Header = "authorization"
	ep.AllowedPaths = []string{
		"GET /team/app.git/info/refs",
		"POST /team/app.git/git-upload-pack$",
	}
	return ep
}

func TestEndpointMethodAndWildcardRules(t *testing.T) {
	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer backend.Close()
	ts, audit := newTestProxy(t, "enforce", "", []*Endpoint{gitEndpoint(t, backend.URL)})
	cases := []struct {
		method, path string
		want         int
	}{
		{"GET", "/team/app.git/info/refs", http.StatusOK},
		{"POST", "/team/app.git/git-upload-pack", http.StatusOK},
		{"POST", "/team/app.git/git-receive-pack", http.StatusForbidden}, // read-only grant
		{"POST", "/team/app.git/info/refs", http.StatusForbidden},
		{"GET", "/team/App.git/info/refs", http.StatusForbidden},
		{"GET", "/team/other.git/info/refs", http.StatusForbidden},
	}
	for _, c := range cases {
		before := hits.Load()
		req, _ := http.NewRequest(c.method, ts.URL+"/forge"+c.path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s %s: status = %d, want %d", c.method, c.path, resp.StatusCode, c.want)
		}
		if reached := hits.Load() > before; reached != (c.want == http.StatusOK) {
			t.Errorf("%s %s: reached upstream = %v", c.method, c.path, reached)
		}
	}
	if !strings.Contains(audit.String(), `"path":"/team/app.git/git-receive-pack","decision":"deny"`) {
		t.Errorf("audit log missing the denied push: %s", audit.String())
	}
}

func TestEndpointRefusesNonCanonicalPaths(t *testing.T) {
	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer backend.Close()
	ep := anthropicEndpoint(t, backend.URL)
	ep.AllowedPaths = []string{"/v1"} // everything below is granted: only canonicity refuses
	paths := []string{
		"/v1/messages/../files",
		"/v1/./messages",
		"/v1//messages",
		"/v1/messages/",
		"/v1/%2e%2e/x",
		"/v1/%2E/x",
		"/v1/a%2fb",
		"/v1/a%2Fb",
		"/v1/a%5cb",
		"/v1/a%252fb",
		"/v1/a\\b",
		"/v1/a%00b",
		"/v1/a%0ab",
		"//v1/x", // right after the prefix
	}
	for _, mode := range []string{"enforce", "log"} {
		ts, audit := newTestProxy(t, mode, "", []*Endpoint{ep})
		for _, p := range paths {
			target := "/anthropic" + p
			resp := rawRequest(t, ts.URL, "GET "+target+" HTTP/1.1\r\nHost: x\r\n\r\n", nil)
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s %s: status = %d, want 400", mode, target, resp.StatusCode)
			}
		}
		if hits.Load() != 0 {
			t.Fatalf("%s: a non-canonical path reached upstream", mode)
		}
		if strings.Contains(audit.String(), "would_deny") || !strings.Contains(audit.String(), `"decision":"deny"`) {
			t.Errorf("%s: non-canonical paths must be audited deny in both modes: %s", mode, audit.String())
		}
	}
	// The canonical forms pass, and an encoded character that is not a
	// separator is decoded and matched as itself.
	ts, _ := newTestProxy(t, "enforce", "", []*Endpoint{ep})
	for _, p := range []string{"/v1/messages", "/v1/a%41b", "/v1/models/gemini:x"} {
		resp := rawRequest(t, ts.URL, "GET /anthropic"+p+" HTTP/1.1\r\nHost: x\r\n\r\n", nil)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: status = %d, want 200", p, resp.StatusCode)
		}
	}
}

// A git pack is a large request body, streamed: the proxy must neither
// buffer nor cap it.
func TestEndpointStreamsLargeBodies(t *testing.T) {
	const size = 64 << 20
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, err := io.Copy(h, r.Body)
		if err != nil {
			t.Errorf("upstream read: %v", err)
		}
		_, _ = fmt.Fprintf(w, "%d %s", n, hex.EncodeToString(h.Sum(nil)))
	}))
	defer backend.Close()
	ts, _ := newTestProxy(t, "enforce", "", []*Endpoint{gitEndpoint(t, backend.URL)})

	// A deterministic body of unknown length: sent chunked, as git sends a pack.
	pr, pw := io.Pipe()
	want := sha256.New()
	go func() {
		chunk := make([]byte, 1<<20)
		for i := 0; i < size/len(chunk); i++ {
			for j := range chunk {
				chunk[j] = byte(i + j)
			}
			_, _ = want.Write(chunk)
			if _, err := pw.Write(chunk); err != nil {
				return
			}
		}
		_ = pw.Close()
	}()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/forge/team/app.git/git-upload-pack", pr)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if exp := fmt.Sprintf("%d %s", size, hex.EncodeToString(want.Sum(nil))); string(body) != exp {
		t.Fatalf("upstream saw %q, want %q", body, exp)
	}
}

// Expect: 100-continue: the client holds the body back until it is told to
// send it, and the proxy must tell it.
func TestEndpointExpectContinue(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = w.Write(b)
	}))
	defer backend.Close()
	ts, _ := newTestProxy(t, "enforce", "", []*Endpoint{gitEndpoint(t, backend.URL)})

	conn, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	br := bufio.NewReader(conn)
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "POST /forge/team/app.git/git-upload-pack HTTP/1.1\r\nHost: x\r\n"+
		"Content-Length: 4\r\nExpect: 100-continue\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("no interim response before the body: %v", err)
	}
	if resp.StatusCode != http.StatusContinue {
		t.Fatalf("interim status = %d, want 100", resp.StatusCode)
	}
	_, _ = io.WriteString(conn, "pack")
	resp, err = http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "pack" {
		t.Fatalf("final response = %d %q, want 200 pack", resp.StatusCode, body)
	}
}
