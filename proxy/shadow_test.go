package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// seenHeaders is an upstream that records the credential headers of each
// request, by path.
type seenHeaders struct {
	mu   sync.Mutex
	seen map[string]http.Header
}

func newSeenHeaders(t *testing.T) (*seenHeaders, *httptest.Server) {
	t.Helper()
	s := &seenHeaders{seen: map[string]http.Header{}}
	backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.seen[r.Method+" "+r.URL.Path] = r.Header.Clone()
		s.mu.Unlock()
	}))
	t.Cleanup(backend.Close)
	return s, backend
}

func (s *seenHeaders) get(key, header string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.seen[key]
	if !ok {
		return "", false
	}
	return h.Get(header), true
}

// send makes a request with the client's own (planted) credentials.
func send(t *testing.T, method, url string) int {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	req.Header.Set("X-Api-Key", "planted")
	req.Header.Set("X-Goog-Api-Key", "planted")
	req.Header.Set("Authorization", "Bearer guest-own")
	req.Header.Set("Cookie", "session=guest")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestShadowWithholdsCredentialOutsideRules(t *testing.T) {
	for _, header := range []string{"x-api-key", "x-goog-api-key", "authorization"} {
		t.Run(header, func(t *testing.T) {
			seen, backend := newSeenHeaders(t)
			ep := anthropicEndpoint(t, backend.URL)
			ep.Header = header
			ep.AllowedPaths = []string{"POST /v1/messages$"}
			ts, audit := newTestProxy(t, "log", "", []*Endpoint{ep})

			if status := send(t, http.MethodPost, ts.URL+"/anthropic/v1/messages"); status != http.StatusOK {
				t.Fatalf("granted: status = %d", status)
			}
			if got, _ := seen.get("POST /v1/messages", header); !strings.Contains(got, "proxy-held-key") {
				t.Errorf("granted request: %s = %q, want the host's key", header, got)
			}
			// Ungranted, by path and by method: forwarded, no credential.
			for _, key := range []string{"POST /v1/files", "GET /v1/messages"} {
				method, p, _ := strings.Cut(key, " ")
				if status := send(t, method, ts.URL+"/anthropic"+p); status != http.StatusOK {
					t.Fatalf("%s: status = %d, want it forwarded in log mode", key, status)
				}
				// Every credential-shaped header, and the endpoint's own.
				for _, h := range append([]string{header}, credentialHeaders...) {
					got, ok := seen.get(key, h)
					if !ok {
						t.Fatalf("%s never reached upstream", key)
					}
					if got != "" {
						t.Errorf("%s: upstream saw %s = %q, want no credential at all", key, h, got)
					}
				}
			}
			if n := strings.Count(audit.String(), `"decision":"would_deny"`); n != 2 {
				t.Errorf("want 2 would_deny entries, audit: %s", audit.String())
			}
		})
	}
}

func TestShadowUngrantedNeedsNoKeyFile(t *testing.T) {
	seen, backend := newSeenHeaders(t)
	ep := anthropicEndpoint(t, backend.URL)
	ep.key = ""
	ep.KeyFile = filepath.Join(t.TempDir(), "missing.json")
	if err := ep.initKeyFile(); err != nil {
		t.Fatal(err)
	}
	ts, _ := newTestProxy(t, "log", "", []*Endpoint{ep})
	// Ungranted: nothing to inject, so the missing file does not matter.
	if status := send(t, http.MethodGet, ts.URL+"/anthropic/v1/files"); status != http.StatusOK {
		t.Fatalf("ungranted: status = %d, want 200", status)
	}
	if got, _ := seen.get("GET /v1/files", "X-Api-Key"); got != "" {
		t.Errorf("ungranted: X-Api-Key = %q, want it stripped", got)
	}
	// Granted: still refused without a usable credential, in log mode too.
	if status := send(t, http.MethodGet, ts.URL+"/anthropic/v1/messages"); status != http.StatusServiceUnavailable {
		t.Fatalf("granted: status = %d, want 503", status)
	}
}

func TestShadowOAuthPassthroughUnchanged(t *testing.T) {
	seen, backend := newSeenHeaders(t)
	ep := anthropicEndpoint(t, backend.URL)
	ep.key = "" // OAuth: no host credential to withhold
	ts, _ := newTestProxy(t, "log", "", []*Endpoint{ep})
	if status := send(t, http.MethodGet, ts.URL+"/anthropic/v1/files"); status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if got, _ := seen.get("GET /v1/files", "Authorization"); got != "Bearer guest-own" {
		t.Errorf("Authorization = %q, want the client's own token, as on a granted path", got)
	}
}

func TestShadowKeepsBudget(t *testing.T) {
	_, backend := newSeenHeaders(t)
	ep := anthropicEndpoint(t, backend.URL)
	ep.Budget = &Budget{MaxRequests: 1}
	ts, audit := newTestProxy(t, "log", "", []*Endpoint{ep})
	// An ungranted request still goes upstream, so it still counts.
	if status := send(t, http.MethodGet, ts.URL+"/anthropic/v1/files"); status != http.StatusOK {
		t.Fatalf("first: status = %d, want 200", status)
	}
	if status := send(t, http.MethodGet, ts.URL+"/anthropic/v1/files"); status != http.StatusForbidden {
		t.Fatalf("second: status = %d, want 403 past the budget, in log mode too", status)
	}
	if !strings.Contains(audit.String(), `"decision":"over_budget"`) {
		t.Errorf("audit log missing over_budget: %s", audit.String())
	}
}
