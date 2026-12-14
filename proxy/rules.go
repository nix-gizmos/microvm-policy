package main

import (
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
)

// An endpoint's allowedPaths are its rules: the capability grant. Grammar:
//
//	rule    = [ method 1*( SP / HTAB ) ] path [ "$" ]
//	method  = 1*( %x41-5A )            ; uppercase letters: GET, POST, …
//	path    = 1*( "/" segment )        ; clean, absolute, not "/"
//	segment = "*" / 1*literal-char     ; "*" alone, or a literal without "*"
//
// A rule without a method allows every method, so grants written before
// methods existed keep their meaning. A path matches itself and every path
// below it; with a trailing "$" only itself. "*" matches exactly one
// non-empty segment, whatever it holds: "/team/*/git-upload-pack$" admits
// /team/app.git/git-upload-pack, not /team/a/b/git-upload-pack. Matching is
// case-sensitive, methods and paths alike: a server that resolves names
// case-insensitively (Forgejo does, for owner and repository) sees a variant
// in another case denied, never admitted outside the grant.
//
// Rules are matched against the decoded request path, once the endpoint's
// prefix is stripped, and only after canonicalPath has accepted it: what is
// matched is exactly what goes upstream.
type pathRule struct {
	method string   // "" for any method
	segs   []string // the path's segments; "*" matches any one
	exact  bool     // trailing "$": the path itself, not its subtree
}

// parseRule reads one allowedPaths entry, or says why it is not a rule. An
// entry that parsed loosely could grant what its author did not mean, or
// silently grant nothing: refuse it at load instead.
func parseRule(s string) (pathRule, error) {
	var r pathRule
	p := s
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		r.method, p = s[:i], strings.TrimLeft(s[i:], " \t")
		if !isMethod(r.method) {
			return r, fmt.Errorf("allowedPaths entry %q: the method must be uppercase letters, like GET or POST, followed by the path", s)
		}
	}
	p, r.exact = strings.CutSuffix(p, "$")
	// Requests are matched after canonicalPath, which refuses anything
	// unclean, so an unclean entry (a trailing slash, a dot segment) could
	// never match: refuse it rather than ship a grant that silently grants
	// nothing — or, for "/", everything.
	if !strings.HasPrefix(p, "/") || p == "/" || path.Clean(p) != p || strings.ContainsAny(p, "$ \t%\\") {
		return r, fmt.Errorf("allowedPaths entry %q must be an optional method and a clean absolute path below the root, optionally ending in $ for an exact match", s)
	}
	r.segs = strings.Split(p[1:], "/")
	for _, seg := range r.segs {
		if seg != "*" && strings.Contains(seg, "*") {
			return r, fmt.Errorf("allowedPaths entry %q: * stands for one whole segment (/team/*/x), not part of one", s)
		}
	}
	return r, nil
}

func isMethod(m string) bool {
	if m == "" {
		return false
	}
	for _, c := range m {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}

// matches reports whether the rule admits method on the canonical path rest.
func (r pathRule) matches(method, rest string) bool {
	if r.method != "" && r.method != method {
		return false
	}
	segs := strings.Split(strings.TrimPrefix(rest, "/"), "/")
	if len(segs) < len(r.segs) || (r.exact && len(segs) != len(r.segs)) {
		return false
	}
	for i, want := range r.segs {
		if want != "*" && want != segs[i] {
			return false
		}
		if segs[i] == "" { // "*" never matches an empty segment
			return false
		}
	}
	return true
}

func validateAllowedPaths(allowed []string) error {
	if len(allowed) == 0 {
		return errors.New("allowedPaths must not be empty — an endpoint with no reachable path is a config error, not a default")
	}
	for _, a := range allowed {
		if _, err := parseRule(a); err != nil {
			return err
		}
	}
	return nil
}

// pathAllowed grants "/v1/messages" and everything below it, but
// "/v1/messages$" only that exact path: a subtree can hold endpoints the
// grant never meant, such as /v1/messages/batches, which stores results
// for later retrieval. An entry that does not parse grants nothing (init
// refuses one, so this only matters for an Endpoint built without it).
func pathAllowed(allowed []string, method, rest string) bool {
	for _, a := range allowed {
		if r, err := parseRule(a); err == nil && r.matches(method, rest) {
			return true
		}
	}
	return false
}

// encodedSeparators are percent-encodings a canonical request path never
// holds: "/" and "\" (a separator to some servers), "." (dot segments the
// upstream may resolve after decoding), and "%" itself (decoded twice, any
// of the others).
var encodedSeparators = []string{"%2f", "%5c", "%2e", "%25"}

// canonicalPath is the request's path below ep's prefix, decoded, or an
// error when the request is not canonical. Nothing is cleaned: a path the
// proxy would have to rewrite to match is one the upstream may read another
// way, so it is refused instead — "..", ".", "//", a trailing "/", a
// percent-encoded "/", "\", "." or "%", a backslash or a control character.
func canonicalPath(r *http.Request, prefix string) (string, error) {
	raw := r.RequestURI
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	if raw == "" {
		raw = r.URL.EscapedPath()
	}
	lower := strings.ToLower(raw)
	for _, enc := range encodedSeparators {
		if strings.Contains(lower, enc) {
			return "", fmt.Errorf("the path holds %s, a percent-encoded separator, dot or percent sign", strings.ToUpper(enc))
		}
	}
	rest := strings.TrimPrefix(r.URL.Path, prefix)
	if rest == "" {
		rest = "/"
	}
	if err := decodedPathError(rest); err != nil {
		return "", err
	}
	return rest, nil
}

// decodedPathError is canonicalPath's check of the decoded path.
func decodedPathError(rest string) error {
	if strings.ContainsAny(rest, "\\") {
		return errors.New("the path holds a backslash")
	}
	for _, c := range rest {
		if c < 0x20 || c == 0x7f {
			return errors.New("the path holds a control character")
		}
	}
	if path.Clean(rest) != rest {
		return errors.New("the path is not canonical: it holds \"..\", \".\", \"//\" or a trailing \"/\"")
	}
	return nil
}
