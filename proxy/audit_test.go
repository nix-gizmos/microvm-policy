package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cappedProxy is a Proxy whose audit log is the file at path, capped at max,
// with a usage file beside it.
func cappedProxy(t *testing.T, path string, maxBytes int64) (*Proxy, string) {
	t.Helper()
	a, err := openAuditLog(path, maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	usage := filepath.Join(filepath.Dir(path), "usage.json")
	p := &Proxy{mode: "enforce", audit: slog.New(slog.NewJSONHandler(a, nil)), auditLog: a, usageFile: usage}
	a.onDrop = p.writeUsage
	return p, usage
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
}

func usageAudit(t *testing.T, path string) auditState {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var u struct{ Audit *auditState }
	if err := json.Unmarshal(raw, &u); err != nil || u.Audit == nil {
		t.Fatalf("usage file has no audit state: %s (%v)", raw, err)
	}
	return *u.Audit
}

// checkCappedLines checks a capped log: decision lines within the cap, then
// the cap line, once. It returns the number of decision lines.
func checkCappedLines(t *testing.T, lines []string, maxBytes int) int {
	t.Helper()
	last := lines[len(lines)-1]
	if !strings.Contains(last, `"msg":"audit_log_capped"`) || !strings.Contains(last, fmt.Sprintf(`"maxBytes":%d`, maxBytes)) {
		t.Fatalf("last line = %q, want the cap line", last)
	}
	decisions := 0
	for _, l := range lines[:len(lines)-1] {
		if !strings.Contains(l, `"msg":"decision"`) {
			t.Errorf("unexpected line before the cap: %q", l)
		}
		decisions++
	}
	if strings.Count(strings.Join(lines, "\n"), "audit_log_capped") != 1 {
		t.Error("the cap line must be written once")
	}
	size := len(strings.Join(lines[:len(lines)-1], "\n")) + 1
	if size > maxBytes {
		t.Errorf("decision lines take %d bytes, past the %d cap", size, maxBytes)
	}
	return decisions
}

func TestAuditLogCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const maxBytes = 1000
	p, usage := cappedProxy(t, path, maxBytes)
	const total = 2500
	for i := range total {
		p.log("connect", fmt.Sprintf("h%d.example", i), 443, "", "deny")
	}

	decisions := checkCappedLines(t, readLines(t, path), maxBytes)

	s := p.auditLog.state()
	if !s.Capped || s.Dropped != int64(total-decisions) {
		t.Errorf("state = %+v, want capped with %d dropped", s, total-decisions)
	}
	// Refreshed on the first drop and every auditDropNotifyEvery: the usage
	// file lags by less than that, and exitReport brings it up to date.
	if got := usageAudit(t, usage); !got.Capped || got.Dropped < 1 || got.Dropped > s.Dropped || s.Dropped-got.Dropped >= auditDropNotifyEvery {
		t.Errorf("usage audit = %+v while %d were dropped", got, s.Dropped)
	}
	p.exitReport()
	if got := usageAudit(t, usage); got != s {
		t.Errorf("usage audit after exit = %+v, want %+v", got, s)
	}
}

func TestAuditLogCapCountsExistingContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	mustWrite(t, path, strings.Repeat("x", 990)+"\n")
	p, _ := cappedProxy(t, path, 1000)
	p.log("connect", "example.com", 443, "", "deny")
	lines := readLines(t, path)
	if len(lines) != 2 || !strings.Contains(lines[1], "audit_log_capped") {
		t.Fatalf("lines = %q, want the old content, then the cap line", lines)
	}
	if s := p.auditLog.state(); s.Dropped != 1 {
		t.Errorf("dropped = %d, want 1", s.Dropped)
	}
}

// failingWriter fails its first fail writes, then keeps what it is given.
// With part set, a failing write keeps that many bytes first, as a write
// cut short by a full disk does.
type failingWriter struct {
	fail int
	part int
	buf  strings.Builder
}

func (w *failingWriter) Write(b []byte) (int, error) {
	if w.fail > 0 {
		w.fail--
		n := min(w.part, len(b))
		w.buf.Write(b[:n])
		return n, os.ErrPermission
	}
	return w.buf.Write(b) //nolint:wrapcheck // test double
}

func TestAuditLogCapLineRetried(t *testing.T) {
	// The cap line's first two writes fail: it stays pending, the decision
	// lines are dropped, and the third call writes it, once.
	w := &failingWriter{fail: 2}
	a := &auditLog{w: w, max: 10}
	for range 4 {
		if _, err := a.Write([]byte("a decision line, over the cap\n")); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Count(w.buf.String(), "audit_log_capped"); got != 1 || !a.marked || a.dropped != 4 {
		t.Errorf("log %q (cap lines %d), marked %v, dropped %d; want one cap line, marked, 4 dropped", w.buf.String(), got, a.marked, a.dropped)
	}
}

func TestAuditLogCapLineResumed(t *testing.T) {
	// The cap line's first two writes stop after 10 bytes: the next ones
	// carry on from there, and the log ends with one whole JSON line.
	w := &failingWriter{fail: 2, part: 10}
	a := &auditLog{w: w, max: 10}
	for range 3 {
		if _, err := a.Write([]byte("a decision line, over the cap\n")); err != nil {
			t.Fatal(err)
		}
	}
	var line auditCapLine
	if err := json.Unmarshal([]byte(w.buf.String()), &line); err != nil || line.Msg != "audit_log_capped" || !a.marked {
		t.Errorf("log %q (%v), marked %v; want one whole cap line", w.buf.String(), err, a.marked)
	}
	if a.size != int64(w.buf.Len()) {
		t.Errorf("size %d, want %d", a.size, w.buf.Len())
	}
}

func TestAuditLogUncapped(t *testing.T) {
	a, err := openAuditLog("", 10)
	if err != nil {
		t.Fatal(err)
	}
	if a.w != os.Stderr || a.max != 0 {
		t.Errorf("no path: %+v, want stderr, uncapped", a)
	}
	// No usage key for an uncapped log.
	dir := t.TempDir()
	usage := filepath.Join(dir, "usage.json")
	p := &Proxy{auditLog: a, usageFile: usage}
	p.exitReport()
	raw, _ := os.ReadFile(usage)
	if strings.Contains(string(raw), `"audit"`) {
		t.Errorf("usage = %s, want no audit state for stderr", raw)
	}
}

func TestAuditLogMaxBytesConfig(t *testing.T) {
	dir := t.TempDir()
	allowlist := filepath.Join(dir, "allow.txt")
	mustWrite(t, allowlist, "")
	config := filepath.Join(dir, "config.json")

	mustWrite(t, config, fmt.Sprintf(`{"mode":"enforce","allowlistFile":%q}`, allowlist))
	cfg, err := readConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	if *cfg.AuditLogMaxBytes != defaultAuditLogMaxBytes {
		t.Errorf("default cap = %d, want %d", *cfg.AuditLogMaxBytes, defaultAuditLogMaxBytes)
	}

	auditPath := filepath.Join(dir, "audit.jsonl")
	mustWrite(t, config, fmt.Sprintf(`{"mode":"enforce","allowlistFile":%q,"auditLog":%q,"auditLogMaxBytes":4096}`, allowlist, auditPath))
	p, _, err := load(config)
	if err != nil {
		t.Fatal(err)
	}
	if p.auditLog.max != 4096 {
		t.Errorf("cap = %d, want 4096", p.auditLog.max)
	}

	for _, bad := range []string{"0", "-1"} {
		mustWrite(t, config, fmt.Sprintf(`{"mode":"enforce","allowlistFile":%q,"auditLogMaxBytes":%s}`, allowlist, bad))
		if _, err := readConfig(config); err == nil || !strings.Contains(err.Error(), "auditLogMaxBytes") {
			t.Errorf("auditLogMaxBytes %s: %v, want a refusal", bad, err)
		}
	}
}

func TestAuditLogResetToOwnerOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil { //nolint:gosec // the loose mode under test
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // past the umask: the loose mode under test
		t.Fatal(err)
	}
	if _, err := openAuditLog(path, 1000); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("existing audit log mode = %v, want 0600", info.Mode().Perm())
	}
	if raw, _ := os.ReadFile(path); string(raw) != "old\n" {
		t.Errorf("existing content = %q, want it kept", raw)
	}
}
