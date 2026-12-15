package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// defaultAuditLogMaxBytes caps the audit log file when the config names no
// cap: some 300 000 decision lines, far beyond an honest session, far below
// what fills a host's disk.
const defaultAuditLogMaxBytes = 64 << 20

// auditDropNotifyEvery is how often, in dropped lines, the usage file is
// refreshed past the cap (and on the first one): a guest flooding refused
// requests must not turn each into a file rewrite.
const auditDropNotifyEvery = 1000

// auditLog is the decision log's writer. A guest that makes refused requests
// forever would otherwise grow it without limit on the host's disk. Past
// maxBytes it stops writing decision lines, writes one line saying the cap
// was reached (msg "audit_log_capped"), and counts what it drops, which the
// usage file and the proxy's exit report. slog's handler hands each record
// over in one Write, so a line is either written whole or dropped whole.
type auditLog struct {
	mu   sync.Mutex
	w    io.Writer
	max  int64 // 0: no cap (stderr)
	size int64
	// capped is set once the cap is reached; dropped counts the decision
	// lines refused since. marked is set once the cap line is written:
	// until then each call tries it again, since egress-report's verdict
	// reads the cap from the log alone. pending is what of the cap line is
	// still to be written: a write cut short resumes where it stopped, so
	// the log never holds a broken line.
	capped  bool
	marked  bool
	pending []byte
	dropped int64
	// onDrop, when set, is called (outside the lock) on the first dropped
	// line and every auditDropNotifyEvery after it.
	onDrop func()
}

// auditCapLine is the line written once when the cap is reached.
type auditCapLine struct {
	Time     string `json:"time"`
	Level    string `json:"level"`
	Msg      string `json:"msg"`
	MaxBytes int64  `json:"maxBytes"`
}

func (a *auditLog) Write(b []byte) (int, error) {
	a.mu.Lock()
	if a.max == 0 || (!a.capped && a.size+int64(len(b)) <= a.max) {
		n, err := a.w.Write(b)
		a.size += int64(n)
		a.mu.Unlock()
		return n, err //nolint:wrapcheck // io.Writer passthrough
	}
	if !a.capped {
		a.capped = true
		fmt.Fprintf(os.Stderr, "egress-proxy: the audit log reached its cap of %d bytes; further decisions are counted, not written\n", a.max)
	}
	if !a.marked {
		a.writeCapLine()
	}
	a.dropped++
	notify := a.onDrop != nil && (a.dropped == 1 || a.dropped%auditDropNotifyEvery == 0)
	a.mu.Unlock()
	if notify {
		a.onDrop()
	}
	// Dropped on purpose: to the logger the line is written.
	return len(b), nil
}

// writeCapLine writes the cap line, or what of it a write cut short left;
// what is not written stays pending. Called with the lock held.
func (a *auditLog) writeCapLine() {
	if a.pending == nil {
		line, _ := json.Marshal(auditCapLine{
			Time: time.Now().Format(time.RFC3339Nano), Level: "WARN",
			Msg: "audit_log_capped", MaxBytes: a.max,
		})
		a.pending = append(line, '\n')
	}
	n, err := a.w.Write(a.pending)
	a.size += int64(n)
	a.pending = a.pending[n:]
	if len(a.pending) == 0 {
		a.marked = true
		a.pending = nil
		return
	}
	if err == nil {
		err = io.ErrShortWrite
	}
	fmt.Fprintf(os.Stderr, "egress-proxy: could not write the audit log's cap line (%v); trying again with the next decision\n", err)
}

// auditState is the audit log's line in the usage file.
type auditState struct {
	MaxBytes int64 `json:"maxBytes"`
	Capped   bool  `json:"capped"`
	Dropped  int64 `json:"dropped"`
}

func (a *auditLog) state() auditState {
	a.mu.Lock()
	defer a.mu.Unlock()
	return auditState{MaxBytes: a.max, Capped: a.capped, Dropped: a.dropped}
}

// openAuditLog opens the decision log: stderr, uncapped, when no path is
// configured; otherwise the file, appended to, mode 0600, capped at maxBytes
// counting what it already holds.
func openAuditLog(path string, maxBytes int64) (*auditLog, error) {
	if path == "" {
		return &auditLog{w: os.Stderr}, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("audit log: %w", err)
	}
	// An existing log keeps the mode it had: OpenFile's 0600 applies only to
	// a new one. The log names every host the session asked for, so it is
	// reset to owner-only (a FIFO or device someone points it at is left
	// alone).
	if info.Mode().IsRegular() && info.Mode().Perm() != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("audit log: %w", err)
		}
	}
	return &auditLog{w: f, max: maxBytes, size: info.Size()}, nil
}

// exitReport is the proxy's last word as it exits: the usage file brought up
// to date, and on stderr how many decision lines the cap dropped.
func (p *Proxy) exitReport() {
	p.writeUsage()
	if p.auditLog == nil {
		return
	}
	if s := p.auditLog.state(); s.Dropped > 0 {
		fmt.Fprintf(os.Stderr, "egress-proxy: the audit log was capped at %d bytes: %d decision line(s) were not written\n", s.MaxBytes, s.Dropped)
	}
}
