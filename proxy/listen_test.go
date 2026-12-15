package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// unixClient talks HTTP to the proxy over its socket.
func unixClient(path string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
	}}
}

func TestListenUnixSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.sock")
	ln, err := listen("unix:" + path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Type() != fs.ModeSocket || info.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = %v, want a socket with 0600", info.Mode())
	}
	if got := listenAddr(ln); got != "unix:"+path {
		t.Errorf("listenAddr = %q, want unix:%s", got, path)
	}

	ts, _ := newTestProxy(t, "enforce", "", []*Endpoint{anthropicEndpoint(t, "https://api.anthropic.com")})
	srv := &http.Server{Handler: ts.Config.Handler} //nolint:gosec // test server
	go func() { _ = srv.Serve(ln) }()
	resp, err := unixClient(path).Get("http://proxy/elsewhere")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "/anthropic") {
		t.Errorf("over the socket: %d %q, want the proxy's 404", resp.StatusCode, body)
	}

	_ = srv.Close()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("socket still there after close: %v", err)
	}
}

func TestListenUnixRefuses(t *testing.T) {
	dir := t.TempDir()

	t.Run("relative path", func(t *testing.T) {
		if _, err := listen("unix:proxy.sock"); err == nil {
			t.Error("listen accepted a relative socket path")
		}
	})

	t.Run("a file that is not a socket", func(t *testing.T) {
		path := filepath.Join(dir, "file")
		mustWrite(t, path, "keep me")
		if _, err := listen("unix:" + path); err == nil || !strings.Contains(err.Error(), "not a socket") {
			t.Errorf("listen over a regular file: %v, want a refusal", err)
		}
		if raw, _ := os.ReadFile(path); string(raw) != "keep me" {
			t.Error("the file was touched")
		}
	})

	t.Run("a directory that does not exist", func(t *testing.T) {
		if _, err := listen("unix:" + filepath.Join(dir, "nope", "s.sock")); err == nil {
			t.Error("listen succeeded without a directory")
		}
	})
}

func TestListenUnixRefusesLiveSocket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "live.sock")
	live, err := listen("unix:" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = live.Close() }()
	go func() {
		for {
			c, err := live.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if _, err := listen("unix:" + path); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("listen over a live socket: %v, want a refusal", err)
	}
}

func TestListenUnixReplacesStaleSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stale.sock")
	// A socket nothing listens on any more: a proxy that was killed.
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if ul, ok := stale.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = stale.Close()
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("the stale socket must be left behind for this test: %v", err)
	}
	ln, err := listen("unix:" + path)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	_ = ln.Close()
}

// A socket whose probe fails for another reason than a refusal is left in
// place: only ECONNREFUSED shows it abandoned. Here, no permission to
// connect to it.
func TestListenUnixKeepsSocketItCannotProbe(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root connects whatever the mode")
	}
	path := filepath.Join(t.TempDir(), "unprobed.sock")
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if ul, ok := stale.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = stale.Close()
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	if ln, err := listen("unix:" + path); err == nil {
		_ = ln.Close()
		t.Fatal("a socket that could not be probed was replaced")
	}
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("the socket was removed: %v", err)
	}
}

func TestListenTCP(t *testing.T) {
	ln, err := listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if got := listenAddr(ln); !strings.HasPrefix(got, "127.0.0.1:") || strings.HasSuffix(got, ":0") {
		t.Errorf("listenAddr = %q, want the bound 127.0.0.1 port", got)
	}
	if _, err := listen("127.0.0.1:notaport"); err == nil {
		t.Error("listen accepted a bad TCP address")
	}
}

// TestMain lets a test run the proxy's main() in a child process: the test
// binary re-executed with EGRESS_PROXY_TEST_CONFIG set.
func TestMain(m *testing.M) {
	if cfg := os.Getenv("EGRESS_PROXY_TEST_CONFIG"); cfg != "" {
		os.Args = []string{"egress-proxy", "-config", cfg}
		main()
		return
	}
	os.Exit(m.Run())
}

// startMain runs main() with config in a child process and waits until it
// says it is listening and ready() holds: main prints the line before it
// writes the port file.
func startMain(t *testing.T, config string, ready func() bool) (*exec.Cmd, *syncBuf) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$") //nolint:gosec // the test binary itself
	cmd.Env = append(os.Environ(), "EGRESS_PROXY_TEST_CONFIG="+config)
	out := &syncBuf{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), "listening on") || !ready() {
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatalf("the proxy did not come up: %s", out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	return cmd, out
}

func TestMainRemovesSocketOnSignal(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "proxy.sock")
	portFile := filepath.Join(dir, "port")
	allowlist := filepath.Join(dir, "allow.txt")
	mustWrite(t, allowlist, "")
	config := filepath.Join(dir, "config.json")
	mustWrite(t, config, fmt.Sprintf(`{"listen":"unix:%s","mode":"enforce","allowlistFile":%q,"portFile":%q,"auditLog":%q}`,
		sock, allowlist, portFile, filepath.Join(dir, "audit.jsonl")))

	want := "unix:" + sock + "\n"
	cmd, out := startMain(t, config, func() bool {
		raw, _ := os.ReadFile(portFile)
		return string(raw) == want
	})
	if !strings.Contains(out.String(), "listening on unix:"+sock+" (mode=enforce)") {
		t.Errorf("startup line = %q, want the socket named", out.String())
	}
	if _, err := os.Lstat(sock); err != nil {
		t.Fatalf("no socket while serving: %v", err)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	err := cmd.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("the proxy exited %v, want death by SIGTERM", err)
	}
	if ws, ok := exit.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Errorf("exit = %v, want death by SIGTERM, as without the handler", err)
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Errorf("socket left behind after SIGTERM: %v", err)
	}
}

func TestNotifyStopKeepsIgnoredSignalsIgnored(t *testing.T) {
	signal.Ignore(syscall.SIGHUP)
	defer signal.Reset(syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	stop := notifyStop()
	defer signal.Stop(stop)
	if !signal.Ignored(syscall.SIGHUP) {
		t.Error("SIGHUP, ignored at startup, is no longer ignored")
	}
	if signal.Ignored(syscall.SIGTERM) {
		t.Error("SIGTERM is ignored")
	}
}
