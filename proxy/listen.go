package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// unixPrefix marks a Config.Listen that names a Unix socket path instead of
// a TCP address: "unix:/run/user/1000/egress/proxy.sock".
const unixPrefix = "unix:"

// listen opens Config.Listen. A TCP address accepts every local client: on
// 127.0.0.1 that is anyone on the host, which a single-user host can live
// with. On a shared one the Unix socket is the way: it is created mode 0600,
// so only the proxy's own user can connect (and spend the session's
// credentials and budget), and it is removed when the listener closes.
func listen(addr string) (net.Listener, error) {
	path, ok := strings.CutPrefix(addr, unixPrefix)
	if !ok {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("listen %s: %w", addr, err)
		}
		return ln, nil
	}
	if !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("listen %s: the socket path must be absolute", addr)
	}
	if err := removeStaleSocket(path); err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	// The umask, not a chmod after the fact: there is no moment at which the
	// socket exists with a looser mode. Nothing else in the process creates
	// files while the listener starts.
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	// net.Listen's listener unlinks the socket on Close; say so explicitly.
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(true)
	}
	return ln, nil
}

// removeStaleSocket clears the way for a socket at path: nothing there, or a
// socket left by a proxy that is gone (nothing answers on it), is fine and
// the latter is removed. A socket something still answers on, and anything
// that is not a socket, are refused: the proxy does not take over another
// one's socket or delete a file it did not make.
func removeStaleSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat: %w", err)
	}
	if info.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("%s exists and is not a socket", path)
	}
	// Only a refused connection shows the socket abandoned. Any other
	// failure (EAGAIN from a live listener's full backlog, a timeout, no
	// permission) leaves it in place.
	c, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		_ = c.Close()
		return fmt.Errorf("%s is in use by another listener", path)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("%s: cannot tell whether it is in use, so leaving it: %w", path, err)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove stale socket: %w", err)
	}
	return nil
}

// listenAddr is how the listener's address is reported, on stdout and in
// PortFile: "unix:<path>" for a socket, the bound host:port otherwise.
func listenAddr(ln net.Listener) string {
	if ln.Addr().Network() == "unix" {
		return unixPrefix + ln.Addr().String()
	}
	return ln.Addr().String()
}

// notifyStop delivers the signals that end the proxy (SIGTERM, SIGINT,
// SIGHUP) to the returned channel, so it can close its listener first. A
// signal ignored at startup (nohup's SIGHUP) stays ignored: Notify would
// otherwise make it fatal.
func notifyStop() chan os.Signal {
	stop := make(chan os.Signal, 1)
	for _, s := range []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} {
		if !signal.Ignored(s) {
			signal.Notify(stop, s)
		}
	}
	return stop
}
