//go:build !windows

package main

// version_dial_test.go — the DIAL leg of the version probe's
// round-trip budget (unix-only: the wedge is kernel unix-socket
// semantics). A listening unix socket whose accept queue is full and
// never drained is the wedged-daemon's dial shape: on Linux a
// non-blocking connect answers EAGAIN at once, so the probe fails the
// dial fast either way — DialTimeout(versionProbeTimeout) is the hard
// bound that guarantees the dial leg can never hang regardless of how
// the kernel treats a full queue (refuse or block), keeping the dial
// under the same 500ms budget the deadline gives the write and read.

import (
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"xuansi/internal/testutil"
)

// TestVersionDialTimeoutBounded: the socket listens with a minimal
// accept backlog, the queue is already full of held-open connections,
// and nobody ever accepts. The probe must still answer fast and
// honestly: the dial fails (EAGAIN on Linux, a timeout anywhere a
// full queue blocks instead), the not-running line prints, exit 0 —
// never a hang.
func TestVersionDialTimeoutBounded(t *testing.T) {
	sock := filepath.Join(testutil.ShortSockDir(t), "ver-full.sock")
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	sa := &syscall.SockaddrUnix{Name: sock}
	if err := syscall.Bind(fd, sa); err != nil {
		t.Fatalf("bind: %v", err)
	}
	if err := syscall.Listen(fd, 1); err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { syscall.Close(fd) })

	// fill the accept queue with held-open connections nobody
	// accepts; the first filler dial that times out means the wedge
	// is armed
	var fillers []net.Conn
	t.Cleanup(func() {
		for _, c := range fillers {
			c.Close()
		}
	})
	for i := 0; i < 4; i++ {
		c, ferr := net.DialTimeout("unix", sock, 300*time.Millisecond)
		if ferr != nil {
			break // queue full: the wedge is armed
		}
		fillers = append(fillers, c)
	}

	type result struct {
		out  string
		code int
	}
	done := make(chan result, 1)
	go func() {
		out, code := runVersionCapture(t, []string{"--sock", sock})
		done <- result{out, code}
	}()
	var r result
	select {
	case r = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the probe hung on the dial — a full un-drained accept queue must be bounded by DialTimeout, not hang net.Dial")
	}
	if r.code != exitOK {
		t.Fatalf("exit = %d, want %d (the dial-timeout shape is still a successful report)", r.code, exitOK)
	}
	if !strings.Contains(r.out, "daemon: not running (sock "+sock+")") {
		t.Fatalf("stdout = %q, want the dial-timeout not-running line", r.out)
	}
}
