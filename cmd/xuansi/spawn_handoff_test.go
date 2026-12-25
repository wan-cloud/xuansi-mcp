package main

// spawn_handoff_test.go — ensureDaemon's version-handoff leg
// (maybeHandoffVersionMismatch + waitSockClosed) against REAL unix
// sockets and a scripted stand-in daemon. The discipline under pin:
//
//   - a matching version rides the old daemon (zero spawn, zero
//     shutdown_if_idle crossings);
//   - a dev/unpinned build never probes (any daemon acceptable);
//   - a mismatched IDLE daemon answers shutdown:true, stands down
//     (socket closes), and only then does the spawner fire — the
//     fresh serve replaces it;
//   - a mismatched BUSY daemon is left running (never killed, no
//     spawn);
//   - a pre-0.8.1 daemon (unknown request type on both requests) is
//     left running too.

import (
	"net"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"xuansi/internal/server"
	"xuansi/internal/testutil"
)

// handoffFake is the stand-in daemon: one connection, every
// daemon_info/shutdown_if_idle answered from the knobs below. The
// busy/unsupported modes leave it listening forever (the
// never-killed shapes); the idle mode stands it down after the
// shutdown_if_idle reply (the graceful exit the handoff waits for).
type handoffFake struct {
	ln   net.Listener
	reqs chan string

	// ver is daemon_info's answer ("" = the unknown-request refusal —
	// a pre-0.8.1 daemon).
	ver string
	// mode picks shutdown_if_idle's answer.
	mode handoffMode

	// standDownAfter delays the idle stand-down: after the
	// shutdown_if_idle reply crosses, the fake waits this long before
	// closing exited and the listener — the shape of an old daemon
	// whose teardown holds on a while after promising to go. Zero
	// (the default) is the immediate stand-down every other test
	// wants. Guarded by mu: a test may pin it while the fake's
	// goroutine is already parked in Accept.
	standDownAfter time.Duration
	mu             sync.Mutex

	exited chan struct{} // closed once the idle-mode fake stood down
}

type handoffMode int

const (
	handoffIdle        handoffMode = iota // shutdown:true — the fake exits
	handoffBusy                           // the busy census — the fake stays
	handoffUnsupported                    // unknown request type — the fake stays
)

// newHandoffFake binds the sock and serves ONE connection per dial
// round (the probe connection); the mode decides its lifetime.
func newHandoffFake(t *testing.T, sock string, ver string, mode handoffMode) *handoffFake {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("handoffFake listen: %v", err)
	}
	f := &handoffFake{ln: ln, reqs: make(chan string, 8), ver: ver, mode: mode, exited: make(chan struct{})}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		f.serveConn(t, conn)
	}()
	return f
}

func (f *handoffFake) serveConn(t *testing.T, conn net.Conn) {
	for {
		var req server.Request
		if err := server.ReadMsg(conn, &req); err != nil {
			return
		}
		select {
		case f.reqs <- req.Type:
		default:
			t.Errorf("handoffFake: request queue overflow (%s)", req.Type)
		}
		var rep *server.Reply
		switch req.Type {
		case "daemon_info":
			if f.ver == "" {
				rep = &server.Reply{Type: "reply", ID: req.ID, Error: &server.RPCError{
					Class: "server", Msg: "unknown request type \"daemon_info\""}}
			} else {
				rep = &server.Reply{Type: "reply", ID: req.ID, Result: map[string]any{
					"version": f.ver, "pid": 4242.0, "sock": "fake",
					"started_at": "2026-12-12T00:00:00Z"}}
			}
		case "shutdown_if_idle":
			switch f.mode {
			case handoffBusy:
				rep = &server.Reply{Type: "reply", ID: req.ID, Result: map[string]any{
					"shutdown": false, "busy": true, "clients": 2.0,
					"leases": 1.0, "captures": 0.0, "pid": 4242.0}}
			case handoffUnsupported:
				rep = &server.Reply{Type: "reply", ID: req.ID, Error: &server.RPCError{
					Class: "server", Msg: "unknown request type \"shutdown_if_idle\""}}
			default: // handoffIdle: promise + stand down
				rep = &server.Reply{Type: "reply", ID: req.ID, Result: map[string]any{
					"shutdown": true, "pid": 4242.0}}
				if err := server.WriteMsg(conn, rep); err != nil {
					return
				}
				f.mu.Lock()
				standDown := f.standDownAfter
				f.mu.Unlock()
				if standDown > 0 {
					time.Sleep(standDown)
				}
				// Mark stand-down before closing the listener: once ln.Close()
				// returns, waitSockClosed on the client goroutine can observe
				// the closed socket and invoke the spawn hook before this
				// goroutine executes the next statement.
				close(f.exited)
				f.ln.Close() // the graceful exit: the socket goes away
				return
			}
		default:
			t.Errorf("handoffFake: unexpected request type %s", req.Type)
			return
		}
		if err := server.WriteMsg(conn, rep); err != nil {
			return
		}
	}
}

// setStandDownAfter pins the idle stand-down delay (see
// standDownAfter). It locks: the fake's goroutine may already be
// parked in Accept when a test pins it.
func (f *handoffFake) setStandDownAfter(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.standDownAfter = d
}

// wantReq receives the next crossed request type (bounded).
func (f *handoffFake) wantReq(t *testing.T, what string) string {
	t.Helper()
	select {
	case r := <-f.reqs:
		return r
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for the daemon to receive %s", what)
		return ""
	}
}

// overrideWantVersion pins the spawner's expected version for the
// test (restored at cleanup).
func overrideWantVersion(t *testing.T, v string) {
	t.Helper()
	orig := spawnExpectedVersion
	spawnExpectedVersion = func() string { return v }
	t.Cleanup(func() { spawnExpectedVersion = orig })
}

// TestEnsureDaemonMatchingVersionRides: the running daemon already
// reports this binary's version — no shutdown_if_idle is ever
// crossed, no serve spawns, ensureDaemon returns nil.
func TestEnsureDaemonMatchingVersionRides(t *testing.T) {
	quietSlog(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "match.sock")
	f := newHandoffFake(t, sock, "0.9.0", handoffIdle)
	overrideWantVersion(t, "0.9.0")
	spawned := false
	overrideSpawn(t, func(sock, logPath string) *exec.Cmd { // fails loudly: must never fire
		spawned = true
		return noOpCmd()
	})

	if err := ensureDaemon(sock); err != nil {
		t.Fatalf("ensureDaemon: %v", err)
	}
	if spawned {
		t.Fatal("a matching version spawned a replacement serve")
	}
	if got := f.wantReq(t, "daemon_info"); got != "daemon_info" {
		t.Fatalf("first request = %q, want daemon_info", got)
	}
	select {
	case r := <-f.reqs:
		t.Fatalf("unexpected second request %q — a matching daemon must never be asked to stand down", r)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestEnsureDaemonDevVersionNeverProbes: a dev build (or "") pins no
// version — the old daemon is acceptable sight unseen, zero probes.
func TestEnsureDaemonDevVersionNeverProbes(t *testing.T) {
	quietSlog(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "dev.sock")
	f := newHandoffFake(t, sock, "0.0.1", handoffIdle)
	overrideWantVersion(t, "dev")
	overrideSpawn(t, func(sock, logPath string) *exec.Cmd {
		t.Error("a dev build spawned a replacement serve")
		return noOpCmd()
	})

	if err := ensureDaemon(sock); err != nil {
		t.Fatalf("ensureDaemon: %v", err)
	}
	select {
	case r := <-f.reqs:
		t.Fatalf("a dev build probed the daemon (%q) — no pinned version means no check", r)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestEnsureDaemonHandoffSpawnsReplacement: the mismatched IDLE
// daemon answers shutdown:true, stands down (the socket closes), and
// only then does the spawner fire its replacement — the retry loop
// finds the NEW daemon (played beside the spawn seam, the established
// pattern) and ensureDaemon returns nil.
func TestEnsureDaemonHandoffSpawnsReplacement(t *testing.T) {
	quietSlog(t)
	sandboxStateDir(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "old.sock")
	f := newHandoffFake(t, sock, "0.8.0", handoffIdle)
	overrideWantVersion(t, "0.9.0")
	shrinkSpawnRetries(t, 10*time.Millisecond, 5*time.Second)

	var spawnAfterExit bool
	overrideSpawn(t, func(sock, logPath string) *exec.Cmd {
		select {
		case <-f.exited: // the old daemon stood down BEFORE the spawn
			spawnAfterExit = true
		default:
			t.Error("the replacement spawned before the old daemon stood down")
		}
		if c, derr := net.DialTimeout("unix", sock, 200*time.Millisecond); derr == nil {
			c.Close()
			t.Error("old daemon socket was still accepting when replacement spawned")
		}
		<-listenAndHold(t, sock, 0) // the NEW daemon: bound before the seam returns
		return noOpCmd()
	})

	if err := ensureDaemon(sock); err != nil {
		t.Fatalf("ensureDaemon: %v", err)
	}
	if !spawnAfterExit {
		t.Fatal("the replacement serve never spawned")
	}
	if got := f.wantReq(t, "daemon_info"); got != "daemon_info" {
		t.Fatalf("first request = %q, want daemon_info", got)
	}
	if got := f.wantReq(t, "shutdown_if_idle"); got != "shutdown_if_idle" {
		t.Fatalf("second request = %q, want shutdown_if_idle", got)
	}
}

// TestEnsureDaemonHandoffBusyKeepsDaemon: a mismatched BUSY daemon
// (the census says clients/leases live) is never killed — no spawn,
// ensureDaemon returns nil riding the old one.
func TestEnsureDaemonHandoffBusyKeepsDaemon(t *testing.T) {
	quietSlog(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "busy.sock")
	f := newHandoffFake(t, sock, "0.8.0", handoffBusy)
	overrideWantVersion(t, "0.9.0")
	overrideSpawn(t, func(sock, logPath string) *exec.Cmd {
		t.Error("a busy daemon was replaced — never kill a working daemon")
		return noOpCmd()
	})

	if err := ensureDaemon(sock); err != nil {
		t.Fatalf("ensureDaemon: %v", err)
	}
	if got := f.wantReq(t, "daemon_info"); got != "daemon_info" {
		t.Fatalf("first request = %q, want daemon_info", got)
	}
	if got := f.wantReq(t, "shutdown_if_idle"); got != "shutdown_if_idle" {
		t.Fatalf("second request = %q, want shutdown_if_idle", got)
	}
	// the old daemon is still listening (the fake's conn stays open —
	// the busy reply crossed and the handler loop is parked reading)
	select {
	case r := <-f.reqs:
		t.Fatalf("unexpected third request %q after the busy refusal", r)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestEnsureDaemonHandoffPre081KeepsDaemon: a daemon too old to know
// either request (both answered with the unknown-request refusal)
// stays running — the mismatch is only logged.
func TestEnsureDaemonHandoffPre081KeepsDaemon(t *testing.T) {
	quietSlog(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "ancient.sock")
	f := newHandoffFake(t, sock, "", handoffUnsupported)
	overrideWantVersion(t, "0.9.0")
	overrideSpawn(t, func(sock, logPath string) *exec.Cmd {
		t.Error("an unversioned pre-0.8.1 daemon was replaced — the handoff was unavailable, it stays")
		return noOpCmd()
	})

	if err := ensureDaemon(sock); err != nil {
		t.Fatalf("ensureDaemon: %v", err)
	}
	if got := f.wantReq(t, "daemon_info"); got != "daemon_info" {
		t.Fatalf("first request = %q, want daemon_info", got)
	}
	if got := f.wantReq(t, "shutdown_if_idle"); got != "shutdown_if_idle" {
		t.Fatalf("second request = %q, want shutdown_if_idle (attempted, refused as unknown)", got)
	}
}
