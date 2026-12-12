package main

// version_cli_test.go — `xuansi version` against a REAL unix socket
// and a scripted stand-in daemon: the three report shapes (a
// versioned daemon, a pre-0.8.1 refusal, nothing listening), the
// --version / -version aliases, and the never-spawn pin (the probe
// dials directly — a serveSpawn seam firing here means the command
// conjured a daemon, which its contract forbids).

import (
	"bytes"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"xuansi/internal/server"
	"xuansi/internal/testutil"
)

// verServe listens on sock and answers every daemon_info request from
// the scripted reply (a nil reply answers the structured
// unknown-request refusal — the pre-0.8.1 shape). Requests beyond
// daemon_info fail the test loudly: the version probe crosses exactly
// one request shape.
func verServe(t *testing.T, sock string, reply map[string]any) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("verServe listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			var req server.Request
			if err := server.ReadMsg(conn, &req); err != nil {
				return
			}
			if req.Type != "daemon_info" {
				t.Errorf("version probe crossed %q, want daemon_info only", req.Type)
				return
			}
			rep := &server.Reply{Type: "reply", ID: req.ID, Result: reply}
			if reply == nil {
				rep = &server.Reply{Type: "reply", ID: req.ID,
					Error: &server.RPCError{Class: "server", Msg: "unknown request type \"daemon_info\""}}
			}
			if err := server.WriteMsg(conn, rep); err != nil {
				return
			}
		}
	}()
}

// runVersionCapture runs the command with a --sock override and
// returns (stdout, exit code). serveSpawn is pinned to FAIL: the
// version probe must never spawn a daemon.
func runVersionCapture(t *testing.T, args []string) (string, int) {
	t.Helper()
	orig := serveSpawn
	serveSpawn = func(sock, logPath string) *exec.Cmd {
		t.Error("xuansi version spawned a serve — the probe must dial directly, never auto-spawn")
		return noOpCmd()
	}
	t.Cleanup(func() { serveSpawn = orig })
	var stdout, stderr bytes.Buffer
	code := runVersion(strings.NewReader(""), &stdout, &stderr, args)
	return stdout.String(), code
}

// TestVersionReportsDaemon: the versioned-daemon shape — the client
// line, then the daemon line carrying version, pid and sock, exit 0.
func TestVersionReportsDaemon(t *testing.T) {
	sock := filepath.Join(testutil.ShortSockDir(t), "ver.sock")
	verServe(t, sock, map[string]any{
		"version": "0.8.1-test", "pid": 4242.0, "sock": sock,
		"started_at": "2026-12-12T00:00:00Z"})

	out, code := runVersionCapture(t, []string{"--sock", sock})
	if code != exitOK {
		t.Fatalf("exit = %d, want %d (stderr-free report)", code, exitOK)
	}
	wantClient := "xuansi " + Version
	if !strings.HasPrefix(out, wantClient+"\n") {
		t.Fatalf("stdout = %q, want the client line %q first", out, wantClient)
	}
	if !strings.Contains(out, "daemon: 0.8.1-test (pid 4242, sock "+sock+")") {
		t.Fatalf("stdout = %q, want the daemon identity line", out)
	}
}

// TestVersionPre081Daemon: the structured unknown-request refusal
// answers the honest pre-0.8.1 line — still exit 0, still the client
// line.
func TestVersionPre081Daemon(t *testing.T) {
	sock := filepath.Join(testutil.ShortSockDir(t), "ver-old.sock")
	verServe(t, sock, nil)

	out, code := runVersionCapture(t, []string{"--sock", sock})
	if code != exitOK {
		t.Fatalf("exit = %d, want %d", code, exitOK)
	}
	if !strings.Contains(out, "daemon: unknown (older than 0.8.1, sock "+sock+")") {
		t.Fatalf("stdout = %q, want the pre-0.8.1 line", out)
	}
}

// TestVersionNotRunning: nothing answers at the socket — the not
// running line, exit 0, and zero spawn attempts (the pin in
// runVersionCapture).
func TestVersionNotRunning(t *testing.T) {
	sock := filepath.Join(testutil.ShortSockDir(t), "ver-gone.sock")
	out, code := runVersionCapture(t, []string{"--sock", sock})
	if code != exitOK {
		t.Fatalf("exit = %d, want %d", code, exitOK)
	}
	if !strings.Contains(out, "daemon: not running (sock "+sock+")") {
		t.Fatalf("stdout = %q, want the not-running line", out)
	}
}

// TestVersionAliases: `xuansi --version` and `xuansi -version` route
// to the same command (the client line prints, no daemon needed).
func TestVersionAliases(t *testing.T) {
	for _, arg := range []string{"--version", "-version"} {
		var stdout, stderr bytes.Buffer
		code := run(strings.NewReader(""), &stdout, &stderr, []string{arg})
		if code != exitOK {
			t.Errorf("run(%q) exit = %d, want %d (stderr %q)", arg, code, exitOK, stderr.String())
		}
		if !strings.HasPrefix(stdout.String(), "xuansi "+Version+"\n") {
			t.Errorf("run(%q) stdout = %q, want the client line", arg, stdout.String())
		}
	}
}
