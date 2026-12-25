package main

// serve_lock_test.go — the serve face of the instance lock: the three
// exits of `xuansi serve` against a held or unusable lock file, the
// orphan's "standing down" exit line when the socket name is pulled
// out from under a live daemon, and the version probe's read-only
// holder report (it never creates the lock file and never spawns).

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xuansi/internal/instancelock"
	"xuansi/internal/testutil"
)

// sandboxServeEnv pins every XDG root to a per-test temp dir and stands
// discovery down: an in-process serve must never touch the host's real
// seat paths, and its registry must hold no discoverable boards.
func sandboxServeEnv(t *testing.T) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data"))
	t.Setenv("XDG_RUNTIME_DIR", root)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config")) // the default boards.conf resolves under it: hermetic zero-config
	t.Setenv("XUANSI_NO_DISCOVERY", "1")
}

// holdLock takes the instance lock for sock with zero waiting — the
// test process becomes the recorded holder — and releases it at
// cleanup.
func holdLock(t *testing.T, sock string) {
	t.Helper()
	lock, err := instancelock.Acquire(sock, instancelock.AcquireOptions{WaitFor: -1})
	if err != nil {
		t.Fatalf("acquire the instance lock for %s: %v", sock, err)
	}
	t.Cleanup(func() { lock.Release() })
}

// tightenLockWait shortens the default instance-lock wait for the test
// and restores it at cleanup.
func tightenLockWait(t *testing.T, wait time.Duration) {
	t.Helper()
	orig := instancelock.LockWaitFor
	instancelock.LockWaitFor = wait
	t.Cleanup(func() { instancelock.LockWaitFor = orig })
}

// TestServeLockHeldExitsThree: the lock is held and nothing answers at
// the socket — serve waits out the (tightened) wait limit, reports the
// holder on stderr, and exits with the serve-only locked code.
func TestServeLockHeldExitsThree(t *testing.T) {
	sandboxServeEnv(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "held.sock")
	holdLock(t, sock)
	tightenLockWait(t, 300*time.Millisecond)

	var out, errb bytes.Buffer
	code := run(strings.NewReader(""), &out, &errb, []string{"serve", "--sock", sock, "--no-discovery"})
	if code != exitLocked {
		t.Fatalf("exit = %d, want %d (stderr %q)", code, exitLocked, errb.String())
	}
	wantHead := fmt.Sprintf("xuansi serve: instance lock %s is held by pid %d (since ",
		instancelock.LockPath(sock), os.Getpid())
	if !strings.Contains(errb.String(), wantHead) {
		t.Fatalf("stderr = %q, want it to carry %q", errb.String(), wantHead)
	}
	wantTail := fmt.Sprintf(" but nothing answers at %s — leaving; it stands down by itself within seconds, or ask the host operator to kill pid %d, then retry",
		sock, os.Getpid())
	if !strings.Contains(errb.String(), wantTail) {
		t.Fatalf("stderr = %q, want it to carry %q", errb.String(), wantTail)
	}
	if out.String() != "" {
		t.Fatalf("stdout = %q, want empty", out.String())
	}
}

// TestServeLockUnusableExitsOne: a directory at the lock path — serve
// refuses to start with the unusable-lock sentence and the plain
// runtime failure code; it must not claim another daemon is listening.
func TestServeLockUnusableExitsOne(t *testing.T) {
	sandboxServeEnv(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "held.sock")
	if err := os.Mkdir(instancelock.LockPath(sock), 0o700); err != nil {
		t.Fatalf("mkdir the lock path: %v", err)
	}

	var out, errb bytes.Buffer
	code := run(strings.NewReader(""), &out, &errb, []string{"serve", "--sock", sock, "--no-discovery"})
	if code != exitError {
		t.Fatalf("exit = %d, want %d (stderr %q)", code, exitError, errb.String())
	}
	want := fmt.Sprintf("xuansi serve: instance lock file is unusable: %s is a directory — remove it, or start serve with --sock under another path",
		instancelock.LockPath(sock))
	if !strings.Contains(errb.String(), want) {
		t.Fatalf("stderr = %q, want it to carry %q", errb.String(), want)
	}
	if strings.Contains(errb.String(), "another daemon is already listening") {
		t.Fatalf("stderr = %q, must not claim another daemon is listening", errb.String())
	}
}

// TestServeStandsDownWhenSocketNameRemoved: the socket name is pulled
// out from under a live daemon — the self-inspection patrol stands it
// down, the exit line names the reason (not an idle exit), and the
// graceful shutdown leaves no socket behind.
func TestServeStandsDownWhenSocketNameRemoved(t *testing.T) {
	sandboxServeEnv(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "held.sock")

	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() {
		done <- run(strings.NewReader(""), &out, &errb, []string{
			"serve", "--sock", sock, "--no-discovery", "--no-provision", "--idle-exit", "0", "--grace-ttl", "10s"})
	}()
	awaitCmdSock(t, sock)
	os.Remove(sock)

	select {
	case code := <-done:
		if code != exitOK {
			t.Fatalf("exit = %d, want %d (stderr %q)", code, exitOK, errb.String())
		}
		want := "xuansi: standing down — socket path " + sock + " is gone"
		if !strings.Contains(out.String(), want) {
			t.Fatalf("stdout = %q, want it to carry %q", out.String(), want)
		}
		if strings.Contains(out.String(), "idle exit") {
			t.Fatalf("stdout = %q, must not report an idle exit", out.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve never returned after the socket name was removed")
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("socket path %s still exists after the stand-down (stat err = %v)", sock, err)
	}
}

// TestVersionLockHeldNamesHolder: the lock is held, nothing answers —
// the version report adds one read-only holder line after the
// not-running line, naming the pid it would take to clear.
func TestVersionLockHeldNamesHolder(t *testing.T) {
	sandboxServeEnv(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "held.sock")
	holdLock(t, sock)

	out, code := runVersionCapture(t, []string{"--sock", sock})
	if code != exitOK {
		t.Fatalf("exit = %d, want %d", code, exitOK)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("stdout = %q, want exactly three lines (client, not running, instance lock)", out)
	}
	if lines[0] != "xuansi "+Version {
		t.Fatalf("first line = %q, want the client version line", lines[0])
	}
	if lines[1] != "daemon: not running (sock "+sock+")" {
		t.Fatalf("second line = %q, want the not-running line", lines[1])
	}
	pid := fmt.Sprintf("%d", os.Getpid())
	wantHead := "instance lock " + instancelock.LockPath(sock) + ": held by pid " + pid + " (since "
	wantTail := ") — a daemon holds the lock without answering on the socket; it stands down within seconds, or kill pid " + pid
	if !strings.HasPrefix(lines[2], wantHead) || !strings.HasSuffix(lines[2], wantTail) {
		t.Fatalf("third line = %q, want the holder line %q…%q", lines[2], wantHead, wantTail)
	}
}

// TestVersionLockHeldRecordUnreadable: the holder record is NULed out —
// the version report still carries the held-lock line, in its
// unreadable-record shape.
func TestVersionLockHeldRecordUnreadable(t *testing.T) {
	sandboxServeEnv(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "held.sock")
	holdLock(t, sock)
	lp := instancelock.LockPath(sock)
	f, err := os.OpenFile(lp, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open the lock file: %v", err)
	}
	if _, err := f.WriteAt(make([]byte, 64), 1); err != nil {
		t.Fatalf("clear the holder record: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close the lock file: %v", err)
	}

	out, code := runVersionCapture(t, []string{"--sock", sock})
	if code != exitOK {
		t.Fatalf("exit = %d, want %d", code, exitOK)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("stdout = %q, want exactly three lines (client, not running, instance lock)", out)
	}
	if lines[0] != "xuansi "+Version {
		t.Fatalf("first line = %q, want the client version line", lines[0])
	}
	if lines[1] != "daemon: not running (sock "+sock+")" {
		t.Fatalf("second line = %q, want the not-running line", lines[1])
	}
	want := "instance lock " + lp + ": held (holder record unreadable) — retry shortly, or ask the host operator to check the holder"
	if lines[2] != want {
		t.Fatalf("third line = %q, want %q", lines[2], want)
	}
}

// TestVersionProbeNeverCreatesLockFile: a version probe on a fresh
// path — the report is exactly the client line and the not-running
// line, and the probe leaves no lock file behind (read-only by
// contract; the serveSpawn pin in runVersionCapture covers the
// never-spawn half).
func TestVersionProbeNeverCreatesLockFile(t *testing.T) {
	sandboxServeEnv(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "fresh.sock")

	out, code := runVersionCapture(t, []string{"--sock", sock})
	if code != exitOK {
		t.Fatalf("exit = %d, want %d", code, exitOK)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("stdout = %q, want exactly the client line and the not-running line", out)
	}
	if lines[0] != "xuansi "+Version {
		t.Fatalf("first line = %q, want the client version line", lines[0])
	}
	if lines[1] != "daemon: not running (sock "+sock+")" {
		t.Fatalf("second line = %q, want the not-running line", lines[1])
	}
	if _, err := os.Stat(instancelock.LockPath(sock)); !os.IsNotExist(err) {
		t.Fatalf("lock file %s exists after a version probe (stat err = %v)", instancelock.LockPath(sock), err)
	}
}
