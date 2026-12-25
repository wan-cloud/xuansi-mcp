//go:build !windows

package instancelock

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestLockGrandchildDoesNotInherit checks that a child process does not
// inherit the lock handle: the grandchild outlives the killed helper, and
// the lock must still be free — an inherited descriptor would keep it held.
func TestLockGrandchildDoesNotInherit(t *testing.T) {
	dir := t.TempDir()
	stop := stopFileAt(t, dir)
	sock := filepath.Join(dir, "x.sock")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestLockHelperProcess$")
	cmd.Env = append(os.Environ(), "XUANSI_LOCK_HELPER_DIR="+dir, "XUANSI_LOCK_HELPER_GRANDCHILD=1")
	lines := readLines(cmd)
	line := waitForLine(t, lines, func(s string) bool { return strings.HasPrefix(s, "GRANDCHILD ") }, "GRANDCHILD")
	gcPid, err := strconv.Atoi(strings.TrimPrefix(line, "GRANDCHILD "))
	if err != nil {
		t.Fatalf("bad GRANDCHILD line %q: %v", line, err)
	}
	waitForLine(t, lines, func(s string) bool { return s == "LOCKED" }, "LOCKED")
	if _, err := Acquire(sock, zeroWait); !errors.Is(err, ErrHeld) {
		t.Fatalf("Acquire while the helper holds = %v, want ErrHeld", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait() // reaps the killed helper; its descriptor is gone now
	// The grandchild must still be alive while the stop file does not exist.
	if err := syscall.Kill(gcPid, 0); err != nil {
		t.Fatalf("grandchild %d died together with the helper: %v", gcPid, err)
	}
	if _, err := os.Stat(stop); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("stop file %s exists before the test is done", stop)
	}
	l, err := Acquire(sock, AcquireOptions{WaitFor: 2 * time.Second, RetryEvery: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("Acquire after the holder was killed = %v, want nil (the lock handle must not be inherited)", err)
	}
	if err := l.Release(); err != nil {
		t.Errorf("Release = %v, want nil", err)
	}
	// Let the orphaned grandchild see the stop file and exit before the
	// temp directory is removed.
	if err := os.WriteFile(stop, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500 && syscall.Kill(gcPid, 0) == nil; i++ {
		time.Sleep(10 * time.Millisecond)
	}
}

func TestLockUnusableOtherOwner(t *testing.T) {
	t.Run("seam", func(t *testing.T) {
		sock := filepath.Join(t.TempDir(), "x.sock")
		l, err := Acquire(sock, zeroWait)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Release(); err != nil {
			t.Fatal(err)
		}
		orig := ownerUID
		ownerUID = func() int { return os.Geteuid() + 1 }
		t.Cleanup(func() { ownerUID = orig })
		_, err = Acquire(sock, zeroWait)
		if !errors.Is(err, ErrUnusable) {
			t.Fatalf("Acquire with a foreign owner seam = %v, want ErrUnusable", err)
		}
		want := fmt.Sprintf("belongs to another user (uid %d)", os.Geteuid())
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
		ownerUID = orig
		l2, err := Acquire(sock, zeroWait)
		if err != nil {
			t.Fatalf("Acquire after restoring the owner seam = %v, want nil", err)
		}
		if err := l2.Release(); err != nil {
			t.Errorf("Release = %v, want nil", err)
		}
	})
	t.Run("real chown", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skipf("chowning a file to another user needs root (euid %d)", os.Geteuid())
		}
		sock := filepath.Join(t.TempDir(), "x.sock")
		l, err := Acquire(sock, zeroWait)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Release(); err != nil {
			t.Fatal(err)
		}
		lp := LockPath(sock)
		if err := os.Chown(lp, 1, -1); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chown(lp, os.Geteuid(), -1) })
		_, err = Acquire(sock, zeroWait)
		if !errors.Is(err, ErrUnusable) {
			t.Fatalf("Acquire on a foreign-owned lock file = %v, want ErrUnusable", err)
		}
		if !strings.Contains(err.Error(), "belongs to another user (uid 1)") {
			t.Errorf("error %q does not contain the uid", err)
		}
		if err := os.Chown(lp, os.Geteuid(), -1); err != nil {
			t.Fatal(err)
		}
		if _, err := Acquire(sock, zeroWait); err != nil {
			t.Errorf("Acquire after restoring the owner = %v, want nil error", err)
		}
	})
}

func TestProbeUnreadableLockFileIsUndetermined(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skipf("running as root: mode bits do not stop root from opening the file (euid %d)", os.Geteuid())
	}
	sock := filepath.Join(t.TempDir(), "x.sock")
	l, err := Acquire(sock, zeroWait)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Release(); err != nil {
		t.Fatal(err)
	}
	lp := LockPath(sock)
	before, err := os.ReadFile(lp)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lp, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(lp, 0o600) })
	_, err = Probe(sock)
	if err == nil || errors.Is(err, ErrHeld) || errors.Is(err, ErrNoLockFile) {
		t.Errorf("Probe on an unopenable lock file = %v, want an undetermined error", err)
	}
	if err := os.Chmod(lp, 0o600); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(lp)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Errorf("Probe rewrote the lock file:\nbefore %q\n after %q", before, after)
	}
}

func TestIsGoneEnotdirIsNotErrNotExist(t *testing.T) {
	// syscall.Errno.Is maps only ENOENT to fs.ErrNotExist (see
	// $GOROOT/src/syscall/syscall_unix.go), so "the path is gone" cannot be
	// decided with errors.Is alone: ENOTDIR has to be compared by raw errno.
	if errors.Is(syscall.ENOTDIR, fs.ErrNotExist) {
		t.Errorf("errors.Is(ENOTDIR, fs.ErrNotExist) = true, want false")
	}
	if !IsGone(&os.PathError{Op: "stat", Path: "x", Err: syscall.ENOTDIR}) {
		t.Errorf("IsGone(ENOTDIR path error) = false, want true")
	}
}
