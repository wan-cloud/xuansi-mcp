package instancelock

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"xuansi/internal/testutil"
)

// zeroWait is the single-attempt form of AcquireOptions: try the lock once,
// never wait for the current holder to let go.
var zeroWait = AcquireOptions{WaitFor: -1}

// holdLock acquires the lock with zero wait and registers a cleanup release,
// so a test that forgets to release still leaves nothing behind.
func holdLock(t *testing.T, sock string) *Lock {
	t.Helper()
	l, err := Acquire(sock, zeroWait)
	if err != nil {
		t.Fatalf("Acquire(%q, zeroWait) = %v, want nil error", sock, err)
	}
	t.Cleanup(func() { _ = l.Release() })
	return l
}

// setKnobs replaces the four package timing knobs for one test and restores
// them when it ends.
func setKnobs(t *testing.T, waitFor, retryEvery, dialTimeout, noticeAfter time.Duration) {
	t.Helper()
	origWait, origRetry, origDial, origNotice := LockWaitFor, LockRetryEvery, AliveDialTimeout, WaitNoticeAfter
	LockWaitFor, LockRetryEvery, AliveDialTimeout, WaitNoticeAfter = waitFor, retryEvery, dialTimeout, noticeAfter
	t.Cleanup(func() {
		LockWaitFor, LockRetryEvery, AliveDialTimeout, WaitNoticeAfter = origWait, origRetry, origDial, origNotice
	})
}

// stopFileAt returns the stop file path under dir and immediately registers
// a cleanup that creates the file. Call it BEFORE starting a helper process:
// if the test fatals early, the cleanup still releases the helper (and its
// grandchild) instead of leaving them waiting for the stop file until their
// 60 s cap.
func stopFileAt(t *testing.T, dir string) string {
	t.Helper()
	stop := filepath.Join(dir, "stop")
	t.Cleanup(func() {
		if err := os.WriteFile(stop, nil, 0o600); err != nil {
			t.Errorf("cannot create stop file %s: %v", stop, err)
		}
	})
	return stop
}

// readLines starts cmd with a stdout pipe and streams its output lines to
// the returned channel; the channel closes at EOF. The child's stderr stays
// nil (the null device) so a process that outlives the test cannot hold the
// test runner's streams open.
func readLines(cmd *exec.Cmd) <-chan string {
	ch := make(chan string, 16)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		close(ch)
		return ch
	}
	if err := cmd.Start(); err != nil {
		close(ch)
		return ch
	}
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			ch <- sc.Text()
		}
	}()
	return ch
}

// waitForLine returns the first line from ch for which match reports true,
// with a 30 s bound per line. It fails the test when the child process
// exits first or the bound is reached.
func waitForLine(t *testing.T, ch <-chan string, match func(string) bool, what string) string {
	t.Helper()
	deadline := time.After(30 * time.Second)
	for {
		select {
		case line, ok := <-ch:
			if !ok {
				t.Fatalf("child process exited before printing %s", what)
			}
			if match(line) {
				return line
			}
		case <-deadline:
			t.Fatalf("timed out waiting for the child process to print %s", what)
		}
	}
}

// waitStop polls for the stop file every 10 ms, at most 60 s.
func waitStop(stop string) {
	for i := 0; i < 6000; i++ {
		if _, err := os.Stat(stop); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// wipeHolderRecord clears the holder record area while the lock stays held,
// simulating a record that cannot be read back.
func wipeHolderRecord(t *testing.T, lp string) {
	t.Helper()
	f, err := os.OpenFile(lp, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(make([]byte, 64), 1); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLockTwoHandlesSamePath(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "x.sock")
	a := holdLock(t, sock)
	if got := a.Path(); got != LockPath(sock) {
		t.Errorf("a.Path() = %q, want %q", got, LockPath(sock))
	}
	if _, err := Acquire(sock, zeroWait); !errors.Is(err, ErrHeld) {
		t.Errorf("second Acquire = %v, want ErrHeld", err)
	}
	if _, err := Probe(sock); !errors.Is(err, ErrHeld) {
		t.Errorf("Probe while held = %v, want ErrHeld", err)
	}
	if err := a.Release(); err != nil {
		t.Fatalf("a.Release() = %v, want nil", err)
	}
	b, err := Acquire(sock, zeroWait)
	if err != nil {
		t.Fatalf("Acquire after Release = %v, want nil error", err)
	}
	if got := b.Path(); got != LockPath(sock) {
		t.Errorf("b.Path() = %q, want %q", got, LockPath(sock))
	}
	if err := b.Release(); err != nil {
		t.Errorf("b.Release() = %v, want nil", err)
	}
}

func TestLockStaleFileAndOldRecordAreHarmless(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "x.sock")
	lp := LockPath(sock)
	stale := append([]byte("pid=999 since=2000-01-01T00:00:00Z"), 0xc3, 0x28, 0x9d, 0xff, 0x7f)
	f, err := os.OpenFile(lp, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(stale, 1); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(lp)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Probe(sock)
	if err != nil {
		t.Fatalf("Probe on a stale lock file = %v, want nil error", err)
	}
	if err := p.Release(); err != nil {
		t.Fatalf("probed Release = %v, want nil", err)
	}
	after, err := os.ReadFile(lp)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("Probe rewrote the lock file:\nbefore %q\n after %q", before, after)
	}
	l, err := Acquire(sock, zeroWait)
	if err != nil {
		t.Fatalf("Acquire on a stale lock file = %v, want nil error", err)
	}
	if h := ReadHolder(sock); h.PID != os.Getpid() {
		t.Errorf("ReadHolder after Acquire = %+v, want pid %d", h, os.Getpid())
	}
	if err := l.Release(); err != nil {
		t.Errorf("l.Release() = %v, want nil", err)
	}
}

func TestLockReleaseKeepsFileClearsRecord(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "x.sock")
	l := holdLock(t, sock)
	lp := LockPath(sock)
	if err := l.Release(); err != nil {
		t.Fatalf("Release = %v, want nil", err)
	}
	data, err := os.ReadFile(lp)
	if err != nil {
		t.Fatalf("lock file gone after Release: %v", err)
	}
	if len(data) < recordOffset+recordSize {
		t.Fatalf("lock file is %d bytes, want at least %d", len(data), recordOffset+recordSize)
	}
	for i, b := range data[recordOffset : recordOffset+recordSize] {
		if b != 0 {
			t.Fatalf("lock file byte %d = %#x, want NUL after Release", recordOffset+i, b)
		}
	}
	if h := ReadHolder(sock); h.OK {
		t.Errorf("ReadHolder after Release = %+v, want OK=false", h)
	}
	if _, err := Acquire(sock, zeroWait); err != nil {
		t.Errorf("Acquire after Release = %v, want nil error", err)
	}
}

func TestLockUnusableFailClosed(t *testing.T) {
	t.Run("directory", func(t *testing.T) {
		sock := filepath.Join(t.TempDir(), "x.sock")
		lp := LockPath(sock)
		if err := os.Mkdir(lp, 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := Acquire(sock, zeroWait)
		if !errors.Is(err, ErrUnusable) {
			t.Fatalf("Acquire on a directory = %v, want ErrUnusable", err)
		}
		if !strings.Contains(err.Error(), lp) {
			t.Errorf("error %q does not mention the lock path %s", err, lp)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		sock := filepath.Join(dir, "x.sock")
		lp := LockPath(sock)
		target := filepath.Join(dir, "missing-target")
		if err := os.Symlink(target, lp); err != nil {
			t.Skipf("cannot create a symlink here: %v", err)
		}
		_, err := Acquire(sock, zeroWait)
		if !errors.Is(err, ErrUnusable) {
			t.Fatalf("Acquire on a symlink = %v, want ErrUnusable", err)
		}
		if !strings.Contains(err.Error(), lp) {
			t.Errorf("error %q does not mention the lock path %s", err, lp)
		}
		if _, err := os.Stat(target); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("symlink target stat = %v, want fs.ErrNotExist (the target must not be created)", err)
		}
	})
}

func TestAcquireHeldNoAnswerReportsHolder(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "x.sock")
	holdLock(t, sock)
	lp := LockPath(sock)
	start := time.Now()
	_, err := Acquire(sock, AcquireOptions{WaitFor: 300 * time.Millisecond, RetryEvery: 10 * time.Millisecond})
	if !errors.Is(err, ErrInstanceLockHeld) {
		t.Fatalf("Acquire = %v, want ErrInstanceLockHeld", err)
	}
	h := ReadHolder(sock)
	want := fmt.Sprintf("instance lock %s is held by pid %d (since %s) but nothing answers at %s — leaving; it stands down by itself within seconds, or ask the host operator to kill pid %d, then retry",
		lp, os.Getpid(), h.Since.UTC().Format(time.RFC3339), sock, os.Getpid())
	if err.Error() != want {
		t.Errorf("HeldError text:\n got %q\nwant %q", err.Error(), want)
	}
	// coarseClockSlack covers one tick of a coarse monotonic clock: a
	// measured duration can read low by up to one system clock tick.
	// On Windows, Go 1.27 and earlier read the monotonic clock from
	// interrupt time, which advances only at clock interrupts — the
	// tick spans 0.5 ms to 15.625 ms (golang/go#67066).
	const coarseClockSlack = 16 * time.Millisecond
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond-coarseClockSlack {
		t.Errorf("Acquire gave up after %v, want at least the 300 ms wait limit", elapsed)
	}
}

func TestAcquireHeldRecordUnreadableFallback(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "x.sock")
	holdLock(t, sock)
	lp := LockPath(sock)
	wipeHolderRecord(t, lp)
	_, err := Acquire(sock, AcquireOptions{WaitFor: 300 * time.Millisecond, RetryEvery: 10 * time.Millisecond})
	if !errors.Is(err, ErrInstanceLockHeld) {
		t.Fatalf("Acquire = %v, want ErrInstanceLockHeld", err)
	}
	want := fmt.Sprintf("instance lock %s is held (holder record unreadable) but nothing answers at %s — leaving; it stands down by itself within seconds, or ask the host operator to kill the holder, then retry",
		lp, sock)
	if err.Error() != want {
		t.Errorf("HeldError text:\n got %q\nwant %q", err.Error(), want)
	}
}

func TestAcquirePathAliveWhileHeld(t *testing.T) {
	// The path is bound as a unix-domain socket, so it lives under
	// testutil.ShortSockDir — sun_path caps a bound path's length —
	// not under t.TempDir().
	sock := filepath.Join(testutil.ShortSockDir(t), "x.sock")
	holdLock(t, sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("net.Listen(unix, %s) = %v", sock, err)
	}
	defer ln.Close()
	start := time.Now()
	_, err = Acquire(sock, AcquireOptions{WaitFor: 5 * time.Second})
	if !errors.Is(err, ErrPathAlive) {
		t.Fatalf("Acquire = %v, want ErrPathAlive", err)
	}
	if !strings.Contains(err.Error(), sock) {
		t.Errorf("error %q does not mention the socket path %s", err, sock)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Acquire took %v, want under 2 s", elapsed)
	}
}

func TestAcquireDialIsBounded(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "x.sock")
	holdLock(t, sock)
	setKnobs(t, 300*time.Millisecond, 10*time.Millisecond, 100*time.Millisecond, time.Hour)
	origDial := aliveDial
	aliveDial = func(string, time.Duration) error {
		time.Sleep(600 * time.Millisecond)
		return errors.New("dial is stuck")
	}
	t.Cleanup(func() { aliveDial = origDial })
	start := time.Now()
	_, err := Acquire(sock, AcquireOptions{})
	if !errors.Is(err, ErrInstanceLockHeld) {
		t.Fatalf("Acquire = %v, want ErrInstanceLockHeld", err)
	}
	if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
		t.Errorf("Acquire took %v, want under 500 ms: the wait loop must bound a stuck dial", elapsed)
	}
}

func TestAcquireNoticesLongWait(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "x.sock")
	holdLock(t, sock)
	setKnobs(t, 300*time.Millisecond, 10*time.Millisecond, 100*time.Millisecond, 50*time.Millisecond)
	var lines []string
	logf := func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	_, err := Acquire(sock, AcquireOptions{Logf: logf})
	if !errors.Is(err, ErrInstanceLockHeld) {
		t.Fatalf("Acquire = %v, want ErrInstanceLockHeld", err)
	}
	want := fmt.Sprintf("waiting for the instance lock (held by pid %d)", os.Getpid())
	if len(lines) != 1 || lines[0] != want {
		t.Errorf("log lines = %q, want exactly one %q", lines, want)
	}
	wipeHolderRecord(t, LockPath(sock))
	lines = nil
	_, err = Acquire(sock, AcquireOptions{Logf: logf})
	if !errors.Is(err, ErrInstanceLockHeld) {
		t.Fatalf("second Acquire = %v, want ErrInstanceLockHeld", err)
	}
	if len(lines) != 1 || lines[0] != "waiting for the instance lock (held; holder record unreadable)" {
		t.Errorf("log lines = %q, want exactly one waiting line for an unreadable record", lines)
	}
}

func TestProbeFourOutcomesNeverCreates(t *testing.T) {
	t.Run("free file", func(t *testing.T) {
		sock := filepath.Join(t.TempDir(), "x.sock")
		l, err := Acquire(sock, zeroWait)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Release(); err != nil {
			t.Fatal(err)
		}
		p, err := Probe(sock)
		if err != nil {
			t.Fatalf("Probe on a free lock file = %v, want nil error", err)
		}
		if p == nil {
			t.Fatal("Probe returned a nil Lock with a nil error")
		}
		if err := p.Release(); err != nil {
			t.Errorf("probed Release = %v, want nil", err)
		}
	})
	t.Run("held", func(t *testing.T) {
		sock := filepath.Join(t.TempDir(), "x.sock")
		holdLock(t, sock)
		if _, err := Probe(sock); !errors.Is(err, ErrHeld) {
			t.Errorf("Probe while held = %v, want ErrHeld", err)
		}
	})
	t.Run("missing file", func(t *testing.T) {
		sock := filepath.Join(t.TempDir(), "x.sock")
		if _, err := Probe(sock); !errors.Is(err, ErrNoLockFile) {
			t.Errorf("Probe on a missing lock file = %v, want ErrNoLockFile", err)
		}
		if _, err := os.Lstat(LockPath(sock)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Probe created the lock file: Lstat = %v, want fs.ErrNotExist", err)
		}
	})
	t.Run("not a file", func(t *testing.T) {
		sock := filepath.Join(t.TempDir(), "x.sock")
		if err := os.Mkdir(LockPath(sock), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := Probe(sock)
		if err == nil {
			t.Fatal("Probe on a directory = nil, want an undetermined error")
		}
		if errors.Is(err, ErrHeld) || errors.Is(err, ErrNoLockFile) {
			t.Errorf("Probe on a directory = %v, want an error that is neither ErrHeld nor ErrNoLockFile", err)
		}
	})
}

func TestHolderDescribe(t *testing.T) {
	since, err := time.Parse(time.RFC3339, "2026-12-24T10:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := (Holder{OK: true, PID: 4242, Since: since}).Describe(), "held by pid 4242 (since 2026-12-24T10:00:00Z)"; got != want {
		t.Errorf("Describe = %q, want %q", got, want)
	}
	if got, want := (Holder{}).Describe(), "held (holder record unreadable)"; got != want {
		t.Errorf("Describe = %q, want %q", got, want)
	}
}

func TestLockVerifyDetectsReplacedAndGone(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "x.sock")
	l := holdLock(t, sock)
	if err := l.Verify(); err != nil {
		t.Errorf("Verify right after Acquire = %v, want nil", err)
	}
	if err := os.Remove(l.Path()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.Path(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Verify(); !errors.Is(err, ErrReplaced) {
		t.Errorf("Verify after replacement = %v, want ErrReplaced", err)
	}
	if err := os.Remove(l.Path()); err != nil {
		t.Fatal(err)
	}
	if err := l.Verify(); !IsGone(err) {
		t.Errorf("Verify after removal = %v, want IsGone", err)
	}
}

func TestIsGoneClassification(t *testing.T) {
	// The same errno NUMBER is not the same error across platforms:
	// unix: 2=ENOENT, 3=ESRCH (no such process), 5=EIO, and "a path
	// component is not a directory" is ENOTDIR=20. Windows: 2=
	// ERROR_FILE_NOT_FOUND, 3=ERROR_PATH_NOT_FOUND, 5=ERROR_ACCESS_DENIED.
	// Only the rows whose semantics match on both platforms are hard-coded;
	// the expected value for Errno(3) branches on runtime.GOOS, so this
	// portable file never references a platform error package.
	//
	// Note: on unix ENOTDIR is not part of the fs.ErrNotExist mapping, which
	// is why IsGone compares raw errnos; that behavior is pinned by the
	// unix-only test file.
	want3 := runtime.GOOS == "windows"
	for _, row := range []struct {
		err  error
		want bool
	}{
		{syscall.Errno(2), true},
		{syscall.Errno(3), want3},
		{syscall.Errno(5), false},
		{errors.New("x"), false},
	} {
		for _, form := range []error{
			row.err,
			&os.PathError{Op: "open", Path: "x", Err: row.err},
			&os.SyscallError{Syscall: "dial", Err: row.err},
		} {
			if got := IsGone(form); got != row.want {
				t.Errorf("IsGone(%v) = %t, want %t", form, got, row.want)
			}
		}
	}
}

// TestLockCrossProcess checks the guarantee that matters across processes:
// when a holder process dies, the OS releases the lock by itself.
func TestLockCrossProcess(t *testing.T) {
	t.Run("killed holder releases", func(t *testing.T) {
		dir := t.TempDir()
		stopFileAt(t, dir)
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe, "-test.run=^TestLockHelperProcess$")
		cmd.Env = append(os.Environ(), "XUANSI_LOCK_HELPER_DIR="+dir)
		lines := readLines(cmd)
		sock := filepath.Join(dir, "x.sock")
		waitForLine(t, lines, func(s string) bool { return s == "LOCKED" }, "LOCKED")
		if _, err := Acquire(sock, zeroWait); !errors.Is(err, ErrHeld) {
			t.Fatalf("Acquire while the helper holds = %v, want ErrHeld", err)
		}
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait() // reaps the killed helper; its handle is gone now
		l, err := Acquire(sock, AcquireOptions{WaitFor: 2 * time.Second, RetryEvery: 10 * time.Millisecond})
		if err != nil {
			t.Fatalf("Acquire after the holder was killed = %v, want nil (the OS must release the lock)", err)
		}
		if err := l.Release(); err != nil {
			t.Errorf("Release = %v, want nil", err)
		}
	})
}

// TestLockHelperProcess is the child body used by TestLockCrossProcess and
// by the unix-only grandchild test; it is not a test by itself. It skips
// when its environment is absent so a normal test run just reports it as
// skipped.
func TestLockHelperProcess(t *testing.T) {
	dir := os.Getenv("XUANSI_LOCK_HELPER_DIR")
	if dir == "" {
		t.Skip("helper process: XUANSI_LOCK_HELPER_DIR is not set")
	}
	sock := filepath.Join(dir, "x.sock")
	l, err := Acquire(sock, zeroWait)
	if err != nil {
		t.Fatalf("helper: Acquire = %v, want nil", err)
	}
	if os.Getenv("XUANSI_LOCK_HELPER_GRANDCHILD") == "1" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("helper: os.Executable = %v", err)
		}
		grandchild := exec.Command(exe, "-test.run=^TestLockGrandchildProcess$")
		grandchild.Env = append(os.Environ(), "XUANSI_LOCK_GRANDCHILD_STOP="+filepath.Join(dir, "stop"))
		lines := readLines(grandchild)
		waitForLine(t, lines, func(s string) bool { return s == "ALIVE" }, "ALIVE")
		fmt.Printf("GRANDCHILD %d\n", grandchild.Process.Pid)
	}
	fmt.Println("LOCKED")
	waitStop(filepath.Join(dir, "stop"))
	if err := l.Release(); err != nil {
		t.Fatalf("helper: Release = %v, want nil", err)
	}
}

// TestLockGrandchildProcess is the grandchild body spawned by
// TestLockHelperProcess; it is not a test by itself. It skips when its
// environment is absent.
func TestLockGrandchildProcess(t *testing.T) {
	stop := os.Getenv("XUANSI_LOCK_GRANDCHILD_STOP")
	if stop == "" {
		t.Skip("grandchild process: XUANSI_LOCK_GRANDCHILD_STOP is not set")
	}
	fmt.Println("ALIVE")
	waitStop(stop)
}
