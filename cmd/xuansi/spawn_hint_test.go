package main

// spawn_hint_test.go — the spawner's advisory use of the instance
// lock (the spawn gate in spawn.go) against REAL unix sockets, REAL
// file locks, and REAL re-exec'd helper processes: a held lock spawns
// nothing, a released lock is followed by exactly one spawn, the
// handoff leg waits out the old holder without spending its retry
// window, the deadline errors name the holder, concurrent spawners
// converge on exactly one serving daemon, an undetermined probe fails
// open, the child never inherits the hint lock, and the respawn bound
// holds. The seams (serveSpawn, spawnDial, spawnStateDir,
// spawnRetryEvery/For) are swapped per test and restored at cleanup;
// no test ever spawns a real `xuansi serve` — the stand-in children
// are this test binary's re-exec'd helper tests, and every socket and
// lock file lives under a per-test temp directory.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"xuansi/internal/instancelock"
	"xuansi/internal/testutil"
)

// hintWaitHelperEnv carries the stop-file path to the stay-alive
// helper subprocess (TestHintWaitHelperProcess below).
const hintWaitHelperEnv = "XUANSI_HINT_WAIT_FILE"

// hintExitHelperEnv carries the exit code to the die-at-once helper
// subprocess (TestHintExitHelperProcess below).
const hintExitHelperEnv = "XUANSI_HINT_EXIT_CODE"

// TestHintWaitHelperProcess is not a test: it is the body of a
// stand-in serve that stays alive — it waits for its stop file to
// appear (10ms poll, 60s bound) and then simply returns, the shape of
// a live serve. It never os.Exits: the spawner's Wait must see an
// ordinary process exit.
func TestHintWaitHelperProcess(t *testing.T) {
	stopFile := os.Getenv(hintWaitHelperEnv)
	if stopFile == "" {
		t.Skip("helper body: runs only as a spawned subprocess")
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := os.Stat(stopFile); err == nil {
			return
		}
		if !time.Now().Before(deadline) {
			return // the stop file never came; give up rather than hang
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestHintExitHelperProcess is not a test: it is the body of a
// stand-in serve that dies at once with the given exit code — the
// shape of a serve that fails on startup. This one keeps its os.Exit:
// dying immediately IS its job.
func TestHintExitHelperProcess(t *testing.T) {
	code := os.Getenv(hintExitHelperEnv)
	if code == "" {
		t.Skip("helper body: runs only as a spawned subprocess")
	}
	n, err := strconv.Atoi(code)
	if err != nil {
		os.Exit(4)
	}
	os.Exit(n)
}

// hintWaitCmd builds the stay-alive stand-in serve: it lives until its
// stop file appears.
func hintWaitCmd(stopFile string) *exec.Cmd {
	cmd := exec.Command(testExe(), "-test.run=^TestHintWaitHelperProcess$")
	cmd.Env = append(os.Environ(), hintWaitHelperEnv+"="+stopFile)
	return cmd
}

// hintExitCmd builds the die-at-once stand-in serve: it exits with
// code immediately.
func hintExitCmd(code int) *exec.Cmd {
	cmd := exec.Command(testExe(), "-test.run=^TestHintExitHelperProcess$")
	cmd.Env = append(os.Environ(), hintExitHelperEnv+"="+strconv.Itoa(code))
	return cmd
}

// dialCounts tallies spawnDial outcomes: the spawner's goroutine
// increments, the test goroutine polls — both sides need the atomics.
type dialCounts struct {
	ok, fail atomic.Int64
}

// overrideDialCounting wraps the spawnDial seam around the real dial,
// tallying successes and failures.
func overrideDialCounting(t *testing.T, c *dialCounts) {
	t.Helper()
	orig := spawnDial
	spawnDial = func(path string) (net.Conn, error) {
		conn, err := net.Dial("unix", path)
		if err == nil {
			c.ok.Add(1)
		} else {
			c.fail.Add(1)
		}
		return conn, err
	}
	t.Cleanup(func() { spawnDial = orig })
}

// waitAtLeast polls until the tallied dials reach the wanted floors
// (never a sleep-and-hope).
func (c *dialCounts) waitAtLeast(t *testing.T, ok, fail int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for c.ok.Load() < ok || c.fail.Load() < fail {
		if !time.Now().Before(deadline) {
			t.Fatalf("dials: ok=%d fail=%d, want at least ok=%d fail=%d",
				c.ok.Load(), c.fail.Load(), ok, fail)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// waitTotal polls until the tallied dials — successes and failures
// together — reach n.
func (c *dialCounts) waitTotal(t *testing.T, n int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for c.ok.Load()+c.fail.Load() < n {
		if !time.Now().Before(deadline) {
			t.Fatalf("dials: ok=%d fail=%d, want at least %d total",
				c.ok.Load(), c.fail.Load(), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// spawnStamp counts the spawner seam's arrivals — written by the
// spawner's goroutine, read by the test goroutine.
type spawnStamp struct {
	calls atomic.Int64
}

func (s *spawnStamp) mark() {
	s.calls.Add(1)
}

// errHas fails naming every needle the error must carry.
func errHas(t *testing.T, err error, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not mention %q", err.Error(), want)
		}
	}
}

// errLacks fails naming every phrase the error must not carry.
func errLacks(t *testing.T, err error, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if strings.Contains(err.Error(), want) {
			t.Fatalf("error %q must not mention %q", err.Error(), want)
		}
	}
}

// TestLockWaitShorterThanSpawnWindow pins the two windows' relation:
// the serve-side lock wait must fall a full second short of the
// spawner's retry window, so a losing serve's exit line lands inside
// the window and can be quoted by the deadline error.
func TestLockWaitShorterThanSpawnWindow(t *testing.T) {
	if instancelock.LockWaitFor >= spawnRetryFor-time.Second {
		t.Fatalf("instancelock.LockWaitFor = %s, want < spawnRetryFor-1s = %s",
			instancelock.LockWaitFor, spawnRetryFor-time.Second)
	}
}

// TestHintHeldDoesNotSpawn: the lock is held by this process for the
// whole window — the gate never spawns, and the deadline error is the
// never-spawned shape: it names the lock path and this process as the
// holder instead of claiming a serve never listened.
func TestHintHeldDoesNotSpawn(t *testing.T) {
	quietSlog(t)
	sandboxStateDir(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "held.sock")
	shrinkSpawnRetries(t, 10*time.Millisecond, 300*time.Millisecond)
	holdLock(t, sock)

	var calls atomic.Int64
	overrideSpawn(t, func(sock, logPath string) *exec.Cmd {
		calls.Add(1) // must never fire
		return noOpCmd()
	})

	err := ensureDaemon(sock)
	if err == nil {
		t.Fatal("ensureDaemon succeeded; want the deadline error")
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("serveSpawn fired %d times; a held lock must spawn nothing", n)
	}
	errHas(t, err,
		"no serve was spawned within 300ms",
		instancelock.LockPath(sock),
		fmt.Sprintf("pid %d", os.Getpid()),
		"nothing answers at the socket")
	errLacks(t, err, "never listened")
}

// TestHintRespawnsAfterRelease: the lock is held, then released
// mid-window — the spawner keeps dialing without spawning, and the
// first tick after the release spawns exactly once (a release witness,
// not a timestamp, proves the spawn followed the release — a coarse
// clock can stamp the two identically).
func TestHintRespawnsAfterRelease(t *testing.T) {
	quietSlog(t)
	sandboxStateDir(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "respawn.sock")
	shrinkSpawnRetries(t, 10*time.Millisecond, 5*time.Second)
	lock, err := instancelock.Acquire(sock, instancelock.AcquireOptions{WaitFor: -1})
	if err != nil {
		t.Fatalf("acquire the instance lock: %v", err)
	}
	t.Cleanup(func() { lock.Release() })

	var dials dialCounts
	overrideDialCounting(t, &dials)
	var stamp spawnStamp
	// released/earlySpawn: a causal witness in place of timestamp
	// ordering. released is set BEFORE the lock is let go, so a spawn
	// that fired while the lock was still held reads it clear and
	// raises earlySpawn. The clock cannot judge this ordering: on
	// Windows, Go 1.27 and earlier read the monotonic clock from
	// interrupt time, which advances only at clock interrupts
	// (golang/go#67066), so the release and the spawn can carry
	// identical timestamps.
	var released, earlySpawn atomic.Bool
	overrideSpawn(t, func(sock, logPath string) *exec.Cmd {
		if !released.Load() {
			earlySpawn.Store(true) // fired under a held lock
		}
		stamp.mark()
		<-listenAndHold(t, sock, 0) // the stand-in serve binds before the seam returns
		return noOpCmd()
	})

	res := make(chan error, 1)
	go func() { res <- ensureDaemon(sock) }()

	dials.waitTotal(t, 3) // the initial dial plus two retry ticks
	if n := stamp.calls.Load(); n != 0 {
		t.Fatalf("serveSpawn fired %d times before the release", n)
	}
	released.Store(true) // before the real release: a spawn reading false fired under a held lock
	lock.Release()

	select {
	case err := <-res:
		if err != nil {
			t.Fatalf("ensureDaemon: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ensureDaemon never returned after the release")
	}
	if n := stamp.calls.Load(); n != 1 {
		t.Fatalf("serveSpawn fired %d times after the release; want exactly 1", n)
	}
	if earlySpawn.Load() {
		t.Fatal("the spawn fired before the release — the gate must not spawn under a held lock")
	}
}

// TestHintHandoffWaitsForLock: the idle handoff's old daemon removes
// the socket name but holds the lock through its teardown (the fake
// stands down a second after promising) — the spawner waits out that
// hold without spending its retry window, and only the lock's release
// (not the name's removal) lets the replacement spawn. The window
// being shorter than the whole call proves it starts at the gate,
// after the handoff's wait for the old socket.
func TestHintHandoffWaitsForLock(t *testing.T) {
	quietSlog(t)
	sandboxStateDir(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "handoff.sock")
	f := newHandoffFake(t, sock, "0.8.0", handoffIdle)
	f.setStandDownAfter(time.Second) // the name goes, the lock stays a while
	overrideWantVersion(t, "0.9.0")
	shrinkSpawnRetries(t, 10*time.Millisecond, 800*time.Millisecond)

	// the old holder: the name is going away, the lock is not
	lock, err := instancelock.Acquire(sock, instancelock.AcquireOptions{WaitFor: -1})
	if err != nil {
		t.Fatalf("acquire the instance lock: %v", err)
	}
	t.Cleanup(func() { lock.Release() })

	var dials dialCounts
	overrideDialCounting(t, &dials)
	var stamp spawnStamp
	// released/earlySpawn: the causal witness, as in
	// TestHintRespawnsAfterRelease — a coarse clock can stamp the
	// release and the replacement identically, so the ordering is
	// judged without reading the clock.
	var released, earlySpawn atomic.Bool
	overrideSpawn(t, func(sock, logPath string) *exec.Cmd {
		if !released.Load() {
			earlySpawn.Store(true) // fired under a held lock
		}
		stamp.mark()
		<-listenAndHold(t, sock, 0) // the replacement binds before the seam returns
		return noOpCmd()
	})

	res := make(chan error, 1)
	started := time.Now()
	go func() { res <- ensureDaemon(sock) }()

	<-f.exited // the old daemon removed its name (after the stand-down delay)
	n0 := dials.fail.Load()
	// the socket-closed dial plus at least two gate ticks
	dials.waitAtLeast(t, 0, n0+3)
	if n := stamp.calls.Load(); n != 0 {
		t.Fatalf("serveSpawn fired %d times while the old holder still held the lock", n)
	}
	released.Store(true) // before the real release: a spawn reading false fired under a held lock
	lock.Release()

	select {
	case err := <-res:
		if err != nil {
			t.Fatalf("ensureDaemon: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ensureDaemon never returned after the release")
	}
	if n := stamp.calls.Load(); n != 1 {
		t.Fatalf("serveSpawn fired %d times; want exactly 1 (the replacement)", n)
	}
	if earlySpawn.Load() {
		t.Fatal("the replacement spawned before the release — the gate must wait out the old holder")
	}
	// coarseClockSlack covers one tick of a coarse monotonic clock: a
	// measured duration can read low by up to one system clock tick
	// (on Windows, Go 1.27 and earlier read the monotonic clock from
	// interrupt time, which advances only at clock interrupts — the
	// tick spans 0.5 ms to 15.625 ms; golang/go#67066). The bound
	// keeps its meaning: the handoff wait alone is a full second.
	const coarseClockSlack = 16 * time.Millisecond
	if elapsed := time.Since(started); elapsed <= 800*time.Millisecond-coarseClockSlack {
		t.Fatalf("ensureDaemon returned in %s; the retry window must start at the gate, after the handoff wait", elapsed)
	}
}

// TestHintDeadlineErrorNamesHolder: the never-spawned deadline error
// reads the holder record at the deadline — a readable record names
// the pid, a cleared one says so — and the pure builder answers every
// input shape honestly.
func TestHintDeadlineErrorNamesHolder(t *testing.T) {
	t.Run("record names the holder", func(t *testing.T) {
		quietSlog(t)
		sandboxStateDir(t)
		sock := filepath.Join(testutil.ShortSockDir(t), "holder.sock")
		shrinkSpawnRetries(t, 10*time.Millisecond, 300*time.Millisecond)
		holdLock(t, sock)

		// a synthetic record: a pid and time no live process has
		f, err := os.OpenFile(instancelock.LockPath(sock), os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatalf("open the lock file: %v", err)
		}
		rec := make([]byte, 63)
		copy(rec, "pid=4242 since=2026-12-24T10:00:00Z\n")
		if _, err := f.WriteAt(rec, 1); err != nil {
			t.Fatalf("write the holder record: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("close the lock file: %v", err)
		}

		var calls atomic.Int64
		overrideSpawn(t, func(sock, logPath string) *exec.Cmd {
			calls.Add(1) // must never fire
			return noOpCmd()
		})

		err = ensureDaemon(sock)
		if err == nil {
			t.Fatal("ensureDaemon succeeded; want the deadline error")
		}
		if n := calls.Load(); n != 0 {
			t.Fatalf("serveSpawn fired %d times; a held lock must spawn nothing", n)
		}
		errHas(t, err, instancelock.LockPath(sock), "pid 4242")
	})

	t.Run("record unreadable", func(t *testing.T) {
		quietSlog(t)
		sandboxStateDir(t)
		sock := filepath.Join(testutil.ShortSockDir(t), "holder.sock")
		shrinkSpawnRetries(t, 10*time.Millisecond, 300*time.Millisecond)
		holdLock(t, sock)

		f, err := os.OpenFile(instancelock.LockPath(sock), os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatalf("open the lock file: %v", err)
		}
		if _, err := f.WriteAt(make([]byte, 64), 1); err != nil {
			t.Fatalf("clear the holder record: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("close the lock file: %v", err)
		}

		var calls atomic.Int64
		overrideSpawn(t, func(sock, logPath string) *exec.Cmd {
			calls.Add(1) // must never fire
			return noOpCmd()
		})

		err = ensureDaemon(sock)
		if err == nil {
			t.Fatal("ensureDaemon succeeded; want the deadline error")
		}
		if n := calls.Load(); n != 0 {
			t.Fatalf("serveSpawn fired %d times; a held lock must spawn nothing", n)
		}
		errHas(t, err, "holder record unreadable")
	})

	t.Run("pure deadline error", func(t *testing.T) {
		state := sandboxStateDir(t)
		sock := filepath.Join(testutil.ShortSockDir(t), "pure.sock")
		logPath := filepath.Join(state, serveLogName)
		holdLock(t, sock) // a readable holder record for the appended line
		window := 10 * time.Second

		// never spawned; the lock freed before the deadline's own poll
		got := deadlineError(sock, logPath, window, 0, false, true)
		want := fmt.Sprintf("daemon not reachable at %s: no serve was spawned within %s — the instance lock %s was still held at the previous poll and the window is used up; retry (the next call spawns one at once)",
			sock, window, instancelock.LockPath(sock))
		if got.Error() != want {
			t.Fatalf("error = %q,\n want %q", got.Error(), want)
		}

		// never spawned, never held: the fallback says nothing about
		// the lock — naming one would be a claim the inputs do not
		// support
		got = deadlineError(sock, logPath, window, 0, false, false)
		want = fmt.Sprintf("daemon not reachable at %s: no serve was spawned within %s — retry (the next call spawns one at once)", sock, window)
		if got.Error() != want {
			t.Fatalf("error = %q,\n want %q", got.Error(), want)
		}

		// spawned but never listened, the lock held at the deadline:
		// the classic sentence plus the holder line
		got = deadlineError(sock, logPath, window, 1, true, false)
		errHas(t, got,
			fmt.Sprintf("the spawned xuansi serve never listened within %s", window),
			"\ninstance lock "+instancelock.LockPath(sock)+" is "+instancelock.ReadHolder(sock).Describe())
	})
}

// TestHintConcurrentSpawnersOneDaemon: six spawners race on one
// socket with a steady-state lock file — every one of them comes back
// with a daemon, exactly one stand-in serve takes the lock and
// answers, and the spawn count lands between one and six (the hint
// narrows the race, it does not eliminate it; the serve's own lock is
// what keeps the count of serving daemons at one).
func TestHintConcurrentSpawnersOneDaemon(t *testing.T) {
	quietSlog(t)
	sandboxStateDir(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "race.sock")
	stopFile := filepath.Join(t.TempDir(), "stop")

	// the steady state: a lock file exists, nobody holds it
	if lock, err := instancelock.Acquire(sock, instancelock.AcquireOptions{WaitFor: -1}); err != nil {
		t.Fatalf("create the lock file: %v", err)
	} else {
		lock.Release()
	}
	overrideWantVersion(t, "dev") // whatever answers is acceptable: no handoff
	shrinkSpawnRetries(t, 10*time.Millisecond, 5*time.Second)

	// the registry: which stand-in serve holds the lock and listens
	var mu sync.Mutex
	var dones []chan struct{}
	var listeners []net.Listener
	var heldLocks []*instancelock.Lock

	// serveConns holds every accepted connection open — the serving
	// loop shape of the real daemon.
	serveConns := func(ln net.Listener) {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				for {
					if _, err := conn.Read(buf); err != nil {
						return
					}
				}
			}(conn)
		}
	}

	// playServe is the child's role: take the instance lock (a path
	// that already answers is a graceful loss — stand down), then bind
	// the socket and hold it: exactly one live serve.
	playServe := func() chan struct{} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			giveUpAt := time.Now().Add(5 * time.Second)
			for {
				lock, err := instancelock.Acquire(sock, instancelock.AcquireOptions{WaitFor: -1})
				if err == nil {
					ln, lerr := net.Listen("unix", sock)
					if lerr != nil {
						lock.Release()
						return
					}
					mu.Lock()
					listeners = append(listeners, ln)
					heldLocks = append(heldLocks, lock)
					mu.Unlock()
					go serveConns(ln) // outlives this goroutine
					return
				}
				// the lock is someone else's: stand down once a peer
				// answers
				if conn, derr := net.DialTimeout("unix", sock, 200*time.Millisecond); derr == nil {
					conn.Close()
					return
				}
				if !time.Now().Before(giveUpAt) {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		return done
	}

	// helperExits carries one exit signal per spawned helper process:
	// the helper's stdout rides a pipe whose reader sees EOF exactly
	// when the process exits — the spawner consumes that exit
	// internally, and the cleanup needs it too, so no helper process
	// outlives the test.
	var helperExits []chan struct{}
	trackHelperExit := func(cmd *exec.Cmd) {
		r, w, err := os.Pipe()
		if err != nil {
			return // no signal; the helper's own 60s bound still applies
		}
		cmd.Stdout = w // the spawner closes the parent's copy after Start
		exited := make(chan struct{})
		go func() {
			defer close(exited)
			_, _ = io.Copy(io.Discard, r)
			_ = r.Close()
		}()
		mu.Lock()
		helperExits = append(helperExits, exited)
		mu.Unlock()
	}

	// one cleanup, registered before any helper starts, in order:
	// stop the helper processes, wait for every serve player to reach
	// its end and every helper process to be gone, then close the
	// listener and release the lock — so no player races a lock that
	// has just been let go
	t.Cleanup(func() {
		if err := os.WriteFile(stopFile, nil, 0o600); err != nil {
			t.Errorf("create the stop file: %v", err)
			return
		}
		mu.Lock()
		ds := append([]chan struct{}(nil), dones...)
		exits := append([]chan struct{}(nil), helperExits...)
		ls := append([]net.Listener(nil), listeners...)
		lks := append([]*instancelock.Lock(nil), heldLocks...)
		mu.Unlock()
		for _, d := range ds {
			select {
			case <-d:
			case <-time.After(30 * time.Second):
			}
		}
		for _, ex := range exits {
			select {
			case <-ex:
			case <-time.After(30 * time.Second):
				t.Errorf("a helper process never exited after its stop file")
			}
		}
		for _, ln := range ls {
			ln.Close()
		}
		for _, lk := range lks {
			lk.Release()
		}
	})

	var spawns atomic.Int64
	overrideSpawn(t, func(sock, logPath string) *exec.Cmd {
		spawns.Add(1)
		cmd := hintWaitCmd(stopFile) // the in-flight child: alive until the stop file
		trackHelperExit(cmd)
		d := playServe()
		mu.Lock()
		dones = append(dones, d)
		mu.Unlock()
		return cmd
	})

	res := make(chan error, 6)
	start := make(chan struct{})
	for i := 0; i < 6; i++ {
		go func() {
			<-start
			res <- ensureDaemon(sock)
		}()
	}
	close(start) // all six at once
	for i := 0; i < 6; i++ {
		select {
		case err := <-res:
			if err != nil {
				t.Fatalf("a concurrent spawner failed: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("a concurrent spawner never returned")
		}
	}

	mu.Lock()
	nListeners, nLocks := len(listeners), len(heldLocks)
	mu.Unlock()
	if nListeners != 1 || nLocks != 1 {
		t.Fatalf("registered serves: %d listeners, %d locks; want exactly 1 and 1", nListeners, nLocks)
	}
	if conn, err := net.DialTimeout("unix", sock, time.Second); err != nil {
		t.Fatalf("dial the winning serve: %v", err)
	} else {
		conn.Close()
	}
	if _, err := instancelock.Probe(sock); !errors.Is(err, instancelock.ErrHeld) {
		t.Fatalf("probe after the race: %v; want the held outcome", err)
	}
	n := spawns.Load()
	t.Logf("six concurrent spawners produced %d serve starts (the hint narrows the race; the serve's lock keeps one daemon)", n)
	if n < 1 || n > 6 {
		t.Fatalf("serve starts = %d; want between 1 and 6", n)
	}
}

// TestHintUndeterminedFailsOpen: a probe that cannot determine the
// lock's state (the lock path is a directory; the lock file cannot be
// opened) never blocks a spawn — the spawner side fails open, and the
// serve's own lock is left to arbitrate.
func TestHintUndeterminedFailsOpen(t *testing.T) {
	runCase := func(t *testing.T, broken func(sock string)) {
		quietSlog(t)
		sandboxStateDir(t)
		sock := filepath.Join(testutil.ShortSockDir(t), "undetermined.sock")
		broken(sock)

		var calls atomic.Int64
		overrideSpawn(t, func(sock, logPath string) *exec.Cmd {
			calls.Add(1)
			<-listenAndHold(t, sock, 0) // the stand-in serve binds before the seam returns
			return noOpCmd()
		})

		if err := ensureDaemon(sock); err != nil {
			t.Fatalf("ensureDaemon: %v (the gate must fail open)", err)
		}
		if n := calls.Load(); n != 1 {
			t.Fatalf("serveSpawn fired %d times; want exactly 1 (fail open)", n)
		}
	}

	t.Run("lock path is a directory", func(t *testing.T) {
		runCase(t, func(sock string) {
			// a lock file that lived, then a directory took its place
			if lock, err := instancelock.Acquire(sock, instancelock.AcquireOptions{WaitFor: -1}); err != nil {
				t.Fatalf("create the lock file: %v", err)
			} else {
				lock.Release()
			}
			if err := os.Remove(instancelock.LockPath(sock)); err != nil {
				t.Fatalf("remove the lock file: %v", err)
			}
			if err := os.Mkdir(instancelock.LockPath(sock), 0o700); err != nil {
				t.Fatalf("mkdir the lock path: %v", err)
			}
		})
	})

	t.Run("chmod 000", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("unix-only: an unreadable lock file")
		}
		if os.Geteuid() == 0 {
			t.Skip("running as root: chmod 000 does not stop the owner")
		}
		runCase(t, func(sock string) {
			if lock, err := instancelock.Acquire(sock, instancelock.AcquireOptions{WaitFor: -1}); err != nil {
				t.Fatalf("create the lock file: %v", err)
			} else {
				lock.Release()
			}
			if err := os.Chmod(instancelock.LockPath(sock), 0o000); err != nil {
				t.Fatalf("chmod the lock file: %v", err)
			}
		})
	})
}

// TestHintLockNotInherited: the hint lock must not outlive startServe
// through the child — the descriptor is close-on-exec, so once the
// parent releases it a fresh probe takes the lock even while the
// child is still alive.
func TestHintLockNotInherited(t *testing.T) {
	quietSlog(t)
	state := sandboxStateDir(t)
	sock := filepath.Join(testutil.ShortSockDir(t), "inherit.sock")
	stopFile := filepath.Join(t.TempDir(), "stop")
	logPath := filepath.Join(state, serveLogName)

	// a lock file with nobody holding it
	if lock, err := instancelock.Acquire(sock, instancelock.AcquireOptions{WaitFor: -1}); err != nil {
		t.Fatalf("create the lock file: %v", err)
	} else {
		lock.Release()
	}

	hint, err := instancelock.Probe(sock)
	if err != nil || hint == nil {
		t.Fatalf("probe: lock=%v err=%v; want the lock taken", hint, err)
	}

	// registered before the helper starts, one cleanup in fixed order:
	// create the stop file, then wait for the helper's exit (bounded)
	var done <-chan error
	t.Cleanup(func() {
		if err := os.WriteFile(stopFile, nil, 0o600); err != nil {
			t.Errorf("create the stop file: %v", err)
			return
		}
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Errorf("the helper never exited after its stop file")
		}
	})

	overrideSpawn(t, func(sock, logPath string) *exec.Cmd {
		return hintWaitCmd(stopFile) // a live stand-in serve
	})

	cmd, done, err := spawnUnderHint(hint, sock, logPath)
	if err != nil {
		t.Fatalf("spawnUnderHint: %v", err)
	}
	if cmd == nil || cmd.Process == nil {
		t.Fatal("spawnUnderHint returned no started command")
	}

	// the hint is released and the child is still running
	select {
	case <-done:
		t.Fatal("the helper exited already; it must still be alive here")
	default:
	}

	// an inherited descriptor would keep the lock held for the child's
	// lifetime — the second probe must take it
	second, err := instancelock.Probe(sock)
	if err != nil || second == nil {
		t.Fatalf("second probe: lock=%v err=%v; the child must not inherit the hint", second, err)
	}
	second.Release()
}

// TestHintRespawnBound: a stand-in serve that dies at once — only the
// non-deterministic exits (the graceful loss, the lock wait-out) earn
// a respawn, and never more than two of them; a startup failure or a
// missing lock file gets exactly one spawn for the whole call.
func TestHintRespawnBound(t *testing.T) {
	cases := []struct {
		name     string
		code     int
		lockFile bool
		min, max int64
	}{
		{"lock wait-out exit with a lock file", exitLocked, true, 2, 3},
		{"startup-failure exit with a lock file", exitError, true, 1, 1},
		{"lock wait-out exit without a lock file", exitLocked, false, 1, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			quietSlog(t)
			sandboxStateDir(t)
			sock := filepath.Join(testutil.ShortSockDir(t), "bound.sock")
			shrinkSpawnRetries(t, 10*time.Millisecond, 3*time.Second)
			if tc.lockFile {
				if lock, err := instancelock.Acquire(sock, instancelock.AcquireOptions{WaitFor: -1}); err != nil {
					t.Fatalf("create the lock file: %v", err)
				} else {
					lock.Release()
				}
			}

			var calls atomic.Int64
			overrideSpawn(t, func(sock, logPath string) *exec.Cmd {
				calls.Add(1)
				return hintExitCmd(tc.code)
			})

			err := ensureDaemon(sock)
			if err == nil {
				t.Fatal("ensureDaemon succeeded; want the deadline error")
			}
			errHas(t, err, "the spawned xuansi serve never listened within 3s")
			if n := calls.Load(); n < tc.min || n > tc.max {
				t.Fatalf("serveSpawn fired %d times; want between %d and %d", n, tc.min, tc.max)
			}
		})
	}
}
