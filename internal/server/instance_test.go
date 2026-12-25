package server

// instance_test.go — the single-instance bind and close-order face:
// New's bind under the instance lock (hammered in-process and raced
// across real child processes), the listener's keep-the-name-on-close
// contract, Close's remove-only-own-name decision with its
// remove-before-listener-close order, New's classification of a held
// instance lock, and the instance patrol — the self-inspection loop's
// stand-downs (each identity question, the non-gone skip path, the
// no-self-dial idle pin) and the release's drain alignment (the lock
// outlives Close's return until the last goroutine settles). The
// package seams (removePath, closeListener, closeAtSups,
// instanceCheckEvery) are swapped per test and restored at cleanup; no
// test here touches any default seat path — every socket lives under a
// per-test temp directory.

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"xuansi/internal/discover"
	"xuansi/internal/instancelock"
	"xuansi/internal/replclient"
	"xuansi/internal/testutil"
)

// ---------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------

// serverTestExe resolves this test binary's path for the re-exec
// helper below; os.Args[0] is the documented fallback when Executable
// fails.
func serverTestExe() string {
	if exe, err := os.Executable(); err == nil {
		return exe
	}
	return os.Args[0]
}

// readLines starts cmd with a stdout pipe and streams its output lines
// to the returned channel; the channel closes at EOF. The error
// channel carries the launch outcome: nil once cmd started, or the
// pipe/start failure itself — the caller can tell a failed launch
// apart from a child that exited early. The child's stderr stays nil
// (the null device) so a process that outlives the test cannot hold
// the test runner's streams open.
func readLines(cmd *exec.Cmd) (<-chan string, <-chan error) {
	ch := make(chan string, 16)
	errCh := make(chan error, 1)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		errCh <- fmt.Errorf("stdout pipe: %w", err)
		close(ch)
		return ch, errCh
	}
	if err := cmd.Start(); err != nil {
		errCh <- fmt.Errorf("start: %w", err)
		close(ch)
		return ch, errCh
	}
	errCh <- nil
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			ch <- sc.Text()
		}
	}()
	return ch, errCh
}

// waitStop polls for the stop file every 10 ms, at most 60 s — the
// child helper's hold-the-lock window ends when the parent creates it.
func waitStop(stop string) {
	for i := 0; i < 6000; i++ {
		if _, err := os.Stat(stop); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ---------------------------------------------------------------------------
// bindUnderLock
// ---------------------------------------------------------------------------

// TestBindUnderLockHammer: six goroutines racing one fresh path per
// round — the instance lock admits exactly one binder; every loser
// meets the graceful already-listening refusal, and all of them
// return inside the lock's wait limit.
func TestBindUnderLockHammer(t *testing.T) {
	const rounds = 20
	for round := 0; round < rounds; round++ {
		p := filepath.Join(testutil.ShortSockDir(t), "h.sock")
		const n = 6
		type outcome struct {
			ln   net.Listener
			lock *instancelock.Lock
			err  error
		}
		got := make([]outcome, n)
		var wg sync.WaitGroup
		start := time.Now()
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				ln, _, lock, err := bindUnderLock(p, nil)
				got[i] = outcome{ln: ln, lock: lock, err: err}
			}(i)
		}
		wg.Wait()
		if d := time.Since(start); d > instancelock.LockWaitFor {
			t.Fatalf("round %d: %d binders took %s, want within LockWaitFor (%s)", round, n, d, instancelock.LockWaitFor)
		}
		var winner outcome
		winners := 0
		for _, o := range got {
			if o.err == nil {
				winners++
				winner = o
			}
		}
		if winners != 1 {
			t.Fatalf("round %d: %d winners, want exactly 1", round, winners)
		}
		if winner.ln == nil || winner.lock == nil {
			t.Fatalf("round %d: winner has ln=%v lock=%v, want both non-nil", round, winner.ln, winner.lock)
		}
		for i, o := range got {
			if o.err == nil {
				continue
			}
			if !errors.Is(o.err, ErrAlreadyListening) {
				t.Fatalf("round %d: binder %d error = %v, want ErrAlreadyListening", round, i, o.err)
			}
		}
		// the winner still holds: a probe meets the lock
		if _, perr := instancelock.Probe(p); !errors.Is(perr, instancelock.ErrHeld) {
			t.Fatalf("round %d: Probe while the winner holds = %v, want ErrHeld", round, perr)
		}
		// teardown in the ownership order: release the lock, close the
		// listener (which keeps its name), remove the name
		if err := winner.lock.Release(); err != nil {
			t.Fatalf("round %d: release the winner's lock: %v", round, err)
		}
		if err := winner.ln.Close(); err != nil {
			t.Fatalf("round %d: close the winner's listener: %v", round, err)
		}
		if err := os.Remove(p); err != nil {
			t.Fatalf("round %d: remove the winner's sock: %v", round, err)
		}
	}
}

// The re-exec helper for TestBindUnderLockCrossProcess: bind under the
// instance lock and print the outcome, then hold what was won until
// the stop file appears. The environment variables carry the socket
// and stop paths; without them (a plain suite run) the test skips.
const (
	bindHelperSockEnv = "XUANSI_BIND_HELPER_SOCK"
	bindHelperStopEnv = "XUANSI_BIND_HELPER_STOP"
)

func TestBindLockedHelperProcess(t *testing.T) {
	sock := os.Getenv(bindHelperSockEnv)
	stop := os.Getenv(bindHelperStopEnv)
	if sock == "" || stop == "" {
		t.Skip("helper environment not set — runs only as TestBindUnderLockCrossProcess's child")
	}
	ln, _, lock, err := bindUnderLock(sock, nil)
	if err != nil {
		if errors.Is(err, ErrAlreadyListening) {
			fmt.Println("LOST another daemon is already listening")
			return
		}
		fmt.Println("LOST", err)
		return
	}
	fmt.Println("WON")
	waitStop(stop)
	lock.Release()
	ln.Close()
	os.Remove(sock)
}

// TestBindUnderLockCrossProcess: six REAL child processes racing one
// bind path — the single-instance guarantee against processes, not
// goroutines. Exactly one child wins the lock and binds; the other
// five meet the graceful already-listening refusal and stand down.
// The stop file is registered BEFORE the children start: a fataling
// parent still releases them (they would otherwise sit out their 60 s
// cap), and it is the winner's signal to release and exit.
func TestBindUnderLockCrossProcess(t *testing.T) {
	dir := testutil.ShortSockDir(t)
	sock := filepath.Join(dir, "held.sock")
	stop := filepath.Join(dir, "stop")
	t.Cleanup(func() {
		if err := os.WriteFile(stop, nil, 0o600); err != nil {
			t.Errorf("create stop file %s: %v", stop, err)
		}
	})

	const n = 6
	type child struct {
		cmd  *exec.Cmd
		line <-chan string
		errc <-chan error
	}
	kids := make([]child, n)
	for i := range kids {
		cmd := exec.Command(serverTestExe(), "-test.run=^TestBindLockedHelperProcess$")
		cmd.Env = append(os.Environ(), bindHelperSockEnv+"="+sock, bindHelperStopEnv+"="+stop)
		line, errc := readLines(cmd)
		kids[i] = child{cmd: cmd, line: line, errc: errc}
	}
	lines := make([]string, n)
	for i, k := range kids {
		if err := <-k.errc; err != nil {
			t.Fatalf("start child %d: %v", i, err)
		}
		select {
		case line, ok := <-k.line:
			if !ok {
				t.Fatalf("child %d exited before printing its outcome", i)
			}
			lines[i] = line
		case <-time.After(30 * time.Second):
			t.Fatalf("child %d printed no outcome within 30 s", i)
		}
	}
	won, lost, other := 0, 0, 0
	for i, line := range lines {
		switch line {
		case "WON":
			won++
		case "LOST another daemon is already listening":
			lost++
		default:
			other++
			t.Logf("child %d: unexpected outcome %q", i, line)
		}
	}
	if won != 1 || lost != n-1 || other != 0 {
		t.Fatalf("outcomes: %d WON, %d graceful losses, %d other; want 1/%d/0", won, lost, n-1, other)
	}

	// the winner still holds the lock across process lines
	if _, perr := instancelock.Probe(sock); !errors.Is(perr, instancelock.ErrHeld) {
		t.Fatalf("Probe while the cross-process winner holds = %v, want ErrHeld", perr)
	}

	// release the winner: every child must exit cleanly
	if err := os.WriteFile(stop, nil, 0o600); err != nil {
		t.Fatalf("create stop file: %v", err)
	}
	exited := make(chan error, n)
	for _, k := range kids {
		go func(k child) { exited <- k.cmd.Wait() }(k)
	}
	for i := range kids {
		select {
		case err := <-exited:
			if err != nil {
				t.Errorf("child %d: Wait: %v", i, err)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("child %d did not exit within 30 s of the stop file", i)
		}
	}
}

// TestBindUnderLockReleasesWhenBindRefuses: when the bind refuses the
// path (a live listener nobody locked for), the taken lock is
// released before the error returns — the next binder finds a free
// lock with no holder record, not a corpse holding it.
func TestBindUnderLockReleasesWhenBindRefuses(t *testing.T) {
	dir := testutil.ShortSockDir(t)
	p := filepath.Join(dir, "held.sock")
	bare, err := net.Listen("unix", p) // no lock held: just a live path
	if err != nil {
		t.Fatalf("bare listen: %v", err)
	}
	t.Cleanup(func() { bare.Close() })

	ln, _, lock, err := bindUnderLock(p, nil)
	if !errors.Is(err, ErrAlreadyListening) {
		t.Fatalf("first bindUnderLock error = %v, want ErrAlreadyListening", err)
	}
	if ln != nil || lock != nil {
		t.Fatalf("first bindUnderLock returned ln=%v lock=%v with an error, want nil/nil", ln, lock)
	}
	// the lock was released on the way out: a probe takes it (and
	// drops it at once), and the holder record is gone
	pl, perr := instancelock.Probe(p)
	if perr != nil {
		t.Fatalf("Probe after the refused bind = %v, want a free lock", perr)
	}
	if err := pl.Release(); err != nil {
		t.Fatalf("release the probe: %v", err)
	}
	if h := instancelock.ReadHolder(p); h.OK {
		t.Fatalf("holder record survived the release: pid %d since %s", h.PID, h.Since)
	}

	// the foreign listener goes away; the next bind wins and holds
	bare.Close()
	ln, _, lock, err = bindUnderLock(p, nil)
	if err != nil {
		t.Fatalf("second bindUnderLock: %v", err)
	}
	t.Cleanup(func() {
		lock.Release()
		ln.Close()
		os.Remove(p)
	})
	if _, perr := instancelock.Probe(p); !errors.Is(perr, instancelock.ErrHeld) {
		t.Fatalf("Probe while the second binder holds = %v, want ErrHeld", perr)
	}
}

// ---------------------------------------------------------------------------
// the listener keeps its name on close
// ---------------------------------------------------------------------------

// TestListenerCloseKeepsSocketName: a listener the bind protocol
// returned never removes its own socket name on Close — removing the
// name is Close's job, done only after checking the path still leads
// to this daemon — so a closed listener leaves a stale file the next
// bind clears, and the path never vanishes under it.
func TestListenerCloseKeepsSocketName(t *testing.T) {
	// both arms of the bind protocol keep the name: the claim path
	// (bindSock) and the direct bind
	t.Run("bindClaim", func(t *testing.T) {
		dir := testutil.ShortSockDir(t)
		p := filepath.Join(dir, "keep.sock")
		ln, err := bindSock(p)
		if err != nil {
			t.Fatalf("bindSock: %v", err)
		}
		if err := ln.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("socket file after the listener closed: %v", err)
		}
		ln2, err := bindSock(p)
		if err != nil {
			t.Fatalf("rebind over the kept name: %v", err)
		}
		defer ln2.Close()
		c, err := net.Dial("unix", p)
		if err != nil {
			t.Fatalf("dial after the rebind: %v", err)
		}
		c.Close()
	})
	t.Run("bindDirect", func(t *testing.T) {
		dir := testutil.ShortSockDir(t)
		p := filepath.Join(dir, "keep.sock")
		ln, _, err := bindDirect(p)
		if err != nil {
			t.Fatalf("bindDirect: %v", err)
		}
		if err := ln.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("socket file after the listener closed: %v", err)
		}
		ln2, err := bindSock(p)
		if err != nil {
			t.Fatalf("rebind over the kept name: %v", err)
		}
		defer ln2.Close()
		c, err := net.Dial("unix", p)
		if err != nil {
			t.Fatalf("dial after the rebind: %v", err)
		}
		c.Close()
	})
}

// ---------------------------------------------------------------------------
// Close's socket-name decision and order
// ---------------------------------------------------------------------------

// TestCloseRemovesOnlyOwnSocketName: Close removes the socket name
// only when the path still leads to THIS daemon. A foreign listener
// that took over the path survives Close untouched — the file stays
// and still answers, to it.
func TestCloseRemovesOnlyOwnSocketName(t *testing.T) {
	e := newEnv(t, nil)
	if err := os.Remove(e.sock); err != nil {
		t.Fatalf("remove the daemon's sock file: %v", err)
	}
	ln, err := net.Listen("unix", e.sock)
	if err != nil {
		t.Fatalf("take the path with a foreign listener: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	// accept and hold: the dial below must reach THIS listener
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	t.Cleanup(func() {
		for {
			select {
			case c := <-accepted:
				c.Close()
			default:
				return
			}
		}
	})

	e.srv.Close()

	if _, err := os.Stat(e.sock); err != nil {
		t.Fatalf("the foreign listener's file was removed by Close: %v", err)
	}
	c, err := net.Dial("unix", e.sock)
	if err != nil {
		t.Fatalf("dial the foreign listener after Close: %v", err)
	}
	c.Close()
	select {
	case <-e.srv.Done():
	case <-time.After(3 * time.Second):
		t.Fatalf("server did not finish within 3s of Close")
	}
}

// TestCloseOrderRemoveBeforeListenerClose: the one unlink happens
// FIRST, while the listener is still open (and the lock still held) —
// the order that makes the path-identity check meaningful — and
// nothing removes after the listener closes.
func TestCloseOrderRemoveBeforeListenerClose(t *testing.T) {
	var mu sync.Mutex
	var events []string
	origRemove, origClose := removePath, closeListener
	removePath = func(p string) error {
		mu.Lock()
		events = append(events, "remove "+p)
		mu.Unlock()
		return origRemove(p)
	}
	closeListener = func(ln net.Listener) error {
		mu.Lock()
		events = append(events, "close")
		mu.Unlock()
		return origClose(ln)
	}
	t.Cleanup(func() { removePath, closeListener = origRemove, origClose })

	e := newEnv(t, nil)
	e.srv.Close()
	select {
	case <-e.srv.Done():
	case <-time.After(3 * time.Second):
		t.Fatalf("server did not finish within 3s of Close")
	}

	mu.Lock()
	defer mu.Unlock()
	want := []string{"remove " + e.sock, "close"}
	if len(events) != 2 || events[0] != want[0] || events[1] != want[1] {
		t.Fatalf("Close events = %q, want exactly %q", events, want)
	}
	for _, ev := range events[1:] {
		if strings.HasPrefix(ev, "remove ") {
			t.Fatalf("a remove landed after the listener closed: %q", ev)
		}
	}
}

// ---------------------------------------------------------------------------
// New against a held instance lock
// ---------------------------------------------------------------------------

// TestNewLockHeldPathAliveIsAlreadyListening: New against a live
// daemon that holds the instance lock refuses fast and gracefully —
// the already-listening sentinel naming the path — without touching
// the holder's lock.
func TestNewLockHeldPathAliveIsAlreadyListening(t *testing.T) {
	e := newEnv(t, nil) // a live daemon: lock held, path answering
	t0 := time.Now()
	_, err := New(Opts{SockPath: e.sock, RefreshInterval: -1})
	if err == nil {
		t.Fatalf("New against a live daemon succeeded")
	}
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("New took %s, want under 2s", d)
	}
	if !errors.Is(err, ErrAlreadyListening) {
		t.Fatalf("New error = %v, want ErrAlreadyListening in the chain", err)
	}
	if !strings.Contains(err.Error(), e.sock) {
		t.Fatalf("error does not name the socket path: %v", err)
	}
	if _, perr := instancelock.Probe(e.sock); !errors.Is(perr, instancelock.ErrHeld) {
		t.Fatalf("Probe after the refused New = %v, want ErrHeld — the loser must not touch the holder's lock", perr)
	}
}

// TestNewLockHeldNobodyAnswersIsInstanceLockHeld: a held lock with
// nothing answering at the path (a holder wedged or dying) surfaces,
// after the bounded wait, as the instance-lock-held error — New passes
// it through unmapped, and the holder's lock survives the refusal.
func TestNewLockHeldNobodyAnswersIsInstanceLockHeld(t *testing.T) {
	dir := testutil.ShortSockDir(t)
	p := filepath.Join(dir, "nobody.sock")
	l, err := instancelock.Acquire(p, instancelock.AcquireOptions{WaitFor: -1})
	if err != nil {
		t.Fatalf("hold the lock with zero wait: %v", err)
	}
	t.Cleanup(func() { _ = l.Release() })
	origWait := instancelock.LockWaitFor
	instancelock.LockWaitFor = 300 * time.Millisecond
	t.Cleanup(func() { instancelock.LockWaitFor = origWait })

	_, err = New(Opts{SockPath: p, RefreshInterval: -1})
	if !errors.Is(err, instancelock.ErrInstanceLockHeld) {
		t.Fatalf("New error = %v, want ErrInstanceLockHeld in the chain", err)
	}
	if _, perr := instancelock.Probe(p); !errors.Is(perr, instancelock.ErrHeld) {
		t.Fatalf("Probe after the refused New = %v, want ErrHeld — the loser must not touch the holder's lock", perr)
	}
}

// ---------------------------------------------------------------------------
// the instance patrol and the release's drain alignment
// ---------------------------------------------------------------------------

// setInstanceCheckEvery swaps the patrol's cadence for one test and
// restores it when the test ends. It MUST run before the environment
// is built: the patrol's ticker reads the seam when Start launches it.
func setInstanceCheckEvery(t *testing.T, d time.Duration) {
	t.Helper()
	orig := instanceCheckEvery
	instanceCheckEvery = d
	t.Cleanup(func() { instanceCheckEvery = orig })
}

// awaitIdleExit waits bounded for IdleExited to close. The patrol's
// stand-down and the idle window share the channel, so the failure
// message carries StandDownReason — the reason tells which of the two
// should have fired.
func awaitIdleExit(t *testing.T, e *env, within time.Duration) {
	t.Helper()
	select {
	case <-e.srv.IdleExited():
	case <-time.After(within):
		t.Fatalf("IdleExited did not fire within %s (reason %q)", within, e.srv.StandDownReason())
	}
}

// TestInstancePatrolStandsDownOnNameAndLockChange: the patrol's two
// identity questions, each with its own stand-down line — the socket
// path gone, the socket path answering for someone else, the lock file
// replaced. Every environment here has the idle exit disabled, so the
// channel closing at all is the patrol's doing; the reason line is
// checked verbatim.
func TestInstancePatrolStandsDownOnNameAndLockChange(t *testing.T) {
	setInstanceCheckEvery(t, 50*time.Millisecond)
	t.Run("socket path removed", func(t *testing.T) {
		e := newEnv(t, nil)
		if err := os.Remove(e.sock); err != nil {
			t.Fatalf("remove the daemon's sock: %v", err)
		}
		awaitIdleExit(t, e, 250*time.Millisecond)
		if got, want := e.srv.StandDownReason(), "socket path "+e.sock+" is gone"; got != want {
			t.Fatalf("StandDownReason = %q, want %q", got, want)
		}
	})
	t.Run("socket path replaced", func(t *testing.T) {
		e := newEnv(t, nil)
		if err := os.Remove(e.sock); err != nil {
			t.Fatalf("remove the daemon's sock: %v", err)
		}
		foreign, err := net.Listen("unix", e.sock)
		if err != nil {
			t.Fatalf("take the path with a foreign listener: %v", err)
		}
		t.Cleanup(func() { foreign.Close() })
		awaitIdleExit(t, e, 250*time.Millisecond)
		if got, want := e.srv.StandDownReason(), "socket path "+e.sock+" now leads to another socket"; got != want {
			t.Fatalf("StandDownReason = %q, want %q", got, want)
		}
	})
	t.Run("lock file replaced", func(t *testing.T) {
		e := newEnv(t, nil)
		lp := instancelock.LockPath(e.sock)
		if err := os.Remove(lp); err != nil {
			t.Fatalf("remove the lock file: %v", err)
		}
		if err := os.WriteFile(lp, nil, 0o600); err != nil {
			t.Fatalf("put a foreign file at the lock path: %v", err)
		}
		awaitIdleExit(t, e, 250*time.Millisecond)
		if got, want := e.srv.StandDownReason(), "instance lock file "+lp+" was replaced"; got != want {
			t.Fatalf("StandDownReason = %q, want %q", got, want)
		}
	})
}

// TestInstancePatrolSkipsNonGoneErrors: a check that cannot run is
// skipped, not mistaken for a verdict — an unreadable parent directory
// (EACCES on the stat) keeps the patrol silent for 8 periods with
// exactly ONE skip line (the 5th consecutive period of the same error
// string), and the channel stays open. The patrol is still alive
// behind the skip: once the directory opens again and the socket path
// disappears, the stand-down lands within the usual bound.
func TestInstancePatrolSkipsNonGoneErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the unreadable-directory trick is POSIX-only (mode bits do not stop Windows opens)")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	setInstanceCheckEvery(t, 50*time.Millisecond)
	e := newSeatBGEnv(t, "", "")
	dir := filepath.Dir(e.sock)
	// registered AFTER the env: LIFO runs it before the env's own
	// teardown, so the daemon's Close and the temp-dir removal see an
	// openable directory
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Errorf("restore %s to 0o700: %v", dir, err)
		}
	})
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatalf("make the socket's directory unreadable: %v", err)
	}
	// 8 periods of the same error string: the 5th logs, 6–8 do not
	assertNoIdleExit(t, e.srv, 400*time.Millisecond)
	skipLines := 0
	for _, l := range e.srvLogGet() {
		if strings.Contains(l, "instance check skipped:") {
			skipLines++
		}
	}
	if skipLines != 1 {
		t.Fatalf("instance check skipped lines = %d, want exactly 1 (the 5th of 8 same-error periods)\nlog:\n%s",
			skipLines, strings.Join(e.srvLogGet(), "\n"))
	}
	// the patrol is still running behind the skips: the moment the
	// directory opens and the path disappears, the stand-down lands
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("restore the directory's permissions: %v", err)
	}
	if err := os.Remove(e.sock); err != nil {
		t.Fatalf("remove the daemon's sock: %v", err)
	}
	awaitIdleExit(t, e, 250*time.Millisecond)
	if got, want := e.srv.StandDownReason(), "socket path "+e.sock+" is gone"; got != want {
		t.Fatalf("StandDownReason = %q, want %q", got, want)
	}
}

// TestOrphanStandDownIgnoresClientsAndIdleSetting: the patrol's
// stand-down fires with a live client connected and the idle exit
// disabled — a daemon whose socket path no longer leads to itself
// stands down the moment it finds out, whatever else is connected to
// it.
func TestOrphanStandDownIgnoresClientsAndIdleSetting(t *testing.T) {
	setInstanceCheckEvery(t, 50*time.Millisecond)
	e := newEnvIdle(t, 0, nil) // the idle exit is OFF: only the patrol can close the channel
	dialSock(t, e.sock)        // a live client, held open by the helper's own cleanup
	waitConns(t, e.srv, 1)
	if err := os.Remove(e.sock); err != nil {
		t.Fatalf("remove the daemon's sock: %v", err)
	}
	awaitIdleExit(t, e, 250*time.Millisecond)
}

// TestReleaseWaitsForInflightReconcile: the lock outlives Close's
// return. An in-flight reconcile crossing (wedged inside its observer
// hello) holds the server's waitgroup, and the release waits for the
// drain: Close returns with the lock still held and Done still open;
// the crossing finishing settles both, in that order. The sweep is
// driven on the env's own context — Close does not cancel it, so the
// crossing runs to completion once released.
func TestReleaseWaitsForInflightReconcile(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce sync.Once
	e := newProvEnv(t, t.TempDir(), false, func(_ discover.Board, _, usb *fakeCtl) {
		usb.mu.Lock()
		base := usb.ops["hello"]
		usb.mu.Unlock()
		usb.on("hello", func(args map[string]any) (map[string]any, *replclient.OpError) {
			if obs, _ := args["observer"].(bool); obs {
				enteredOnce.Do(func() { close(entered) })
				<-release // the wedge: the crossing is in flight from here
			}
			return base(args)
		})
	}, usbBoard("aabbcc"))
	// the sighting that routes the sweep to the reconcile lane (the
	// observer crossing); the driven sweeps below then meet the wedge
	e.srv.reg.Enrich("aabbcc", &replclient.HelloInfo{Net: map[string]any{"state": "up", "ssid": "set-already"}})

	crossed := false
	deadline := time.Now().Add(5 * time.Second)
	for !crossed {
		e.srv.provisionSweep(e.ctx)
		select {
		case <-entered:
			crossed = true
		case <-time.After(25 * time.Millisecond):
		}
		if !crossed && time.Now().After(deadline) {
			t.Fatalf("the driven sweeps never reached the observer hello within 5s (log: %s)", e.logText())
		}
	}

	closed := make(chan struct{})
	go func() {
		e.srv.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return within 5s")
	}

	// Close returned — but the crossing still holds the drain, and the
	// lock is still this daemon's
	pl, perr := instancelock.Probe(e.sock)
	if perr == nil {
		pl.Release() // taken: drop it before failing, keep the teardown clean
	}
	if !errors.Is(perr, instancelock.ErrHeld) {
		t.Fatalf("Probe after Close returned = %v, want ErrHeld — the release must wait for the in-flight reconcile", perr)
	}
	if h := instancelock.ReadHolder(e.sock); !h.OK || h.PID != os.Getpid() {
		t.Fatalf("holder after Close returned = %+v, want this process (pid %d)", h, os.Getpid())
	}
	select {
	case <-e.srv.Done():
		t.Fatal("Done() closed while the in-flight reconcile still held the drain")
	default:
	}

	// the crossing finishes: the drain settles, the lock goes, and
	// Done() closes after the release
	close(release)
	select {
	case <-e.srv.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done() did not close within 5s of the crossing's release")
	}
	pl, perr = instancelock.Probe(e.sock)
	if perr != nil {
		t.Fatalf("Probe after Done = %v, want a free lock", perr)
	}
	if err := pl.Release(); err != nil {
		t.Fatalf("release the probe: %v", err)
	}
	if h := instancelock.ReadHolder(e.sock); h.OK {
		t.Fatalf("holder record survived the release: %+v", h)
	}
}

// TestInstancePatrolDoesNotResetIdle: the patrol never dials its own
// socket — a self-dial would answer as a client and re-arm the idle
// timer, and the idle window would never elapse. The patrol ticks 5
// times inside the 50ms window; the exit fires anyway, and its reason
// is empty: the idle window, not a stand-down.
func TestInstancePatrolDoesNotResetIdle(t *testing.T) {
	setInstanceCheckEvery(t, 10*time.Millisecond) // the patrol must tick inside the idle window
	e := newEnvIdle(t, 50*time.Millisecond, nil)
	c := dialSock(t, e.sock)
	waitConns(t, e.srv, 1)
	c.conn.Close()
	waitConns(t, e.srv, 0)
	awaitIdleExit(t, e, 2*time.Second)
	if got := e.srv.StandDownReason(); got != "" {
		t.Fatalf("StandDownReason = %q, want empty — the exit is the idle window, not a stand-down", got)
	}
}

// ---------------------------------------------------------------------------
// the identity face carries the lock
// ---------------------------------------------------------------------------

// TestDaemonInfoCarriesInstanceLock: both identity requests — daemon_info
// and ping — surface the instance lock's path verbatim. The key is the
// agent-side proof that the answering daemon holds the socket's
// single-instance lock; a reply without it comes from a daemon that
// predates the lock entirely.
func TestDaemonInfoCarriesInstanceLock(t *testing.T) {
	e := newEnv(t, nil)
	c := dialSock(t, e.sock)
	want := instancelock.LockPath(e.sock)

	for i, req := range []string{"daemon_info", "ping"} {
		rep, _ := c.call(int64(i+1), map[string]any{"type": req})
		if asMap(rep["error"]) != nil {
			t.Fatalf("%s: %#v", req, rep)
		}
		res := asMap(rep["result"])
		if got := asStr(res["instance_lock"]); got != want {
			t.Fatalf("%s instance_lock = %q, want %q", req, got, want)
		}
	}
}
