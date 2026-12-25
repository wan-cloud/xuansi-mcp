package server

// instance.go — the Server's single-instance faces: New binds the
// socket under the lifetime instance lock (internal/instancelock) and
// records the bound path's identity; Close removes the socket name
// only when the path still leads to this daemon, while its listener is
// still open, and releases the lock only after the last server
// goroutine drains (Done closing means the lock is free); Start arms
// the instance patrol, the self-inspection loop that stands the daemon
// down the moment the socket path or the lock file stops leading to
// it. The package variables below are the test seams and arrival
// hooks; production values are shown, tests swap them per test and
// restore at cleanup.

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"xuansi/internal/instancelock"
)

var (
	// instanceCheckEvery is the self-inspection cadence of the
	// instance-lock loop: Start reads it once, at the go statement
	// that launches the loop (tests swap it before Start and restore
	// it at cleanup — the loop itself never touches the variable).
	instanceCheckEvery = 2 * time.Second
	// removePath is the one unlink at the top of Close — the seam the
	// close-order tests spy on.
	removePath = os.Remove
	// closeListener closes the listener in Close — the seam the
	// close-order tests spy on.
	closeListener = func(ln net.Listener) error { return ln.Close() }
	// closeAtSups, when non-nil, is called by Close right before the
	// supervisor loop; tests use it as an arrival hook (production
	// keeps it nil).
	closeAtSups func()
)

// keepNameOnClose stops ln from removing its own socket name when it
// closes: the name is Close's to remove, and only after checking the
// path still leads to this daemon. Inert for non-unix listeners.
func keepNameOnClose(ln net.Listener) {
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
}

// bindUnderLock is New's socket step: take the instance lock, bind the
// path, and hand both to the caller. Any failure after the lock was
// taken releases it before returning, so a refused bind never leaves a
// corpse holding the lock. A path answering while the lock is held
// (an instance coming up) maps to the already-listening sentinel; the
// other lock errors pass through unmapped.
func bindUnderLock(sockPath string, logf func(format string, args ...any)) (ln net.Listener, pathID instancelock.FileID, lock *instancelock.Lock, err error) {
	lock, err = instancelock.Acquire(sockPath, instancelock.AcquireOptions{Logf: logf})
	if err != nil {
		if errors.Is(err, instancelock.ErrPathAlive) {
			return nil, instancelock.FileID{}, nil, fmt.Errorf("%w: %s", ErrAlreadyListening, sockPath)
		}
		return nil, instancelock.FileID{}, nil, err
	}
	ln, pathID, err = bindSockIdentified(sockPath)
	if err != nil {
		lock.Release()
		return nil, instancelock.FileID{}, nil, err
	}
	keepNameOnClose(ln)
	return ln, pathID, lock, nil
}

// removeOwnSockPath is Close's first step, with the listener still
// open and the lock still held: the socket name is removed only when
// the path still leads to the file recorded at bind time. A different
// file at the path, an unidentifiable path, or an already-gone name
// removes nothing — this daemon no longer owns the name.
func (s *Server) removeOwnSockPath() {
	if s.pathID.IsZero() {
		s.logf("socket path identity was not recorded at bind time — not removing %s", s.sockPath)
		return
	}
	id, err := instancelock.PathID(s.sockPath)
	if err != nil || !instancelock.SameFileID(id, s.pathID) {
		s.logf("socket path no longer leads to this daemon — not removing")
		return
	}
	if rerr := removePath(s.sockPath); rerr != nil && !instancelock.IsGone(rerr) {
		s.logf("server: remove socket path %s: %v", s.sockPath, rerr)
	}
}

// StandDownReason is the daemon's own stand-down request: the line the
// instance patrol stood the daemon down with (the socket path or the
// lock file stopped leading to this daemon). Empty means the
// idle-exit channel closed for some other reason — the idle window,
// the handoff, a signal — and serve's exit line should say that
// instead.
func (s *Server) StandDownReason() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.standDownReason
}

// instanceCheck is one self-inspection pass: the socket name first,
// then the instance lock file — two identity queries, zero connections
// (a self-dial would answer as a client and re-arm the idle timer).
// A non-empty reason is the stand-down line for what the patrol found;
// a non-empty skipErr means the check itself could not run (an error
// that is neither gone-classified nor identity-bearing) and this
// period is skipped. Both identities count as "not ours" only when
// they were obtained AND differ — a check that cannot even open the
// path is a skip, never a verdict.
func (s *Server) instanceCheck() (reason string, skipErr error) {
	id, err := instancelock.PathID(s.sockPath)
	if err != nil {
		if instancelock.IsGone(err) {
			return fmt.Sprintf("socket path %s is gone", s.sockPath), nil
		}
		return "", err
	}
	if !instancelock.SameFileID(id, s.pathID) {
		return fmt.Sprintf("socket path %s now leads to another socket", s.sockPath), nil
	}
	if err := s.lock.Verify(); err != nil {
		if errors.Is(err, instancelock.ErrReplaced) {
			return fmt.Sprintf("instance lock file %s was replaced", s.lock.Path()), nil
		}
		if instancelock.IsGone(err) {
			return fmt.Sprintf("instance lock file %s is gone", s.lock.Path()), nil
		}
		return "", err
	}
	return "", nil
}

// instancePatrol is the self-inspection loop Start arms: every
// instanceCheckEvery it runs instanceCheck, and the moment either
// identity stops leading to this daemon it stands the daemon down
// through the idle-exit channel (serve then walks its existing
// graceful shutdown path — the server never Closes itself). The
// cadence arrives as a parameter, read by the spawner at the go
// statement — the seam variable belongs to the caller's goroutine
// alone. A check that cannot run is skipped for the period; the skip
// is reported once, on the 5th consecutive period of the SAME error
// string, and never again until the streak breaks (a different error
// or a clean period restarts the count). The loop stops with Close
// (the closed channel); after a stand-down it returns — one hit is the
// whole verdict.
func (s *Server) instancePatrol(every time.Duration) {
	defer s.wg.Done()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	var skipKey string
	skips := 0
	for {
		select {
		case <-s.closed:
			return
		case <-ticker.C:
			reason, err := s.instanceCheck()
			if err != nil {
				if key := err.Error(); key == skipKey {
					skips++
				} else {
					skipKey, skips = key, 1
				}
				if skips == 5 {
					s.logf("instance check skipped: %v", err)
				}
				continue
			}
			skipKey, skips = "", 0
			if reason == "" {
				continue
			}
			// only a stand-down THIS call won gets the line: a Close
			// already in flight would otherwise log a bogus exit on
			// its way out
			if s.standDown(reason) {
				s.logf("standing down: %s", reason)
			}
			return
		}
	}
}

// standDown is the patrol's trigger: record the reason and close the
// idle-exit channel (close-once, under mu) so serve walks its existing
// graceful shutdown path. true means THIS call stood the daemon down —
// only then may the caller log the standing-down line; false means
// Close already began, or the exit already fired (the idle window, the
// handoff, or an earlier hit won). It deliberately ignores idleHalted,
// the IdleExit setting, and live clients: a daemon whose socket path
// or lock file no longer leads to itself is an orphan regardless — it
// stands down with clients connected and the idle exit disabled.
func (s *Server) standDown(reason string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.closed:
		return false // Close already began: no exit of ours to fire
	default:
	}
	if s.idleFired || s.standDownReason != "" {
		return false // the exit already fired, or an earlier hit won
	}
	s.standDownReason = reason
	s.idleFired = true
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	close(s.idleCh)
	return true
}

// releaseInstanceLock is Close's trailing step: the instance lock goes
// only after the last server goroutine has drained, so Done() closing
// means the lock is free — Close's own return does not (the drain may
// still hold it). Release is nil-safe and a second call is a no-op;
// the error (closing the handle) is logged by the caller, once, and
// Done() closes either way.
func (s *Server) releaseInstanceLock() error {
	return s.lock.Release()
}
