// Package instancelock implements the daemon's single-instance guarantee:
// one exclusive OS file lock on a lock file derived from the socket path
// (sockPath + ".lock"). The lock file also carries a best-effort holder
// record (pid and start time) at byte offset 1; byte 0 is never written so
// the Windows byte-range lock can use it.
package instancelock

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// LockPath returns the lock file path for a socket path: sockPath + ".lock".
func LockPath(sockPath string) string {
	return sockPath + ".lock"
}

// Holder record layout: one line "pid=<N> since=<RFC3339 UTC>\n" starting at
// byte offset 1, NUL-padded to exactly recordSize bytes.
const (
	recordOffset = 1
	recordSize   = 63
)

// Error sentinels. Every returned error wraps one of these with the path and
// detail; callers decide with errors.Is.
var (
	// ErrHeld is wrapped by the errors Probe (and a single-attempt Acquire)
	// returns when the lock is held by someone else.
	ErrHeld = errors.New("instance lock is held")
	// ErrNoLockFile is wrapped when the lock file does not exist; it can
	// only come back from a path that never creates the file.
	ErrNoLockFile = errors.New("instance lock file does not exist")
	// ErrUnusable is wrapped around every "this lock file cannot be used"
	// error: not a plain file, a symlink, someone else's file, cannot open
	// or lock. Callers should stop rather than retry.
	ErrUnusable = errors.New("instance lock file is unusable")
	// ErrInstanceLockHeld is wrapped by the error Acquire returns after
	// waiting to its limit while the lock stayed held and nothing answered
	// at the socket.
	ErrInstanceLockHeld = errors.New("instance lock is held and nothing answers at the socket")
	// ErrPathAlive is wrapped when the socket path answers while Acquire is
	// waiting for the lock: an instance is coming up.
	ErrPathAlive = errors.New("the socket path answers while the instance lock is held")
	// ErrReplaced is wrapped by Lock.Verify when the lock file path no
	// longer leads to the file the lock holds.
	ErrReplaced = errors.New("instance lock file was replaced")
)

// Timing knobs, exposed as package variables so tests can tighten them.
var (
	// LockWaitFor is the default wait limit when the lock is held and the
	// socket path does not answer.
	LockWaitFor = 6 * time.Second
	// LockRetryEvery is the default delay between wait attempts.
	LockRetryEvery = 20 * time.Millisecond
	// AliveDialTimeout is the default bound for one liveness dial.
	AliveDialTimeout = 500 * time.Millisecond
	// WaitNoticeAfter is how long Acquire waits before logging its
	// one-line notice.
	WaitNoticeAfter = 1 * time.Second
)

// aliveDial is the liveness-dial seam: it reports whether something answers
// at the unix socket. Production dials with the given timeout and closes
// the connection on success; tests replace it.
var aliveDial = func(sockPath string, timeout time.Duration) error {
	conn, err := net.DialTimeout("unix", sockPath, timeout)
	if err != nil {
		return err
	}
	return conn.Close()
}

// AcquireOptions tunes Acquire. The zero value waits up to LockWaitFor with
// the default knobs and logs nothing.
type AcquireOptions struct {
	// WaitFor caps the wait while the lock is held and the socket path
	// does not answer: >0 caps it, 0 uses LockWaitFor, and <0 makes a
	// single attempt with no waiting at all.
	WaitFor time.Duration
	// RetryEvery is the delay between attempts; 0 uses LockRetryEvery.
	RetryEvery time.Duration
	// DialTimeout bounds one liveness dial; 0 uses AliveDialTimeout.
	DialTimeout time.Duration
	// Logf, when non-nil, receives the "waiting" notice and holder-record
	// write/clear failures.
	Logf func(format string, args ...any)
}

// Acquire takes the daemon's lifetime lock, creating the lock file if it is
// missing; the returned Lock has its holder record written.
//
// It returns:
//   - (*Lock, nil): the lock is held (and the record written).
//   - (nil, an error wrapping ErrHeld): the lock is held and WaitFor < 0.
//   - (nil, *HeldError): the wait limit passed while the lock stayed held
//     and nothing answered at the socket (errors.Is also reports
//     ErrInstanceLockHeld).
//   - (nil, an error wrapping ErrPathAlive): something answered at the
//     socket while waiting for the lock.
//   - (nil, an error wrapping ErrUnusable): the lock file cannot be used;
//     Acquire never retries this.
func Acquire(sockPath string, opt AcquireOptions) (*Lock, error) {
	lp := LockPath(sockPath)
	single := opt.WaitFor < 0
	waitFor := opt.WaitFor
	if waitFor == 0 {
		waitFor = LockWaitFor
	}
	retryEvery := opt.RetryEvery
	if retryEvery == 0 {
		retryEvery = LockRetryEvery
	}
	dialTimeout := opt.DialTimeout
	if dialTimeout == 0 {
		dialTimeout = AliveDialTimeout
	}
	if err := os.MkdirAll(filepath.Dir(lp), 0o700); err != nil {
		return nil, unusableMkdir(lp, err)
	}
	start := time.Now()
	deadline := start.Add(waitFor)
	notified := false
	for {
		f, err := openLocked(lp, true)
		if err == nil {
			l := &Lock{path: lp, f: f, id: f.id, logf: opt.Logf}
			l.writeHolderRecord()
			return l, nil
		}
		if !errors.Is(err, ErrHeld) {
			if errors.Is(err, ErrUnusable) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %v", ErrUnusable, err)
		}
		// Held. First make sure the socket path is not coming alive.
		budget := dialTimeout
		if !single {
			if remaining := time.Until(deadline); remaining < budget {
				budget = remaining
			}
		}
		if pathAlive(sockPath, dialTimeout, budget) {
			return nil, fmt.Errorf("%w: %s", ErrPathAlive, sockPath)
		}
		if single {
			// One attempt, no waiting: the plain held outcome.
			return nil, err
		}
		holder := ReadHolder(sockPath)
		if !time.Now().Before(deadline) {
			return nil, &HeldError{LockPath: lp, SockPath: sockPath, Holder: holder}
		}
		if !notified && time.Since(start) > WaitNoticeAfter {
			notified = true
			if opt.Logf != nil {
				opt.Logf("waiting for the instance lock (%s)", waitingSummary(holder))
			}
		}
		time.Sleep(retryEvery)
	}
}

// pathAlive reports whether something answers at sockPath. The dial runs in
// its own goroutine and is bounded by min(timeout, budget): a dial stuck
// past its bound counts as "nothing answers" no matter what its error would
// have been, so Acquire still returns within its wait limit (plus one retry
// interval).
func pathAlive(sockPath string, timeout, budget time.Duration) bool {
	type dialResult struct{ err error }
	// Capture the dialer before spawning: the goroutine may outlive this
	// call by as long as the dial itself, and must not touch the seam
	// variable after the caller (or a test) has moved on.
	dial := aliveDial
	ch := make(chan dialResult, 1)
	go func() {
		ch <- dialResult{err: dial(sockPath, timeout)}
	}()
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.err == nil
	case <-timer.C:
		return false
	}
}

// Probe makes one non-blocking attempt on the lifetime lock. It never
// creates the lock file and never writes to it. It returns:
//   - (*Lock, nil): the lock was taken; Release drops it immediately
//     without touching the holder record.
//   - (nil, an error wrapping ErrHeld): the lock is held.
//   - (nil, an error wrapping ErrNoLockFile): the lock file does not exist.
//   - (nil, another error): undetermined — the file exists but cannot be
//     opened or locked, or it turned out not to be a regular file (in that
//     case the attempt has already been dropped).
func Probe(sockPath string) (*Lock, error) {
	lp := LockPath(sockPath)
	f, err := openLocked(lp, false)
	if err != nil {
		return nil, err
	}
	return &Lock{path: lp, f: f, id: f.id, probed: true}, nil
}

// Lock is a taken instance lock. The zero value is not usable; Acquire and
// Probe create Locks.
type Lock struct {
	path     string
	f        lockFile
	id       FileID // identity of the file behind f, recorded when the lock was taken
	wrote    bool   // this Lock wrote the holder record
	probed   bool   // from Probe: Release must not touch the holder record
	released bool
	logf     func(format string, args ...any)
}

// Path returns the lock file path.
func (l *Lock) Path() string { return l.path }

// Verify reports whether the lock file path still leads to the file this
// Lock holds: nil means yes, an error wrapping ErrReplaced means the path
// now leads somewhere else, and any other error is the raw error from
// opening the path (classify it with IsGone).
func (l *Lock) Verify() error {
	id, err := PathID(l.path)
	if err != nil {
		return err
	}
	if !SameFileID(id, l.id) {
		return fmt.Errorf("%w: %s", ErrReplaced, l.path)
	}
	return nil
}

// Release drops the lock: it clears the holder record (only if this Lock
// wrote it), then unlocks and closes the handle. It is nil-safe, a second
// call is a no-op, and it returns the error from closing the handle.
func (l *Lock) Release() error {
	if l == nil || l.released {
		return nil
	}
	l.released = true
	if l.wrote {
		if err := l.f.writeAt(clearedRecord(), recordOffset); err != nil {
			l.logfLine("instance lock: cannot clear the holder record: %v", err)
		}
	}
	if !l.probed {
		_ = l.f.unlock() // closing releases the lock anyway
	}
	return l.f.close()
}

// writeHolderRecord writes the record for the current process. A failure is
// only logged; the Lock then behaves as if it never wrote one.
func (l *Lock) writeHolderRecord() {
	if err := l.f.writeAt(holderRecord(os.Getpid(), time.Now()), recordOffset); err != nil {
		l.logfLine("instance lock: cannot write the holder record: %v", err)
		return
	}
	l.wrote = true
}

func (l *Lock) logfLine(format string, args ...any) {
	if l.logf != nil {
		l.logf(format, args...)
	}
}

// HeldError is what Acquire returns when its wait limit passed while the
// lock stayed held and nothing answered at the socket. Error() is exactly
// the line the daemon reports before standing down.
type HeldError struct {
	LockPath string
	SockPath string
	Holder   Holder
}

func (e *HeldError) Error() string {
	kill := "the holder"
	if e.Holder.OK {
		kill = fmt.Sprintf("pid %d", e.Holder.PID)
	}
	return fmt.Sprintf("instance lock %s is %s but nothing answers at %s — leaving; it stands down by itself within seconds, or ask the host operator to kill %s, then retry",
		e.LockPath, e.Holder.Describe(), e.SockPath, kill)
}

// Unwrap makes errors.Is report ErrInstanceLockHeld.
func (e *HeldError) Unwrap() error { return ErrInstanceLockHeld }

// Holder is the best-effort identity of the current lock holder, read from
// the lock file's record. OK is false when the record is missing or
// unreadable; the other fields are then meaningless.
type Holder struct {
	PID   int
	Since time.Time
	OK    bool
}

// Describe renders the holder for messages: "held by pid N (since T)" when
// the record was readable, "held (holder record unreadable)" otherwise.
func (h Holder) Describe() string {
	if !h.OK {
		return "held (holder record unreadable)"
	}
	return fmt.Sprintf("held by pid %d (since %s)", h.PID, h.Since.UTC().Format(time.RFC3339))
}

// waitingSummary is the shorter form used by Acquire's one-line notice.
func waitingSummary(h Holder) string {
	if h.OK {
		return fmt.Sprintf("held by pid %d", h.PID)
	}
	return "held; holder record unreadable"
}

// ReadHolder reads the holder record without ever creating the lock file.
// It is best-effort: any failure yields Holder{OK: false}.
func ReadHolder(sockPath string) Holder {
	b, err := readFileRange(LockPath(sockPath), recordOffset, recordSize)
	if err != nil {
		return Holder{}
	}
	return parseHolderRecord(b)
}

// holderRecord builds the recordSize-byte NUL-padded record for pid at
// since. The line is at most 19 pid digits plus fixed text, always below
// the record size; copy would truncate if that ever changed.
func holderRecord(pid int, since time.Time) []byte {
	line := fmt.Sprintf("pid=%d since=%s\n", pid, since.UTC().Format(time.RFC3339))
	rec := make([]byte, recordSize)
	copy(rec, line)
	return rec
}

// clearedRecord is the all-NUL record Release writes back.
func clearedRecord() []byte { return make([]byte, recordSize) }

// parseHolderRecord parses a holder record: the line "pid=<N>
// since=<RFC3339>", NUL-padded. Anything else yields Holder{OK: false}.
func parseHolderRecord(rec []byte) Holder {
	s := strings.TrimSuffix(strings.TrimRight(string(rec), "\x00"), "\n")
	rest, ok := strings.CutPrefix(s, "pid=")
	if !ok {
		return Holder{}
	}
	i := strings.Index(rest, " since=")
	if i <= 0 {
		return Holder{}
	}
	pidStr := rest[:i]
	for _, c := range pidStr {
		if c < '0' || c > '9' {
			return Holder{}
		}
	}
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid <= 0 {
		return Holder{}
	}
	since, err := time.Parse(time.RFC3339, rest[i+len(" since="):])
	if err != nil {
		return Holder{}
	}
	return Holder{PID: pid, Since: since, OK: true}
}

// The ErrUnusable detail sentences, shared by the platform files.

func unusableMkdir(lp string, err error) error {
	return fmt.Errorf("%w: cannot create the directory for %s: %v — check the path and its permissions", ErrUnusable, lp, err)
}

func unusableSymlink(lp string) error {
	return fmt.Errorf("%w: %s is a symbolic link — remove it, or start serve with --sock under another path", ErrUnusable, lp)
}

func unusableDirectory(lp string) error {
	return fmt.Errorf("%w: %s is a directory — remove it, or start serve with --sock under another path", ErrUnusable, lp)
}

func unusableNotRegular(lp string) error {
	return fmt.Errorf("%w: %s is not a regular file — remove it, or start serve with --sock under another path", ErrUnusable, lp)
}

func unusableOwner(lp string, uid int) error {
	return fmt.Errorf("%w: %s belongs to another user (uid %d) — ask that user or the host operator to remove it, or start serve with --sock under your own runtime directory", ErrUnusable, lp, uid)
}

func unusableOpen(lp string, err error) error {
	return fmt.Errorf("%w: cannot open %s: %v — check the directory's permissions, or start serve with --sock under your own runtime directory", ErrUnusable, lp, err)
}

func unusableLock(lp string, err error) error {
	return fmt.Errorf("%w: cannot lock %s: %v — the filesystem may not support file locks; put the socket on a local filesystem", ErrUnusable, lp, err)
}
