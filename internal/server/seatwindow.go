// seatwindow.go — the seat window: a persistent, TTL-bounded maintenance
// window (per-board or fleet-wide) that tells every board-touching path
// in the daemon to stand down while the board is driven by an external
// tool. The store is self-contained atomic JSON state, shared by the
// daemon and the offline CLI, so a window opened while the daemon is
// down is honored from the first millisecond it starts.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"xuansi/internal/paths"
)

// Seat-window scopes: "all" is the fleet window (Board empty, covers
// every board); "board" is one board's window (Board is the mac6).
const (
	seatWindowScopeAll   = "all"
	seatWindowScopeBoard = "board"
)

// DefaultSeatWindowTTL is the TTL an Open with ttl==0 gets.
const DefaultSeatWindowTTL = 30 * time.Minute

// MaxSeatWindowTTL caps any window's TTL: a maintenance window must not
// outlive a working session by accident — past the cap the honest answer
// is a refusal, and the operator renews instead.
const MaxSeatWindowTTL = 4 * time.Hour

// ErrInvalidSeatWindow reports a refused Open/Close argument: a
// malformed board id, an all+board target conflict, or an out-of-bounds
// TTL.
var ErrInvalidSeatWindow = errors.New("seatwindow: invalid window target or TTL")

// ErrSeatWindowNotOpen is the renew-only refusal: the targeted window is
// not currently active (never opened, closed, or expired away).
var ErrSeatWindowNotOpen = errors.New("seatwindow: targeted window is not open")

// SeatWindow is one maintenance window. Scope is "all" or "board";
// Board carries the mac6 of a per-board window (empty for the fleet
// window). OpenedAt is the FIRST open (renews preserve it), ExpiresAt
// is the deadline (renews replace it), Reason is the human note carried
// through to status replies.
type SeatWindow struct {
	Scope     string    `json:"scope"`
	Board     string    `json:"board,omitempty"`
	OpenedAt  time.Time `json:"opened_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Reason    string    `json:"reason,omitempty"`
}

// SeatWindowSnapshot is the full active-window state for status
// replies. All is the fleet window when open (nil when closed); Boards
// carries one entry per per-board window, keyed by mac6.
type SeatWindowSnapshot struct {
	All    *SeatWindow           `json:"all,omitempty"`
	Boards map[string]SeatWindow `json:"boards,omitempty"`
}

// seatWindowFile is the on-disk shape of seat-window.json: schema 1,
// the optional fleet window, and the per-board windows keyed by mac6.
type seatWindowFile struct {
	Schema int                   `json:"schema"`
	All    *SeatWindow           `json:"all,omitempty"`
	Boards map[string]SeatWindow `json:"boards,omitempty"`
}

// SeatWindowStore is the persistent seat-window state. Every read and
// mutation runs under mu with lazy expiry: each call first prunes
// windows whose deadline has passed and re-persists best-effort, so
// expired entries leave the disk without any background sweeper — the
// file can never outlive its TTL by more than one unused check.
// path=="" is a pure in-memory store (tests, non-persistent callers);
// clock==nil means time.Now.
type SeatWindowStore struct {
	path string
	now  func() time.Time

	mu     sync.Mutex
	all    *SeatWindow
	boards map[string]SeatWindow
}

// DefaultSeatWindowPath is the daemon-wide seat-window state file under
// the shared per-OS state directory — the same file the daemon and the
// offline CLI read and write.
func DefaultSeatWindowPath() string {
	return filepath.Join(paths.StateDir(), "seat-window.json")
}

// NewSeatWindowStore loads (or starts) the store at path. A missing file
// is an empty store. A corrupt, truncated, wrong-typed, or future-schema
// file is tolerated the same way: treated as an empty store with a nil
// error — the safe answer for a maintenance gate is "no stale window",
// never a crash; the next successful persist overwrites the damage.
// Structurally invalid entries (non-mac6 board keys, a fleet window with
// a board set) are normalized or dropped. Only a genuine read error
// (permissions, I/O) is returned.
func NewSeatWindowStore(path string, clock func() time.Time) (*SeatWindowStore, error) {
	s := &SeatWindowStore{path: path, boards: map[string]SeatWindow{}}
	if clock != nil {
		s.now = clock
	} else {
		s.now = time.Now
	}
	if path == "" {
		return s, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("seatwindow: read %s: %w", path, err)
	}
	var f seatWindowFile
	if err := json.Unmarshal(b, &f); err != nil {
		return s, nil // corrupt or truncated: start empty, never crash
	}
	if f.Schema != 1 {
		return s, nil // unknown schema: refuse to interpret, start empty
	}
	for mac, w := range f.Boards {
		if !validBoardMac6(mac) {
			continue // invalid entry: dropped, not resurrected
		}
		w.Scope = seatWindowScopeBoard
		w.Board = mac // self-heal: the key is the identity
		s.boards[mac] = w
	}
	if f.All != nil {
		w := *f.All
		w.Scope = seatWindowScopeAll
		w.Board = "" // the fleet window carries no board
		s.all = &w
	}
	return s, nil
}

// Open opens (or renews) a window. all==true targets the fleet window
// and board must be empty; otherwise board is a mac6 — exactly 6 hex
// chars, upper-case folded to lower, anything else refused. ttl==0 takes
// DefaultSeatWindowTTL; negative or beyond MaxSeatWindowTTL is refused.
// renewOnly refuses to OPEN a window that is not currently active
// (ErrSeatWindowNotOpen) — a pure renew; opening over an active window
// is always a renew: OpenedAt preserved, ExpiresAt moved to now+ttl,
// Reason replaced only when the new reason is non-empty. The window is
// applied in memory first, then persisted atomically; a persist error is
// returned together with the applied window — the gate is closed in
// this process (fail closed), and the caller knows the disk state is
// stale.
func (s *SeatWindowStore) Open(board string, all bool, ttl time.Duration, reason string, renewOnly bool) (SeatWindow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.expireLocked(now)

	var mac string
	if all {
		if board != "" {
			return SeatWindow{}, fmt.Errorf("seatwindow: all and board are mutually exclusive: %w", ErrInvalidSeatWindow)
		}
	} else {
		m, ok := normalizeBoardMac6(board)
		if !ok {
			return SeatWindow{}, fmt.Errorf("seatwindow: board %q is not a mac6 (6 hex chars): %w", board, ErrInvalidSeatWindow)
		}
		mac = m
	}
	if ttl < 0 || ttl > MaxSeatWindowTTL {
		return SeatWindow{}, fmt.Errorf("seatwindow: ttl %s outside [0, %s]: %w", ttl, MaxSeatWindowTTL, ErrInvalidSeatWindow)
	}
	if ttl == 0 {
		ttl = DefaultSeatWindowTTL
	}
	expires := now.Add(ttl)

	var w SeatWindow
	if all {
		switch {
		case s.all != nil:
			w = seatWindowRenew(s.all, expires, reason)
		default:
			if renewOnly {
				return SeatWindow{}, fmt.Errorf("seatwindow: fleet window not open: %w", ErrSeatWindowNotOpen)
			}
			w = SeatWindow{Scope: seatWindowScopeAll, OpenedAt: now, ExpiresAt: expires, Reason: reason}
		}
		s.all = &w
	} else {
		if cur, ok := s.boards[mac]; ok {
			w = seatWindowRenew(&cur, expires, reason)
		} else {
			if renewOnly {
				return SeatWindow{}, fmt.Errorf("seatwindow: board %s window not open: %w", mac, ErrSeatWindowNotOpen)
			}
			w = SeatWindow{Scope: seatWindowScopeBoard, Board: mac, OpenedAt: now, ExpiresAt: expires, Reason: reason}
		}
		s.boards[mac] = w
	}
	if err := s.persistLocked(); err != nil {
		return w, fmt.Errorf("seatwindow: persist after open: %w", err)
	}
	return w, nil
}

// Close ends windows. Close(board, false) ends exactly that board's
// window — boards lists the mac6s whose windows ended (exactly board, or
// nothing). Close("", true) ends ALL maintenance: the fleet window
// (reported via closedAll) plus every per-board window (boards carries
// the swept mac6s, sorted). Closing what is already closed is a clean
// no-op: (false, nil, false, nil). The same persist rule as Open
// applies: the state is applied in memory and the persist error is
// surfaced honestly.
func (s *SeatWindowStore) Close(board string, all bool) (closed bool, boards []string, closedAll bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(s.now())

	if all {
		if board != "" {
			return false, nil, false, fmt.Errorf("seatwindow: all and board are mutually exclusive: %w", ErrInvalidSeatWindow)
		}
		if s.all != nil {
			s.all = nil
			closedAll = true
		}
		if len(s.boards) > 0 {
			boards = make([]string, 0, len(s.boards))
			for mac := range s.boards {
				boards = append(boards, mac)
			}
			sort.Strings(boards)
			for _, mac := range boards {
				delete(s.boards, mac)
			}
		}
		closed = closedAll || len(boards) > 0
	} else {
		mac, ok := normalizeBoardMac6(board)
		if !ok {
			return false, nil, false, fmt.Errorf("seatwindow: board %q is not a mac6 (6 hex chars): %w", board, ErrInvalidSeatWindow)
		}
		if _, exists := s.boards[mac]; exists {
			delete(s.boards, mac)
			boards = []string{mac}
			closed = true
		}
	}
	if closed {
		if perr := s.persistLocked(); perr != nil {
			return closed, boards, closedAll, fmt.Errorf("seatwindow: persist after close: %w", perr)
		}
	}
	return closed, boards, closedAll, nil
}

// ActiveFor reports the window covering mac6: the board's own window
// when present (it carries the board's specific deadline), else the
// fleet window when open, else false. The id is normalized for lookup
// (upper-case hex is folded); an id that is not a mac6 can still be
// covered by the fleet window.
func (s *SeatWindowStore) ActiveFor(mac6 string) (SeatWindow, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(s.now())
	if mac, ok := normalizeBoardMac6(mac6); ok {
		if w, exists := s.boards[mac]; exists {
			return w, true
		}
	}
	if s.all != nil {
		return *s.all, true
	}
	return SeatWindow{}, false
}

// Snapshot answers the active-window state as a deep copy: the fleet
// window (All) plus every per-board window keyed by mac6.
func (s *SeatWindowStore) Snapshot() SeatWindowSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(s.now())
	snap := SeatWindowSnapshot{Boards: make(map[string]SeatWindow, len(s.boards))}
	if s.all != nil {
		w := *s.all
		snap.All = &w
	}
	for mac, w := range s.boards {
		snap.Boards[mac] = w
	}
	return snap
}

// ActiveCount answers how many windows are active (the fleet window
// counts as one) — the "is any maintenance window holding the daemon"
// check.
func (s *SeatWindowStore) ActiveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(s.now())
	n := len(s.boards)
	if s.all != nil {
		n++
	}
	return n
}

// seatWindowRenew answers cur renewed: OpenedAt kept, deadline moved to
// expires, Reason replaced only when the new reason is non-empty.
func seatWindowRenew(cur *SeatWindow, expires time.Time, reason string) SeatWindow {
	w := *cur
	w.ExpiresAt = expires
	if reason != "" {
		w.Reason = reason
	}
	return w
}

// expireLocked is the lazy-expiry pump every read and mutation runs
// first (caller holds mu): windows whose deadline has passed
// (now >= ExpiresAt) are pruned, and when anything was removed the store
// re-persists best-effort so stale entries leave the disk too.
func (s *SeatWindowStore) expireLocked(now time.Time) {
	if !s.pruneLocked(now) {
		return
	}
	_ = s.persistLocked() // best-effort: the in-memory prune stands
}

// pruneLocked deletes expired windows under mu and reports whether
// anything was removed.
func (s *SeatWindowStore) pruneLocked(now time.Time) bool {
	removed := false
	if s.all != nil && !now.Before(s.all.ExpiresAt) {
		s.all = nil
		removed = true
	}
	for mac, w := range s.boards {
		if !now.Before(w.ExpiresAt) {
			delete(s.boards, mac)
			removed = true
		}
	}
	return removed
}

// persistLocked writes the state atomically (caller holds mu; a no-op
// for the in-memory store). Cross-platform shape: a temp file in the
// SAME directory (the rename never crosses a filesystem), fsync before
// close, 0600 on the file, 0700 on the directory, and remove-then-rename
// so Windows — where renaming onto an existing file fails — gets the
// same all-or-nothing swap. A crash mid-write leaves at worst the
// previous state plus an ignored .tmp; every error path removes the
// temp file.
func (s *SeatWindowStore) persistLocked() error {
	if s.path == "" {
		return nil
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("seatwindow: mkdir %s: %w", dir, err)
	}
	f := seatWindowFile{Schema: 1, All: s.all}
	if len(s.boards) > 0 {
		f.Boards = s.boards
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("seatwindow: marshal: %w", err)
	}
	b = append(b, '\n')
	tmp, err := os.CreateTemp(dir, ".seat-window-*.tmp")
	if err != nil {
		return fmt.Errorf("seatwindow: create temp in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("seatwindow: write %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("seatwindow: sync %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("seatwindow: close %s: %w", tmpName, err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("seatwindow: chmod %s: %w", tmpName, err)
	}
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(tmpName)
		return fmt.Errorf("seatwindow: remove old %s: %w", s.path, err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("seatwindow: rename %s: %w", s.path, err)
	}
	return nil
}

// normalizeBoardMac6 validates and canonicalizes a per-board window
// target: exactly 6 hex chars, upper-case folded to lower — the store
// keeps one canonical shape per board. No trimming: a padded id is a
// typo, not an id.
func normalizeBoardMac6(board string) (string, bool) {
	if len(board) != 6 {
		return "", false
	}
	b := []byte(board)
	for i, c := range b {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
			b[i] = c + 'a' - 'A'
		default:
			return "", false
		}
	}
	return string(b), true
}
