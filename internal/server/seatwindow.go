// seatwindow.go — the seat window: a persistent, TTL-bounded maintenance
// window (per-board or fleet-wide) that tells every board-touching path
// in the daemon to stand down while the board is driven by an external
// tool. The store is self-contained atomic JSON state, shared by the
// daemon and the offline CLI, so a window opened while the daemon is
// down is honored from the first millisecond it starts.
package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"xuansi/internal/discover"
	"xuansi/internal/lease"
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
// close, 0600 on the file, 0700 on the directory, and a rename-FIRST
// swap — on POSIX a rename over the existing file is one atomic step,
// so no crash window exists between an old state's removal and the
// new state's landing. Windows can refuse renaming onto an existing
// file, so there — and only there — the rename failure falls back to
// removing the old state (a missing file is fine) and retrying once.
// A crash mid-write leaves at worst the previous state plus an ignored
// .tmp; every error path removes the temp file.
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
	if err := os.Rename(tmpName, s.path); err != nil && runtime.GOOS == "windows" {
		// Windows-only fallback: the rename onto the existing state
		// failed, so remove the old file (its absence is fine — a
		// first write) and retry once. POSIX never reaches this arm:
		// its rename-over-existing already replaced the file.
		if rerr := os.Remove(s.path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			_ = os.Remove(tmpName)
			return fmt.Errorf("seatwindow: remove old %s: %w", s.path, rerr)
		}
		err = os.Rename(tmpName, s.path)
	}
	if err != nil {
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

// ---------------------------------------------------------------------------
// the Server face: the request gate, the window_* handlers, and the
// read-only visibility columns.
// ---------------------------------------------------------------------------

// boardTouchingRequests maps every request type whose handler can reach
// a board (dial, op, subscription, capture). The seat-window gate
// refuses them with zero board contact while the target sits inside an
// active window. Deliberately exhaustive over the wire's board faces:
// the read-only faces (board_status, board_logs, list_boards,
// daemon_info, boot_receipts, the daemon-local la_* analysis reads,
// fw_*) and the window face itself stay reachable inside a window.
// The owner's creds.psk_clear (the USB PSK wipe) is a member like the
// rest — the wipe is exactly the kind of crossing a window stands
// down; the observer lane's own entry check is the second layer.
var boardTouchingRequests = map[string]struct{}{
	"lease":           {},
	"release":         {},
	"eval":            {},
	"submit":          {},
	"script_start":    {},
	"script_stop":     {},
	"fs_write":        {},
	"fs_read":         {},
	"fs_rm":           {},
	"session_reset":   {},
	"op":              {},
	"watch_events":    {},
	"stream_read":     {},
	"stream_relay":    {},
	"capture_start":   {},
	"la_capture":      {},
	"ota.push":        {},
	"ota.status":      {},
	"creds.psk_clear": {},
}

// seatWindowBlocked reports the active window covering mac6: the
// board's own window first, the fleet window otherwise. "" consults
// the fleet window only (an id the daemon cannot resolve).
func (s *Server) seatWindowBlocked(mac6 string) (SeatWindow, bool) {
	return s.seatWindows.ActiveFor(mac6)
}

// seatWindowGate is process()'s maintenance gate (runs after
// bindHolder, before the request switch): a board-touching request
// whose resolved target sits inside an active window refuses class
// busy with zero board contact — the handler never runs, so there is
// no dial, no op, no subscription. Single-board requests resolve the
// selector through the registry; an unresolvable selector falls back
// to an exact 6-hex mac6 (same fold as the store). ota.push resolves
// EVERY selector in boards[] the same way and refuses before ANY board
// is touched. A selector the daemon cannot resolve at all can still be
// covered by the fleet window — "all" means every board, known or not.
func (s *Server) seatWindowGate(req *Request) *RPCError {
	if _, touching := boardTouchingRequests[req.Type]; !touching {
		return nil
	}
	if req.Type == "ota.push" {
		for _, sel := range req.Boards {
			if w, blocked := s.seatWindowBlocked(s.seatTargetMac6(sel)); blocked {
				return seatWindowBusyRPC(sel, w)
			}
		}
		return nil
	}
	if w, blocked := s.seatWindowBlocked(s.seatTargetMac6(req.Board)); blocked {
		if req.Type == "stream_relay" {
			// the relay's ONE passage: the request carries the blocking
			// window's relay_token. Every other board-touching request
			// keeps the hint-less busy below exactly as before.
			if s.relayTokenAdmits(req, w) {
				return nil
			}
			return seatWindowBusyRelayRPC(req.Board, w)
		}
		return seatWindowBusyRPC(req.Board, w)
	}
	return nil
}

// seatTargetMac6 resolves a request's board selector to the mac6 the
// window store keys on: the registry's answer when it knows the
// selector, an exact 6-hex id folded to lower when it does not (the
// offline post-mortem shape board_logs already uses), "" otherwise
// (only the fleet window can cover an unknown id).
func (s *Server) seatTargetMac6(selector string) string {
	if b, rerr := s.resolve(selector); rerr == nil {
		return b.MAC6
	}
	if m, ok := normalizeBoardMac6(selector); ok {
		return m
	}
	return ""
}

// seatWindowBusyRPC shapes the gate's refusal: class busy, the message
// naming the target, the window's scope, expires_at and reason so the
// agent reading the reply knows whose window it is and when it lifts.
func seatWindowBusyRPC(target string, w SeatWindow) *RPCError {
	msg := fmt.Sprintf("board %q is blocked by an active maintenance window (scope %s", target, w.Scope)
	if w.Board != "" {
		msg += fmt.Sprintf(", board %s", w.Board)
	}
	msg += fmt.Sprintf(", expires_at %s", w.ExpiresAt.UTC().Format(time.RFC3339))
	if w.Reason != "" {
		msg += fmt.Sprintf(", reason %q", w.Reason)
	}
	if w.Scope == seatWindowScopeAll {
		msg += ") — ask the host operator to run 'xuansi window close --all' or wait for the TTL"
	} else {
		msg += fmt.Sprintf(") — ask the host operator to run 'xuansi window close %s' or wait for the TTL", w.Board)
	}
	return &RPCError{Class: "busy", Msg: msg}
}

// hintRelayTokenBusy coaches the window's ONE stream_relay exception:
// the relay token. It names the env form the bundled tools read and
// the two ways to obtain the token; the memory-only caveat (a restart
// loses it) rides the same line.
const hintRelayTokenBusy = "stream_relay may pass with the window's relay_token — obtain it from `xuansi window open --json` (or `xuansi window renew --json`) and send it as the request's relay_token, or set XUANSI_RELAY_TOKEN for the bundled tools; the token is memory-only, so after a daemon restart renew re-mints it"

// seatWindowBusyRelayRPC shapes the gate's relay refusal: the busy
// refusal's own shape plus the token coaching (relay.go's handler-side
// re-check uses it too — the one shaper, never re-typed).
func seatWindowBusyRelayRPC(target string, w SeatWindow) *RPCError {
	e := seatWindowBusyRPC(target, w)
	e.Hint = hintRelayTokenBusy
	return e
}

// relayTokenAdmits is the window's ONE exception: the request carries
// the token the CURRENT blocking window minted. The compare is
// constant-time (the token is coordination state, but treated like a
// secret on the compare all the same); the minted-for window must
// equal the blocking one — a token from any other window (another
// board's, the fleet's, a pre-renew mint) does not admit.
func (s *Server) relayTokenAdmits(req *Request, w SeatWindow) bool {
	if req.RelayToken == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.relayTokenAdmitsLocked(req, w)
}

// relayTokenAdmitsLocked is relayTokenAdmits for callers already
// holding s.mu: the gate runs unlocked, while the relay handler's
// registration re-check runs inside the critical section that makes
// check-and-register atomic against relayYield's snapshot.
func (s *Server) relayTokenAdmitsLocked(req *Request, w SeatWindow) bool {
	if req.RelayToken == "" {
		return false
	}
	tok, win := s.relayToken, s.relayTokenWin
	if tok == "" || win != w {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(req.RelayToken)) == 1
}

// mintRelayToken mints the active window's relay token: 16 fresh
// random bytes, hex. ONE token for the single active window,
// memory-only (Server.relayToken — never a log line, never
// window_status or the persisted window file; a restart loses it by
// design). Every window_open mints fresh — a renew replaces; the
// window it belongs to is recorded so a different window's token never
// admits.
func (s *Server) mintRelayToken(w SeatWindow) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("relay token mint: %w", err)
	}
	tok := hex.EncodeToString(b[:])
	s.mu.Lock()
	s.relayToken, s.relayTokenWin = tok, w
	s.mu.Unlock()
	return tok, nil
}

// clearRelayToken forgets the token (its window ended — see
// relayTokenWindowEnded; an expired window's token goes inert on its
// own: nothing is blocked, and the next open mints fresh).
func (s *Server) clearRelayToken() {
	s.mu.Lock()
	s.relayToken, s.relayTokenWin = "", SeatWindow{}
	s.mu.Unlock()
}

// relayTokenWindowEnded reports whether the windows a window_close
// just ended include the one whose token is live.
func (s *Server) relayTokenWindowEnded(boards []string, closedAll bool) bool {
	s.mu.Lock()
	win := s.relayTokenWin
	s.mu.Unlock()
	if win.Scope == seatWindowScopeAll {
		return closedAll
	}
	for _, m := range boards {
		if m == win.Board {
			return true
		}
	}
	return false
}

// seatWindowBusyOf reports whether err is (or wraps) a seat-window
// busy refusal — the RPC taxonomy's class "busy". The dial seams
// (warmController, dialNoReset) return seatWindowBusyRPC verbatim when
// the window's re-check fires under connectMu; callers that must not
// grind against the window (resight's retry loop) test with this
// instead of matching message text.
func seatWindowBusyOf(err error) bool {
	var rpc *RPCError
	return errors.As(err, &rpc) && rpc.Class == "busy"
}

// seatWindowMap renders one window for the status faces (window_status,
// board_status, list_boards, daemon_info): scope, the board for a
// per-board window, opened_at/expires_at as RFC3339 UTC, the remaining
// seconds clamped at zero, and the reason when set.
func seatWindowMap(w SeatWindow, now time.Time) map[string]any {
	m := map[string]any{
		"scope":      w.Scope,
		"opened_at":  w.OpenedAt.UTC().Format(time.RFC3339),
		"expires_at": w.ExpiresAt.UTC().Format(time.RFC3339),
	}
	rem := w.ExpiresAt.Sub(now)
	if rem < 0 {
		rem = 0
	}
	m["remaining_s"] = int64(rem / time.Second)
	if w.Board != "" {
		m["board"] = w.Board
	}
	if w.Reason != "" {
		m["reason"] = w.Reason
	}
	return m
}

// seatWindowsMap renders the active-window snapshot (the fleet window
// plus the per-board map); the seat_windows column omits keys that are
// empty, and the whole column omits itself when nothing is active.
func seatWindowsMap(snap SeatWindowSnapshot, now time.Time) map[string]any {
	m := map[string]any{}
	if snap.All != nil {
		m["all"] = seatWindowMap(*snap.All, now)
	}
	if len(snap.Boards) > 0 {
		boards := make(map[string]any, len(snap.Boards))
		for mac, w := range snap.Boards {
			boards[mac] = seatWindowMap(w, now)
		}
		m["boards"] = boards
	}
	return m
}

// hWindowOpen serves window_open: validate the target (exactly one of
// board or all; the board resolves through the registry or is an exact
// 6-hex mac6 — offline boards are windowable), validate the TTL, then
// the lease check — held boards refuse class held with ZERO side
// effects unless force, which drops the leases without the
// session.reset teardown and clears their route pins. The window is
// opened and persisted FIRST (no concurrent request can redial while
// the warm controllers yield — the gate is already armed), then every
// targeted board's warm controller closes under its connectMu
// (seatWindowYield). The reply carries the window, the mac6s whose
// links yielded, and the force-dropped lease boards.
func (s *Server) hWindowOpen(req *Request) (any, error) {
	if req.All == (req.Board != "") {
		return nil, &RPCError{Class: "api",
			Msg: "window_open: exactly one of board or all is required (all = the fleet window)"}
	}
	mac6 := ""
	if req.Board != "" {
		if b, rerr := s.resolve(req.Board); rerr == nil {
			mac6 = b.MAC6
		} else if m, ok := normalizeBoardMac6(req.Board); ok {
			mac6 = m
		} else {
			return nil, &RPCError{Class: "api",
				Msg: fmt.Sprintf("window_open: board %q is not a known board or an exact mac6 (6 hex chars) — an offline board is windowable by id", req.Board)}
		}
	}
	ttl := time.Duration(req.TTLMS) * time.Millisecond
	if req.TTLMS < 0 || req.TTLMS > MaxSeatWindowTTL.Milliseconds() {
		return nil, &RPCError{Class: "api",
			Msg: fmt.Sprintf("window_open: ttl_ms %d is negative or beyond the %dms cap", req.TTLMS, MaxSeatWindowTTL.Milliseconds())}
	}

	// the lease check: every held board on the target (the one board,
	// or every lease for a fleet window). The read-only snapshot is
	// deliberate: Snapshot would run the lazy expiry, firing a due
	// grace lease's board-side session.reset in the same breath the
	// window is being armed to hand that board to an external tool —
	// an already-expired grace entry stays out of this list instead
	// (the reaper owns its claim, and its teardown is window-guarded).
	held := []lease.LeaseState{}
	if mac6 != "" {
		for _, ls := range s.leases.SnapshotNoTeardown() {
			if ls.Board == mac6 {
				held = append(held, ls)
			}
		}
	} else {
		held = s.leases.SnapshotNoTeardown()
	}
	if len(held) > 0 && !req.Force {
		parts := make([]string, 0, len(held))
		for _, ls := range held {
			p := fmt.Sprintf("%s=%s", ls.Board, ls.Holder)
			if !ls.GraceDeadline.IsZero() {
				p += fmt.Sprintf(" (grace until %s)", ls.GraceDeadline.UTC().Format(time.RFC3339))
			}
			parts = append(parts, p)
		}
		e := &RPCError{Class: "held",
			Msg: fmt.Sprintf("window_open: leased board(s): %s — re-issue with force to drop the lease(s) without teardown and take the window", strings.Join(parts, ", "))}
		if len(held) == 1 {
			ls := held[0]
			e.Holder = ls.Holder
			e.Since = ls.Since.UTC().Format(time.RFC3339)
			if !ls.GraceDeadline.IsZero() {
				e.GraceExpiry = ls.GraceDeadline.UTC().Format(time.RFC3339)
			}
		}
		return nil, e
	}
	dropped := []string{}
	for _, ls := range held {
		ok, err := s.leases.DropWithoutTeardown(ls.Board)
		if err != nil {
			// a board mid-teardown: refuse cleanly, the window stays
			// closed (boards dropped before this one are simply free —
			// a drop without teardown leaves nothing behind to undo).
			return nil, &RPCError{Class: "busy",
				Msg: fmt.Sprintf("window_open: board %s: %v", ls.Board, err)}
		}
		if !ok {
			continue
		}
		dropped = append(dropped, ls.Board)
		// the route pin dies with the lease (release's pattern): a
		// later unleased crossing redials the default route.
		if db, okb := s.lookupSupervisorBoard(ls.Board); okb {
			s.mu.Lock()
			db.routePin = ""
			s.mu.Unlock()
		}
		s.logf("server: seat window: board %s lease (%s) dropped without teardown", ls.Board, ls.Holder)
	}

	// open and persist FIRST: from here on the gate arms every
	// board-touching request, so the yield below cannot race a redial.
	w, err := s.seatWindows.Open(mac6, req.All, ttl, req.Reason, req.RenewOnly)
	if err != nil {
		if errors.Is(err, ErrInvalidSeatWindow) || errors.Is(err, ErrSeatWindowNotOpen) {
			return nil, &RPCError{Class: "api", Msg: err.Error()}
		}
		// a persist failure with the window applied in memory (the
		// store's fail-closed policy): the gate is armed in THIS
		// daemon, so the warm controllers yield just the same — the
		// external tool must not sit blocked behind an open controller
		// slot — and the reply says the disk state is stale.
		s.seatWindowYield(mac6)
		return nil, &RPCError{Class: "server",
			Msg: fmt.Sprintf("window_open: %v (the window is active in this daemon; the on-disk state is stale)", err)}
	}
	yielded := s.seatWindowYield(mac6)
	// the window hands the board to an external tool: the daemon's own
	// relays over it end too (their boards count in yielded).
	yielded = s.relayYield(mac6, yielded)
	token, terr := s.mintRelayToken(w)
	if terr != nil {
		return nil, &RPCError{Class: "server",
			Msg: fmt.Sprintf("window_open: %v (the window is active; re-issue window_open to mint the relay token)", terr)}
	}
	return map[string]any{"window": seatWindowMap(w, time.Now()), "yielded": yielded, "dropped_leases": dropped, "relay_token": token}, nil
}

// seatWindowYield closes every targeted board's warm controller under
// its connectMu (the same ordering Close() itself uses), so an
// in-flight connect finishes first and the controller it installs is
// the one reclaimed here; a TCP close yields the board's controller
// slot by itself, a USB link sends the voluntary observer hello first
// (Supervisor.Close's own yield). Returns the mac6s whose links were
// warm (and thus yielded), sorted. Callers run it only AFTER the
// window armed — including the in-memory arming on a persist failure:
// the gate then blocks every board-touching request, so the yield
// cannot race a redial.
func (s *Server) seatWindowYield(mac6 string) []string {
	type yieldTarget struct {
		mac6 string
		db   *daemonBoard
	}
	targets := []yieldTarget{}
	if mac6 != "" {
		if db, ok := s.lookupSupervisorBoard(mac6); ok {
			targets = append(targets, yieldTarget{mac6, db})
		}
	} else {
		s.mu.Lock()
		for m, db := range s.sups {
			targets = append(targets, yieldTarget{m, db})
		}
		s.mu.Unlock()
	}
	yielded := []string{}
	for _, tgt := range targets {
		tgt.db.connectMu.Lock()
		warm := tgt.db.sup.Client() != nil
		tgt.db.sup.Close()
		// A deliberate yield under the window, not a death: clear the
		// supervision loop's up-memory (inside connectMu — the
		// loop's nil read that follows re-baselines silently instead
		// of emitting a false board.link down for the window's close).
		s.mu.Lock()
		tgt.db.supLinkUp = false
		s.mu.Unlock()
		tgt.db.connectMu.Unlock()
		if warm {
			yielded = append(yielded, tgt.mac6)
			s.logf("server: seat window: board %s warm controller yielded (the link closes; the board keeps running)", tgt.mac6)
		}
	}
	sort.Strings(yielded)
	return yielded
}

// hWindowClose serves window_close: validate the target (exactly one of
// board or all, same resolution as window_open — a live selector or an
// exact mac6), then end the window(s). close{board} ends that board's
// window; close{all} sweeps the fleet window AND every per-board
// window. The reply carries what ended.
func (s *Server) hWindowClose(req *Request) (any, error) {
	if req.All == (req.Board != "") {
		return nil, &RPCError{Class: "api",
			Msg: "window_close: exactly one of board or all is required"}
	}
	mac6 := ""
	if req.Board != "" {
		if b, rerr := s.resolve(req.Board); rerr == nil {
			mac6 = b.MAC6
		} else if m, ok := normalizeBoardMac6(req.Board); ok {
			mac6 = m
		} else {
			return nil, &RPCError{Class: "api",
				Msg: fmt.Sprintf("window_close: board %q is not a known board or an exact mac6 (6 hex chars)", req.Board)}
		}
	}
	closed, boards, closedAll, err := s.seatWindows.Close(mac6, req.All)
	if err != nil {
		if errors.Is(err, ErrInvalidSeatWindow) {
			return nil, &RPCError{Class: "api", Msg: err.Error()}
		}
		// a persist failure with the close applied in memory: honest
		// text, same shape as window_open's. The windows DID end —
		// memory is the state the sweep reads — so the re-arm runs
		// before this reply.
		s.windowExitRearm(boards, closedAll)
		return nil, &RPCError{Class: "server",
			Msg: fmt.Sprintf("window_close: %v (the window is closed in this daemon; the on-disk state is stale)", err)}
	}
	s.windowExitRearm(boards, closedAll)
	// the relay token dies with its window (a later open mints fresh).
	if s.relayTokenWindowEnded(boards, closedAll) {
		s.clearRelayToken()
	}
	if boards == nil {
		boards = []string{}
	}
	return map[string]any{"closed": closed, "boards": boards, "all": closedAll}, nil
}

// windowExitRearm is window_close's bookkeeping hand-back: the boards
// whose windows ended, plus — when the fleet window ended — every
// USB-sighted board (the fleet window covered them all; the daemon
// never tracked that set) get their reconcile memo and failure ledger
// dropped: an external tool held the seat, so the daemon's knowledge
// of those boards' PSK slots is past evidence, and the next sweep's
// crossing re-reads the board's real slots. Idempotent (a drop of
// nothing is silent — NoteWindowExit's own rule) and orthogonal to
// the mismatch guard (NoteMismatchDial's once-per-key bound is never
// cleared here).
func (s *Server) windowExitRearm(boards []string, closedAll bool) {
	if s.prov == nil {
		return
	}
	for _, mac := range boards {
		s.prov.NoteWindowExit(mac)
	}
	if closedAll {
		for _, b := range s.reg.Snapshot() {
			if hasSource(b, discover.SourceUSB) {
				s.prov.NoteWindowExit(b.MAC6)
			}
		}
	}
}

// hWindowStatus serves window_status: the full active-window state —
// the count plus the fleet window and the per-board map, each present
// exactly while non-empty — plus the live leases (leases, always
// present on this leg).
func (s *Server) hWindowStatus() (any, error) {
	snap := s.seatWindows.Snapshot()
	now := time.Now()
	active := len(snap.Boards)
	if snap.All != nil {
		active++
	}
	reply := map[string]any{"active": active}
	for k, v := range seatWindowsMap(snap, now) {
		reply[k] = v
	}
	// leases: the same no-teardown snapshot hWindowOpen's held check
	// reads — zero board contact, and a due grace lease stays
	// invisible (the reaper owns it) — each entry the leaseSummaryOf
	// shape list_boards' lease column renders. This leg ALWAYS carries
	// the key ({} when nothing is held); the offline CLI leg omits it.
	leases := map[string]any{}
	for _, ls := range s.leases.SnapshotNoTeardown() {
		leases[ls.Board] = leaseSummaryOf(ls)
	}
	reply["leases"] = leases
	return reply, nil
}
