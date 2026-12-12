package server

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// swNow is the fixed epoch the store tests start from.
var swNow = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

// swClock builds an injectable clock plus its advance knob: both closures
// share one variable, so a test moves time by calling advance.
func swClock() (clock func() time.Time, advance func(time.Duration)) {
	now := swNow
	return func() time.Time { return now }, func(d time.Duration) { now = now.Add(d) }
}

// TestSeatWindowStoreOpenPersistAndReload: a per-board open lands in the
// file (0600, no temp litter), survives a reload into a fresh store, and
// answers ActiveFor for its mac6; Snapshot hands out a deep copy.
func TestSeatWindowStoreOpenPersistAndReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "seat-window.json")
	clock, _ := swClock()
	s, err := NewSeatWindowStore(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	w, err := s.Open("d75884", false, 10*time.Minute, "fixture swap", false)
	if err != nil {
		t.Fatal(err)
	}
	if w.Scope != seatWindowScopeBoard || w.Board != "d75884" || w.Reason != "fixture swap" {
		t.Fatalf("window = %+v", w)
	}
	if !w.OpenedAt.Equal(swNow) || !w.ExpiresAt.Equal(swNow.Add(10*time.Minute)) {
		t.Fatalf("window times = %+v", w)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("persisted file: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %v, want 0600", fi.Mode().Perm())
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() != "seat-window.json" {
			t.Fatalf("temp litter left behind: %s", e.Name())
		}
	}
	// reload: a fresh store on the same path sees the window
	clock2, _ := swClock()
	s2, err := NewSeatWindowStore(path, clock2)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s2.ActiveFor("d75884"); !ok || got.Board != "d75884" || got.Reason != "fixture swap" {
		t.Fatalf("reloaded ActiveFor = (%+v, %v)", got, ok)
	}
	if n := s2.ActiveCount(); n != 1 {
		t.Fatalf("ActiveCount = %d, want 1", n)
	}
	// Snapshot is a copy: mutating it must not touch the store
	snap := s2.Snapshot()
	delete(snap.Boards, "d75884")
	if _, ok := s2.ActiveFor("d75884"); !ok {
		t.Fatal("Snapshot leaked its map into the store")
	}
}

// TestSeatWindowStoreAllCoversAnyBoard: the fleet window covers boards
// with no window of their own; a board's own window takes precedence for
// ActiveFor (it carries the board's specific deadline); closing the
// board window reveals the fleet window again.
func TestSeatWindowStoreAllCoversAnyBoard(t *testing.T) {
	clock, _ := swClock()
	s, err := NewSeatWindowStore("", clock) // in-memory: semantics, not disk
	if err != nil {
		t.Fatal(err)
	}
	wAll, err := s.Open("", true, time.Hour, "lab maintenance", false)
	if err != nil {
		t.Fatal(err)
	}
	if wAll.Scope != seatWindowScopeAll || wAll.Board != "" {
		t.Fatalf("fleet window = %+v", wAll)
	}
	if got, ok := s.ActiveFor("97c1ac"); !ok || got.Scope != seatWindowScopeAll {
		t.Fatalf("fleet window must cover 97c1ac: (%+v, %v)", got, ok)
	}
	// a specific window outranks the fleet window for its board
	if _, err := s.Open("d75884", false, 5*time.Minute, "jtag", false); err != nil {
		t.Fatal(err)
	}
	if got, ok := s.ActiveFor("d75884"); !ok || got.Scope != seatWindowScopeBoard || got.Board != "d75884" {
		t.Fatalf("board window must outrank the fleet window: (%+v, %v)", got, ok)
	}
	if n := s.ActiveCount(); n != 2 {
		t.Fatalf("ActiveCount = %d, want 2 (fleet + one board)", n)
	}
	// closing the board window reveals the fleet window underneath
	closed, boards, closedAll, err := s.Close("d75884", false)
	if err != nil || !closed || closedAll || len(boards) != 1 || boards[0] != "d75884" {
		t.Fatalf("Close(d75884) = (%v, %v, %v, %v)", closed, boards, closedAll, err)
	}
	if got, ok := s.ActiveFor("d75884"); !ok || got.Scope != seatWindowScopeAll {
		t.Fatalf("fleet window must be back in charge: (%+v, %v)", got, ok)
	}
	if n := s.ActiveCount(); n != 1 {
		t.Fatalf("ActiveCount = %d, want 1 (fleet only)", n)
	}
}

// TestSeatWindowStoreTTLBounds: negative and over-cap TTLs are refused
// (board and fleet alike); ttl 0 takes the 30m default; exactly the 4h
// cap is allowed.
func TestSeatWindowStoreTTLBounds(t *testing.T) {
	clock, _ := swClock()
	s, _ := NewSeatWindowStore("", clock)
	if _, err := s.Open("d75884", false, -time.Second, "", false); !errors.Is(err, ErrInvalidSeatWindow) {
		t.Fatalf("negative ttl = %v, want ErrInvalidSeatWindow", err)
	}
	if _, err := s.Open("d75884", false, MaxSeatWindowTTL+time.Millisecond, "", false); !errors.Is(err, ErrInvalidSeatWindow) {
		t.Fatalf("over-cap ttl = %v, want ErrInvalidSeatWindow", err)
	}
	if _, err := s.Open("", true, -1, "", false); !errors.Is(err, ErrInvalidSeatWindow) {
		t.Fatalf("negative fleet ttl = %v, want ErrInvalidSeatWindow", err)
	}
	w, err := s.Open("d75884", false, 0, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.ExpiresAt.Sub(w.OpenedAt); got != DefaultSeatWindowTTL {
		t.Fatalf("ttl 0 = %v, want the %v default", got, DefaultSeatWindowTTL)
	}
	if _, err := s.Open("97c1ac", false, MaxSeatWindowTTL, "", false); err != nil {
		t.Fatalf("ttl at the cap must be allowed: %v", err)
	}
}

// TestSeatWindowStoreRenewSemantics: renewOnly refuses to open a closed
// (or expired) window; a renew preserves OpenedAt, moves the deadline to
// now+ttl, and replaces the reason only when a new one is given; a plain
// Open on an already-open window is a renew too.
func TestSeatWindowStoreRenewSemantics(t *testing.T) {
	clock, advance := swClock()
	s, _ := NewSeatWindowStore("", clock)
	if _, err := s.Open("d75884", false, 0, "", true); !errors.Is(err, ErrSeatWindowNotOpen) {
		t.Fatalf("renew-only on closed window = %v, want ErrSeatWindowNotOpen", err)
	}
	if _, err := s.Open("", true, 0, "", true); !errors.Is(err, ErrSeatWindowNotOpen) {
		t.Fatalf("renew-only on closed fleet window = %v, want ErrSeatWindowNotOpen", err)
	}
	w, err := s.Open("d75884", false, 10*time.Minute, "first", false)
	if err != nil {
		t.Fatal(err)
	}
	advance(4 * time.Minute)
	w2, err := s.Open("d75884", false, 20*time.Minute, "", true) // renew, no new reason
	if err != nil {
		t.Fatal(err)
	}
	if !w2.OpenedAt.Equal(w.OpenedAt) {
		t.Fatalf("renew moved OpenedAt: %v -> %v", w.OpenedAt, w2.OpenedAt)
	}
	if want := swNow.Add(4 * time.Minute).Add(20 * time.Minute); !w2.ExpiresAt.Equal(want) {
		t.Fatalf("renew deadline = %v, want %v", w2.ExpiresAt, want)
	}
	if w2.Reason != "first" {
		t.Fatalf("renew with empty reason must keep the old reason: %q", w2.Reason)
	}
	advance(time.Minute)
	w3, err := s.Open("d75884", false, time.Hour, "second", false) // plain open on an open window = renew
	if err != nil {
		t.Fatal(err)
	}
	if w3.Reason != "second" || !w3.OpenedAt.Equal(w.OpenedAt) {
		t.Fatalf("plain-open-on-open must renew: %+v", w3)
	}
	// renewOnly also renews the fleet window while it is open
	if _, err := s.Open("", true, 0, "", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open("", true, time.Hour, "", true); err != nil {
		t.Fatalf("renew-only on open fleet window = %v, want nil", err)
	}
	// expiry makes renewOnly refuse again (the window aged out)
	advance(2 * time.Hour)
	if _, err := s.Open("d75884", false, 0, "", true); !errors.Is(err, ErrSeatWindowNotOpen) {
		t.Fatalf("renew-only on expired window = %v, want ErrSeatWindowNotOpen", err)
	}
}

// TestSeatWindowStoreExpiryPrunesAndPersists: past the deadline the lazy
// prune drops the window from memory AND rewrites the file (no stale
// entries on disk); the boundary is inclusive (expiry at/after the
// deadline).
func TestSeatWindowStoreExpiryPrunesAndPersists(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "seat-window.json")
	clock, advance := swClock()
	s, err := NewSeatWindowStore(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open("d75884", false, 10*time.Minute, "", false); err != nil {
		t.Fatal(err)
	}
	advance(10 * time.Minute) // exactly at the deadline: due
	if _, ok := s.ActiveFor("d75884"); ok {
		t.Fatal("window must be expired at its deadline")
	}
	if n := s.ActiveCount(); n != 0 {
		t.Fatalf("ActiveCount = %d, want 0", n)
	}
	snap := s.Snapshot()
	if snap.All != nil || len(snap.Boards) != 0 {
		t.Fatalf("snapshot = %+v, want empty", snap)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f seatWindowFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if f.All != nil || len(f.Boards) != 0 {
		t.Fatalf("persisted file still carries the window: %s", b)
	}
}

// TestSeatWindowStoreExpiredOnDiskPrunesOnFirstUse: a file written by an
// earlier process whose windows have since aged out is pruned by the
// first read of a fresh store, and the prune rewrites the file.
func TestSeatWindowStoreExpiredOnDiskPrunesOnFirstUse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "seat-window.json")
	oldClock, _ := swClock()
	old, err := NewSeatWindowStore(path, oldClock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Open("d75884", false, 10*time.Minute, "", false); err != nil {
		t.Fatal(err)
	}
	newClock := func() time.Time { return swNow.Add(11 * time.Minute) }
	s, err := NewSeatWindowStore(path, newClock)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.ActiveFor("d75884"); ok {
		t.Fatal("expired-on-disk window must not be active after reload")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f seatWindowFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if f.All != nil || len(f.Boards) != 0 {
		t.Fatalf("prune did not rewrite the file: %s", b)
	}
}

// TestSeatWindowStoreCloseIdempotent: closing a closed target is a clean
// no-op; close-all sweeps the fleet window AND every per-board window,
// reporting exactly what it swept.
func TestSeatWindowStoreCloseIdempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "seat-window.json")
	clock, _ := swClock()
	s, err := NewSeatWindowStore(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	// close on nothing: no-op
	closed, boards, closedAll, err := s.Close("d75884", false)
	if err != nil || closed || closedAll || len(boards) != 0 {
		t.Fatalf("close on nothing = (%v, %v, %v, %v), want all zero", closed, boards, closedAll, err)
	}
	closed, boards, closedAll, err = s.Close("", true)
	if err != nil || closed || closedAll || len(boards) != 0 {
		t.Fatalf("close-all on nothing = (%v, %v, %v, %v), want all zero", closed, boards, closedAll, err)
	}
	if _, err := s.Open("d75884", false, 0, "", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open("97c1ac", false, 0, "", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open("", true, 0, "", false); err != nil {
		t.Fatal(err)
	}
	closed, boards, closedAll, err = s.Close("d75884", false)
	if err != nil || !closed || closedAll || len(boards) != 1 || boards[0] != "d75884" {
		t.Fatalf("Close(d75884) = (%v, %v, %v, %v)", closed, boards, closedAll, err)
	}
	closed, boards, closedAll, err = s.Close("", true)
	if err != nil || !closed || !closedAll || len(boards) != 1 || boards[0] != "97c1ac" {
		t.Fatalf("Close(all) = (%v, %v, %v, %v), want the fleet window and 97c1ac swept", closed, boards, closedAll, err)
	}
	if n := s.ActiveCount(); n != 0 {
		t.Fatalf("ActiveCount = %d, want 0", n)
	}
	// idempotent second call
	closed, boards, closedAll, err = s.Close("", true)
	if err != nil || closed || closedAll || len(boards) != 0 {
		t.Fatalf("second close-all = (%v, %v, %v, %v), want all zero", closed, boards, closedAll, err)
	}
}

// TestSeatWindowStoreInvalidTargetRefused: malformed board ids, the
// all+board conflict, and an empty target are refused with
// ErrInvalidSeatWindow — for Open and Close alike; upper-case hex is
// accepted and folded (in Open and in ActiveFor).
func TestSeatWindowStoreInvalidTargetRefused(t *testing.T) {
	clock, _ := swClock()
	s, _ := NewSeatWindowStore("", clock)
	for _, board := range []string{"", "zzzzzz", "d7588", "d758844", "d75 84", "d75884 "} {
		if _, err := s.Open(board, false, 0, "", false); !errors.Is(err, ErrInvalidSeatWindow) {
			t.Fatalf("Open(%q) = %v, want ErrInvalidSeatWindow", board, err)
		}
		if _, _, _, err := s.Close(board, false); !errors.Is(err, ErrInvalidSeatWindow) {
			t.Fatalf("Close(%q) = %v, want ErrInvalidSeatWindow", board, err)
		}
	}
	if _, err := s.Open("d75884", true, 0, "", false); !errors.Is(err, ErrInvalidSeatWindow) {
		t.Fatalf("all+board = %v, want ErrInvalidSeatWindow", err)
	}
	if _, _, _, err := s.Close("d75884", true); !errors.Is(err, ErrInvalidSeatWindow) {
		t.Fatalf("close all+board = %v, want ErrInvalidSeatWindow", err)
	}
	// upper-case hex folds to the canonical lower-case id
	if _, err := s.Open("D75884", false, 0, "", false); err != nil {
		t.Fatalf("upper-case mac6 must be accepted: %v", err)
	}
	if got, ok := s.ActiveFor("d75884"); !ok || got.Board != "d75884" {
		t.Fatalf("folded window = (%+v, %v)", got, ok)
	}
	if _, ok := s.ActiveFor("D75884"); !ok {
		t.Fatal("ActiveFor must fold the query id too")
	}
}

// TestSeatWindowStoreCorruptFileTolerated: garbage, truncated JSON, a
// wrong-typed field, and a future schema all load as an empty store with
// nil error — and the next open overwrites the file cleanly.
func TestSeatWindowStoreCorruptFileTolerated(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"garbage", "not json at all"},
		{"truncated", `{"schema":1,"boards":{"d7588`},
		{"wrong-type", `{"schema":1,"boards":{"d75884":42}}`},
		{"future-schema", `{"schema":2,"boards":{"d75884":{"scope":"board","board":"d75884","opened_at":"2026-12-12T12:00:00Z","expires_at":"2027-01-01T00:00:00Z"}}}`},
	}
	for _, tc := range cases {
		dir := t.TempDir()
		path := filepath.Join(dir, "seat-window.json")
		if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		clock, _ := swClock()
		s, err := NewSeatWindowStore(path, clock)
		if err != nil {
			t.Fatalf("%s: load = %v, want nil", tc.name, err)
		}
		if _, ok := s.ActiveFor("d75884"); ok {
			t.Fatalf("%s: corrupt file resurrected a window", tc.name)
		}
		// recovery: the next open persists cleanly over the corruption
		if _, err := s.Open("d75884", false, 5*time.Minute, "", false); err != nil {
			t.Fatalf("%s: open after corruption = %v", tc.name, err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var f seatWindowFile
		if err := json.Unmarshal(b, &f); err != nil {
			t.Fatalf("%s: file after open is still corrupt: %v", tc.name, err)
		}
		if f.Schema != 1 || f.All != nil || len(f.Boards) != 1 {
			t.Fatalf("%s: file after open = %s", tc.name, b)
		}
	}
}

// TestSeatWindowStoreInMemory: an empty path never touches the disk.
func TestSeatWindowStoreInMemory(t *testing.T) {
	clock, _ := swClock()
	s, err := NewSeatWindowStore("", clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open("d75884", false, 0, "mem", false); err != nil {
		t.Fatal(err)
	}
	if got, ok := s.ActiveFor("d75884"); !ok || got.Reason != "mem" {
		t.Fatalf("in-memory window = (%+v, %v)", got, ok)
	}
	if _, _, _, err := s.Close("d75884", false); err != nil {
		t.Fatal(err)
	}
}

// TestSeatWindowStoreActiveForNonMac6FleetInvariant: ActiveFor's fleet
// invariant — an id that is not a mac6 (the shape callers hand it when
// a selector resolved to nothing) is covered by the fleet window and
// by nothing else: false with only per-board windows active, the
// fleet window once it opens.
func TestSeatWindowStoreActiveForNonMac6FleetInvariant(t *testing.T) {
	clock, _ := swClock()
	s, _ := NewSeatWindowStore("", clock)
	if _, ok := s.ActiveFor("not-a-mac6"); ok {
		t.Fatal("ActiveFor with nothing active must answer false")
	}
	if _, err := s.Open("d75884", false, time.Hour, "", false); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.ActiveFor("not-a-mac6"); ok {
		t.Fatal("a non-mac6 id must not be covered by a per-board window")
	}
	if _, err := s.Open("", true, time.Hour, "lab", false); err != nil {
		t.Fatal(err)
	}
	w, ok := s.ActiveFor("not-a-mac6")
	if !ok || w.Scope != seatWindowScopeAll || w.Reason != "lab" {
		t.Fatalf("the fleet window must cover a non-mac6 id: (%+v, %v)", w, ok)
	}
}

// TestSeatWindowStoreOpenPersistFailureFailsClosed: a persist failure
// (the state directory is read-only) still applies the window in
// memory — Open returns the window TOGETHER with the persist error,
// ActiveFor answers active, the disk stays empty, and a fresh store on
// the same path sees nothing (the in-memory gate is the only one that
// armed — fail closed, never fail open).
func TestSeatWindowStoreOpenPersistFailureFailsClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the read-only directory trick is POSIX-only")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	ro := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(ro, "seat-window.json")
	clock, _ := swClock()
	s, err := NewSeatWindowStore(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	w, err := s.Open("d75884", false, 10*time.Minute, "fixture swap", false)
	if err == nil {
		t.Fatal("open over a read-only state directory must surface the persist error")
	}
	if w.Board != "d75884" || w.Scope != seatWindowScopeBoard || w.Reason != "fixture swap" {
		t.Fatalf("the window must be applied in memory despite the persist error: %+v", w)
	}
	if got, ok := s.ActiveFor("d75884"); !ok || got.Board != "d75884" {
		t.Fatalf("the in-memory gate must be armed (fail-closed): (%+v, %v)", got, ok)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the disk state must stay absent: %v", err)
	}
	// nothing landed on disk: a fresh store arms nothing
	s2, err := NewSeatWindowStore(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.ActiveFor("d75884"); ok {
		t.Fatal("a fresh store resurrected a window that never reached the disk")
	}
}

// TestSeatWindowDefaultPath: the default file is
// <state dir>/seat-window.json.
func TestSeatWindowDefaultPath(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("path shape is OS-keyed; pinned on linux")
	}
	t.Setenv("XDG_STATE_HOME", "/tmp/opencode/swtest")
	if got, want := DefaultSeatWindowPath(), "/tmp/opencode/swtest/xuansi/seat-window.json"; got != want {
		t.Fatalf("DefaultSeatWindowPath = %q, want %q", got, want)
	}
}
