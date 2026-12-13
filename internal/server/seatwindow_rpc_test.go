// seatwindow_rpc_test.go — the seat window's RPC face and request gate:
// window_open/window_close/window_status handlers, the process() gate
// that refuses every board-touching request inside an active window
// with zero board contact, and the read-only faces (board_status /
// board_logs / list_boards / daemon_info) carrying the window's
// visibility columns.
package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xuansi/internal/discover"
	"xuansi/internal/replclient"
	"xuansi/internal/testutil"
)

// seatB1/seatB2: the two-board fixture (same fake-controller shape as
// the rest of the suite).
const (
	seatB1 = "d75884"
	seatB2 = "97c1ac"
)

// newSeatEnv is the shared two-board env for the seat-window tests.
func newSeatEnv(t *testing.T) *env {
	t.Helper()
	return newEnv(t, nil,
		mkBoard(seatB1, "b1.local"),
		mkBoard(seatB2, "b2.local"))
}

// The startup audit's per-board leg lands exactly this op footprint on
// a healthy fake (hello on the dial, Resync's script.list +
// events.subscribe + diag.pins + wifi.status, the tap's re-hello) and
// one TCP dial; DiagPins' quiet window paces the leg at ~250ms per
// board, so a test that measures op-count deltas must first see the
// FULL footprint on every board — the audit is a board touch the
// op-delta gates do not exempt (short-circuiting the background
// loops is separate work).
const seatAuditOps = 6

// waitSeatSettled waits until the startup audit has finished every
// board's leg (the full op footprint above per board) and traffic has
// gone quiet: the gate tests assert op-count DELTAS of exactly zero
// and must not race the audit's paced sweep.
func waitSeatSettled(t *testing.T, e *env, macs ...string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		done := true
		for _, m := range macs {
			if e.dialedTCP(m) < 1 || opCount(e, m) < seatAuditOps {
				done = false
				break
			}
		}
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, m := range macs {
		if got := e.dialedTCP(m); got < 1 {
			t.Fatalf("board %s never saw its audit dial (%d dials)", m, got)
		}
		if got := opCount(e, m); got < seatAuditOps {
			t.Fatalf("board %s never saw its audit footprint (%d of %d ops)", m, got, seatAuditOps)
		}
	}
	// the quiet tail: nothing grows for 150ms straight.
	counts := func() []int {
		out := make([]int, len(macs))
		for i, m := range macs {
			out[i] = opCount(e, m) + e.dialedTCP(m)
		}
		return out
	}
	prev := counts()
	quiet := 0
	for time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		cur := counts()
		same := true
		for i := range cur {
			if cur[i] != prev[i] {
				same = false
			}
			prev[i] = cur[i]
		}
		if same {
			quiet++
			if quiet >= 3 {
				return
			}
		} else {
			quiet = 0
		}
	}
	t.Fatalf("board traffic never settled within the deadline")
}

// reviveFake clears a closed fake's dead flag: the window's yield closes
// the controller link (fake dies); the next dial is a fresh connection
// to the same never-rebooted board, which the shared fake models once
// its link flag is live again.
func reviveFake(f *fakeCtl) {
	f.mu.Lock()
	f.dead = false
	f.mu.Unlock()
}

// opCount reads the fake's op-call count race-free.
func opCount(e *env, mac string) int {
	return len(e.fakes[mac].got())
}

// resOf digs the result map out of a reply, failing on error replies.
func resOf(t *testing.T, reply map[string]any) map[string]any {
	t.Helper()
	if e := asMap(reply["error"]); e != nil {
		t.Fatalf("unexpected error reply: %v", e)
	}
	r := asMap(reply["result"])
	if r == nil {
		t.Fatalf("reply carries no result: %#v", reply)
	}
	return r
}

// wantSeatWindow issues a window_open and returns the reply's window
// map, failing on any error.
func wantSeatWindow(t *testing.T, c *sockClient, id int64, req map[string]any) map[string]any {
	t.Helper()
	rep, _ := c.call(id, req)
	w := asMap(resOf(t, rep)["window"])
	if w == nil {
		t.Fatalf("window_open %v: reply carries no window: %#v", req, rep)
	}
	return w
}

// callRes issues one request and digs the result map out of the reply.
func callRes(t *testing.T, c *sockClient, id int64, req map[string]any) map[string]any {
	t.Helper()
	rep, _ := c.call(id, req)
	return resOf(t, rep)
}

// TestSeatWindowBlocksAll17BoardTouchingRequests: one per-board window
// stands every board-touching request type down with class busy BEFORE
// the handler runs (zero dials, zero ops), while a second board stays
// fully usable.
func TestSeatWindowBlocksAll17BoardTouchingRequests(t *testing.T) {
	e := newSeatEnv(t)
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1, seatB2)

	w := wantSeatWindow(t, c, 1, map[string]any{
		"type": "window_open", "board": seatB1, "ttl_ms": 120000, "reason": "external tool"})
	if asStr(w["board"]) != seatB1 || asStr(w["scope"]) != "board" {
		t.Fatalf("window_open reply: %#v", w)
	}
	if asStr(w["reason"]) != "external tool" || asStr(w["expires_at"]) == "" {
		t.Fatalf("window_open reply missing reason/expires_at: %#v", w)
	}
	if rem := asInt(w["remaining_s"]); rem <= 0 || rem > 120 {
		t.Fatalf("window_open remaining_s = %d, want (0,120]", rem)
	}

	// every board-touching request type: minimal-but-realistic shapes;
	// the gate runs before any handler validation, so the busy class
	// proves the gate order for every type at once.
	holder := "seatw"
	requests := []map[string]any{
		{"type": "lease", "board": seatB1, "holder": holder},
		{"type": "release", "board": seatB1, "holder": holder},
		{"type": "eval", "board": seatB1, "holder": holder, "code": "return 1"},
		{"type": "submit", "board": seatB1, "holder": holder, "code": "return 1"},
		{"type": "script_start", "board": seatB1, "holder": holder, "name": "w", "code": "return 1"},
		{"type": "script_stop", "board": seatB1, "holder": holder, "name": "w"},
		{"type": "fs_write", "board": seatB1, "holder": holder, "path": "/w.lua", "data": "cHJpbnQoMSk="},
		{"type": "fs_read", "board": seatB1, "path": "/w.lua"},
		{"type": "fs_rm", "board": seatB1, "holder": holder, "path": "/w.lua"},
		{"type": "session_reset", "board": seatB1, "holder": holder},
		{"type": "op", "board": seatB1, "holder": holder, "op": "diag.pins", "args": map[string]any{}},
		{"type": "watch_events", "board": seatB1},
		{"type": "stream_read", "board": seatB1, "ch": 1},
		{"type": "capture_start", "board": seatB1, "holder": holder},
		{"type": "la_capture", "board": seatB1, "holder": holder, "la_port": 1, "baud": 115200, "ring_kb": 256, "max_seconds": 1},
		{"type": "ota.push", "boards": []string{seatB1}, "path": "/nonexistent-image.bin"},
		{"type": "ota.status", "board": seatB1},
	}
	if len(requests) != 17 {
		t.Fatalf("request table has %d entries, want 17", len(requests))
	}

	baseOps := opCount(e, seatB1)
	baseDials := e.dialedTCP(seatB1)
	for i, req := range requests {
		rep, _ := c.call(int64(100+i), req)
		em := errOf(t, rep)
		if asStr(em["class"]) != "busy" {
			t.Fatalf("%s: error class = %q, want busy (%#v)", req["type"], em["class"], em)
		}
		if msg := asStr(em["msg"]); !strings.Contains(msg, seatB1) || !strings.Contains(msg, "expires_at") {
			t.Fatalf("%s: busy msg must name the board and the expiry: %q", req["type"], msg)
		}
	}
	if got := opCount(e, seatB1); got != baseOps {
		t.Fatalf("windowed board saw %d ops during 17 blocked requests, want 0", got-baseOps)
	}
	if got := e.dialedTCP(seatB1); got != baseDials {
		t.Fatalf("windowed board saw %d dials during 17 blocked requests, want 0", got-baseDials)
	}

	// the second board stays completely usable through the same window.
	if rep, _ := c.call(200, map[string]any{"type": "lease", "board": seatB2, "holder": holder}); asMap(rep["error"]) != nil {
		t.Fatalf("lease on unwindowed board: %v", rep["error"])
	}
	if rep, _ := c.call(201, map[string]any{"type": "eval", "board": seatB2, "holder": holder, "code": "return 1"}); asMap(rep["error"]) != nil {
		t.Fatalf("eval on unwindowed board: %v", rep["error"])
	}
	if rep, _ := c.call(202, map[string]any{"type": "release", "board": seatB2, "holder": holder}); asMap(rep["error"]) != nil {
		t.Fatalf("release on unwindowed board: %v", rep["error"])
	}

	// closing the window lifts the gate (the yield closed the link: a
	// redial is a fresh connection to the same never-rebooted board).
	if rep, _ := c.call(203, map[string]any{"type": "window_close", "board": seatB1}); asMap(rep["error"]) != nil {
		t.Fatalf("window_close: %v", rep["error"])
	}
	reviveFake(e.fakes[seatB1])
	if rep, _ := c.call(204, map[string]any{"type": "lease", "board": seatB1, "holder": holder}); asMap(rep["error"]) != nil {
		t.Fatalf("lease after window_close: %v", rep["error"])
	}
}

// TestSeatWindowAllBoardsBlocksEveryBoard: the fleet window (all=true)
// covers every board — including boards the daemon has not resolved —
// and window_close{all} ends it, restoring every board.
func TestSeatWindowAllBoardsBlocksEveryBoard(t *testing.T) {
	e := newSeatEnv(t)
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1, seatB2)

	w := wantSeatWindow(t, c, 1, map[string]any{"type": "window_open", "all": true, "ttl_ms": 60000})
	if asStr(w["scope"]) != "all" || asStr(w["board"]) != "" {
		t.Fatalf("fleet window reply: %#v", w)
	}

	base1, base2 := opCount(e, seatB1), opCount(e, seatB2)
	for i, board := range []string{seatB1, seatB2} {
		rep, _ := c.call(int64(10+i), map[string]any{"type": "eval", "board": board, "holder": "h", "code": "return 1"})
		em := errOf(t, rep)
		if asStr(em["class"]) != "busy" || !strings.Contains(asStr(em["msg"]), board) {
			t.Fatalf("fleet window: eval %s: %#v", board, em)
		}
	}
	// a multi-board ota.push is refused before ANY board is touched.
	rep, _ := c.call(20, map[string]any{"type": "ota.push", "boards": []string{seatB1, seatB2}, "path": "/nonexistent-image.bin"})
	if em := errOf(t, rep); asStr(em["class"]) != "busy" {
		t.Fatalf("fleet window ota.push: %#v", em)
	}
	// an unknown board id is covered by the fleet window too.
	rep, _ = c.call(21, map[string]any{"type": "eval", "board": "0a0b0c", "holder": "h", "code": "return 1"})
	if em := errOf(t, rep); asStr(em["class"]) != "busy" {
		t.Fatalf("fleet window unknown board id: %#v", em)
	}
	if opCount(e, seatB1) != base1 || opCount(e, seatB2) != base2 {
		t.Fatalf("fleet window: board ops crossed (b1 +%d, b2 +%d), want 0",
			opCount(e, seatB1)-base1, opCount(e, seatB2)-base2)
	}

	// close-all ends the fleet window (no per-board windows exist here,
	// so the swept-boards list is empty).
	r := callRes(t, c, 30, map[string]any{"type": "window_close", "all": true})
	if r["closed"] != true || r["all"] != true {
		t.Fatalf("window_close all reply: %#v", r)
	}
	if boards, _ := r["boards"].([]any); len(boards) != 0 {
		t.Fatalf("window_close all swept %v, want no per-board windows", boards)
	}

	// both boards work again (fresh dials onto the revived links).
	reviveFake(e.fakes[seatB1])
	reviveFake(e.fakes[seatB2])
	for i, board := range []string{seatB1, seatB2} {
		if rep, _ := c.call(int64(40+i), map[string]any{"type": "lease", "board": board, "holder": "h"}); asMap(rep["error"]) != nil {
			t.Fatalf("lease %s after close-all: %v", board, rep["error"])
		}
		if rep, _ := c.call(int64(50+i), map[string]any{"type": "eval", "board": board, "holder": "h", "code": "return 1"}); asMap(rep["error"]) != nil {
			t.Fatalf("eval %s after close-all: %v", board, rep["error"])
		}
	}
}

// TestSeatWindowBusyHintNamesTheOperatorAction: the busy refusal's
// hint must name the operator action that lifts the window — the CLI
// spelling, per scope — never the daemon's internal RPC method name.
func TestSeatWindowBusyHintNamesTheOperatorAction(t *testing.T) {
	boardW := SeatWindow{
		Scope: seatWindowScopeBoard, Board: seatB2, Reason: "bench",
		ExpiresAt: time.Date(2026, 12, 12, 10, 20, 56, 0, time.UTC),
	}
	e := seatWindowBusyRPC(seatB2, boardW)
	if e.Class != "busy" {
		t.Fatalf("class = %q, want busy", e.Class)
	}
	wantBoard := `board "97c1ac" is blocked by an active maintenance window (scope board, board 97c1ac, expires_at 2026-12-12T10:20:56Z, reason "bench") — ask the host operator to run 'xuansi window close 97c1ac' or wait for the TTL`
	if e.Msg != wantBoard {
		t.Fatalf("per-board busy msg:\n got %q\nwant %q", e.Msg, wantBoard)
	}
	if strings.Contains(e.Msg, "window_close") {
		t.Fatalf("the busy hint names the RPC method, not the operator action: %q", e.Msg)
	}
	fleetW := SeatWindow{
		Scope: seatWindowScopeAll, Reason: "fleet bench",
		ExpiresAt: time.Date(2026, 12, 12, 10, 29, 49, 0, time.UTC),
	}
	e = seatWindowBusyRPC(seatB1, fleetW)
	wantFleet := `board "d75884" is blocked by an active maintenance window (scope all, expires_at 2026-12-12T10:29:49Z, reason "fleet bench") — ask the host operator to run 'xuansi window close --all' or wait for the TTL`
	if e.Msg != wantFleet {
		t.Fatalf("fleet busy msg:\n got %q\nwant %q", e.Msg, wantFleet)
	}
	if strings.Contains(e.Msg, "window_close") {
		t.Fatalf("the busy hint names the RPC method, not the operator action: %q", e.Msg)
	}
}

// TestSeatWindowAllowsOfflineBoardStatusAndBoardLogs: the read-only
// faces answer inside the window WITHOUT touching the board —
// board_status skips script.list and carries the window column,
// board_logs skips the warm sync (synced=false, sync_error set) and
// answers from the disk history alone.
func TestSeatWindowAllowsOfflineBoardStatusAndBoardLogs(t *testing.T) {
	e := newSeatEnv(t)
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1, seatB2)

	wantSeatWindow(t, c, 1, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 60000})
	if _, err := e.srv.boardLogs.AppendSync(seatB1, 7, []string{"line one"}, 1, time.Now().UTC()); err != nil {
		t.Fatalf("seed board log: %v", err)
	}

	baseOps := opCount(e, seatB1)

	rep, _ := c.call(2, map[string]any{"type": "board_status", "board": seatB1})
	r := resOf(t, rep)
	if w := asMap(r["seat_window"]); w == nil || asStr(w["board"]) != seatB1 || asStr(w["scope"]) != "board" {
		t.Fatalf("board_status seat_window column: %#v", r["seat_window"])
	}
	if _, has := r["scripts"]; has {
		t.Fatalf("board_status inside window ran script.list: scripts column present")
	}
	if got := opCount(e, seatB1); got != baseOps {
		t.Fatalf("board_status crossed the windowed board %d times, want 0", got-baseOps)
	}

	// default sync=true: the sync is skipped with the honest marker.
	rep, _ = c.call(3, map[string]any{"type": "board_logs", "board": seatB1})
	r = resOf(t, rep)
	if r["synced"] != false {
		t.Fatalf("board_logs synced = %v, want false", r["synced"])
	}
	if asStr(r["sync_error"]) != "seat window active" {
		t.Fatalf("board_logs sync_error = %q, want the window marker", r["sync_error"])
	}
	if n := asInt(r["count"]); n != 1 {
		t.Fatalf("board_logs count = %d, want the seeded disk entry", n)
	}
	if got := opCount(e, seatB1); got != baseOps {
		t.Fatalf("board_logs crossed the windowed board %d times, want 0", got-baseOps)
	}

	// explicit sync=false stays a pure offline read (no marker).
	rep, _ = c.call(4, map[string]any{"type": "board_logs", "board": seatB1, "sync": false})
	r = resOf(t, rep)
	if _, has := r["sync_error"]; has {
		t.Fatalf("board_logs sync=false carries sync_error: %#v", r["sync_error"])
	}
}

// TestSeatWindowOpenYieldsWarmControllerAndHandlesLeases: opening the
// window closes the warm controller (a TCP close yields the board's
// controller slot by itself); a live lease refuses the open with class
// held and ZERO side effects; force drops the lease without the
// session.reset teardown and takes the window.
func TestSeatWindowOpenYieldsWarmControllerAndHandlesLeases(t *testing.T) {
	e := newSeatEnv(t)
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1, seatB2)

	// a warm controller (the startup audit's) is yielded on open.
	rep, _ := c.call(1, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 60000})
	r := resOf(t, rep)
	yielded, _ := r["yielded"].([]any)
	if len(yielded) != 1 || asStr(yielded[0]) != seatB1 {
		t.Fatalf("window_open yielded = %v, want [%s]", r["yielded"], seatB1)
	}
	if !e.fakes[seatB1].Dead() {
		t.Fatalf("window_open left the warm controller open")
	}
	if rep, _ := c.call(2, map[string]any{"type": "window_close", "board": seatB1}); asMap(rep["error"]) != nil {
		t.Fatalf("window_close: %v", rep["error"])
	}
	reviveFake(e.fakes[seatB1])

	// an active lease without force: refusal, zero side effects. The
	// lease itself does not dial (TCP leases warm at first op), so one
	// eval establishes the warm controller the yield legs below act on.
	if rep, _ := c.call(3, map[string]any{"type": "lease", "board": seatB1, "holder": "h1"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease: %v", rep["error"])
	}
	if rep, _ := c.call(32, map[string]any{"type": "eval", "board": seatB1, "holder": "h1", "code": "return 1"}); asMap(rep["error"]) != nil {
		t.Fatalf("eval under lease: %v", rep["error"])
	}
	baseOps := opCount(e, seatB1)
	rep, _ = c.call(4, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 60000})
	em := errOf(t, rep)
	if asStr(em["class"]) != "held" {
		t.Fatalf("window_open over live lease: class %q, want held (%#v)", em["class"], em)
	}
	if asStr(em["holder"]) != "h1" {
		t.Fatalf("window_open held refusal: holder = %q, want h1 (%#v)", em["holder"], em)
	}
	if !strings.Contains(asStr(em["msg"]), "force") {
		t.Fatalf("window_open held refusal must hint force: %q", em["msg"])
	}
	if n := len(e.srv.Leases().Snapshot()); n != 1 {
		t.Fatalf("held refusal dropped the lease: %d live", n)
	}
	if e.fakes[seatB1].Dead() {
		t.Fatalf("held refusal closed the warm controller")
	}
	if got := opCount(e, seatB1); got != baseOps {
		t.Fatalf("held refusal crossed the board %d times, want 0", got-baseOps)
	}
	st := callRes(t, c, 5, map[string]any{"type": "window_status"})
	if asInt(st["active"]) != 0 {
		t.Fatalf("held refusal opened a window: %#v", st)
	}

	// force: lease dropped WITHOUT session.reset, window open, warm
	// controller yielded.
	rep, _ = c.call(6, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 60000, "force": true})
	r = resOf(t, rep)
	dropped, _ := r["dropped_leases"].([]any)
	if len(dropped) != 1 || asStr(dropped[0]) != seatB1 {
		t.Fatalf("window_open force dropped_leases = %v, want [%s]", r["dropped_leases"], seatB1)
	}
	if n := len(e.srv.Leases().Snapshot()); n != 0 {
		t.Fatalf("force drop left %d leases, want 0", n)
	}
	if !e.fakes[seatB1].Dead() {
		t.Fatalf("force open left the warm controller open")
	}
	for _, call := range e.fakes[seatB1].got()[baseOps:] {
		if call.op == "session.reset" {
			t.Fatalf("force drop ran the teardown: session.reset crossed the board")
		}
	}
	st = callRes(t, c, 7, map[string]any{"type": "window_status"})
	if asInt(st["active"]) != 1 {
		t.Fatalf("force open did not open the window: %#v", st)
	}
}

// TestSeatWindowOpenNeverFiresExpiredGraceTeardown: the open's lease
// check must not be the call that tears a due lease down. The reaper
// is parked inside seatB1's gated teardown, so seatB2's grace lease
// sits past its deadline UNCLAIMED — exactly the state a window_open
// can land on. The open (force or not) must take the window with ZERO
// board ops — no session.reset, no disarm, no dial — leaving the due
// lease to the reaper, whose own teardown the window then guards.
func TestSeatWindowOpenNeverFiresExpiredGraceTeardown(t *testing.T) {
	e := newEnvTTL(t, 400*time.Millisecond, nil, mkBoard(seatB1, "b1.local"), mkBoard(seatB2, "b2.local"))
	lc1 := dialSock(t, e.sock) // leases seatB1 (holder conn binding: one holder per connection)
	lc2 := dialSock(t, e.sock) // leases seatB2
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1, seatB2)
	if rep, _ := lc1.call(1, map[string]any{"type": "lease", "board": seatB1, "holder": "h-b1"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease %s: %v", seatB1, rep["error"])
	}
	if rep, _ := lc2.call(1, map[string]any{"type": "lease", "board": seatB2, "holder": "h-b2"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease %s: %v", seatB2, rep["error"])
	}
	// park the reaper inside seatB1's expired-grace teardown: its
	// session.reset blocks until released, so seatB2's later deadline
	// passes while its entry is still grace (unclaimed).
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	e.fakes[seatB1].on("session.reset", func(args map[string]any) (map[string]any, *replclient.OpError) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return map[string]any{"stopped": int64(0)}, nil
	})
	t.Cleanup(func() { close(release) }) // LIFO: unblocks before the env's srv.Close
	e.srv.leases.OnAgentGone("h-b1")
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the reaper never reached seatB1's parked teardown — the setup never armed")
	}
	e.srv.leases.OnAgentGone("h-b2")
	time.Sleep(600 * time.Millisecond) // seatB2's grace deadline passes; the reaper stays parked

	baseOps, baseDials := opCount(e, seatB2), e.dialedTCP(seatB2)
	rep, _ := c.call(2, map[string]any{"type": "window_open", "board": seatB2, "ttl_ms": 60000, "force": true})
	r := resOf(t, rep)
	if dropped, _ := r["dropped_leases"].([]any); len(dropped) != 0 {
		t.Fatalf("an expired grace lease is invisible to the open (the reaper owns it): dropped_leases = %v", r["dropped_leases"])
	}
	for _, call := range e.fakes[seatB2].got()[baseOps:] {
		if call.op == "session.reset" {
			t.Fatalf("window_open fired the due lease's session.reset itself")
		}
	}
	if got := opCount(e, seatB2); got != baseOps {
		t.Fatalf("window_open crossed the due-grace board: %d ops, want 0 (no teardown, no disarm)", got-baseOps)
	}
	if got := e.dialedTCP(seatB2); got != baseDials {
		t.Fatalf("window_open dialed the due-grace board: %d dials, want 0", got-baseDials)
	}
	if st := callRes(t, c, 3, map[string]any{"type": "window_status"}); asInt(st["active"]) != 1 {
		t.Fatalf("the window must be open: %#v", st)
	}
	// the lease still exists (grace, unclaimed): the reaper ends it
	// under the window's zero-contact guard, not the open.
	if _, leased := e.srv.leases.Session(seatB2); !leased {
		t.Fatal("the open must not end the due grace lease itself — the reaper owns it")
	}
}

// TestSeatWindowDaemonInfoAndListBoardsVisibility: daemon_info carries
// seat_windows and list_boards carries the per-board seat_window column
// exactly while a window is active.
func TestSeatWindowDaemonInfoAndListBoardsVisibility(t *testing.T) {
	e := newSeatEnv(t)
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1, seatB2)

	rep, _ := c.call(1, map[string]any{"type": "daemon_info"})
	if _, has := resOf(t, rep)["seat_windows"]; has {
		t.Fatalf("daemon_info carries seat_windows with no window active")
	}

	wantSeatWindow(t, c, 2, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 60000, "reason": "flash"})

	rep, _ = c.call(3, map[string]any{"type": "daemon_info"})
	sw := asMap(resOf(t, rep)["seat_windows"])
	if sw == nil {
		t.Fatalf("daemon_info missing seat_windows")
	}
	if _, has := sw["all"]; has {
		t.Fatalf("daemon_info seat_windows.all with no fleet window: %#v", sw)
	}
	boards := asMap(sw["boards"])
	w := asMap(boards[seatB1])
	if w == nil || asStr(w["reason"]) != "flash" || asStr(w["board"]) != seatB1 {
		t.Fatalf("daemon_info seat_windows.boards[%s]: %#v", seatB1, boards[seatB1])
	}

	rep, _ = c.call(4, map[string]any{"type": "list_boards"})
	rows, _ := resOf(t, rep)["boards"].([]any)
	var sawWindow, sawClean int
	for _, row := range rows {
		m := asMap(row)
		if asStr(m["mac6"]) == seatB1 {
			if w := asMap(m["seat_window"]); w == nil || asStr(w["reason"]) != "flash" {
				t.Fatalf("list_boards row for %s: seat_window = %#v", seatB1, m["seat_window"])
			}
			sawWindow++
		} else {
			if _, has := m["seat_window"]; has {
				t.Fatalf("list_boards row for %s carries seat_window: %#v", m["mac6"], m["seat_window"])
			}
			sawClean++
		}
	}
	if sawWindow != 1 || sawClean != 1 {
		t.Fatalf("list_boards rows: %d windowed, %d clean", sawWindow, sawClean)
	}

	if rep, _ := c.call(5, map[string]any{"type": "window_close", "board": seatB1}); asMap(rep["error"]) != nil {
		t.Fatalf("window_close: %v", rep["error"])
	}
	rep, _ = c.call(6, map[string]any{"type": "daemon_info"})
	if _, has := resOf(t, rep)["seat_windows"]; has {
		t.Fatalf("daemon_info carries seat_windows after close")
	}
	rep, _ = c.call(7, map[string]any{"type": "list_boards"})
	rows, _ = resOf(t, rep)["boards"].([]any)
	for _, row := range rows {
		if m := asMap(row); asStr(m["mac6"]) == seatB1 {
			if _, has := m["seat_window"]; has {
				t.Fatalf("list_boards carries seat_window after close: %#v", m["seat_window"])
			}
		}
	}
}

// TestSeatWindowOpenValidation: the window_open/window_close api-class
// refusals, the offline exact-mac6 target, the default TTL, the renew
// shapes, and the close-all sweep of per-board windows.
func TestSeatWindowOpenValidation(t *testing.T) {
	e := newSeatEnv(t)
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1, seatB2)

	api := func(id int64, req map[string]any) map[string]any {
		t.Helper()
		rep, _ := c.call(id, req)
		em := errOf(t, rep)
		if asStr(em["class"]) != "api" {
			t.Fatalf("%v: class %q, want api (%#v)", req, em["class"], em)
		}
		return em
	}
	ok := func(id int64, req map[string]any) map[string]any {
		t.Helper()
		rep, _ := c.call(id, req)
		return resOf(t, rep)
	}

	api(1, map[string]any{"type": "window_open"})                                               // neither target
	api(2, map[string]any{"type": "window_open", "board": seatB1, "all": true})                 // both targets
	api(3, map[string]any{"type": "window_open", "board": "zzz"})                               // unknown selector, not a mac6
	api(4, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": -1})                // negative TTL
	api(5, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 14400001})          // over the 4h cap
	api(52, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 1000000000000000}) // absurdly large: refused, no duration overflow
	api(6, map[string]any{"type": "window_open", "board": "deadbe", "renew_only": true})        // renew what is not open

	// the default TTL is 30m.
	w := asMap(ok(7, map[string]any{"type": "window_open", "board": seatB1})["window"])
	opened, err1 := time.Parse(time.RFC3339, asStr(w["opened_at"]))
	expires, err2 := time.Parse(time.RFC3339, asStr(w["expires_at"]))
	if err1 != nil || err2 != nil {
		t.Fatalf("window_open times: %v / %v", err1, err2)
	}
	if d := expires.Sub(opened); d < 29*time.Minute || d > 31*time.Minute {
		t.Fatalf("default TTL = %s, want ~30m", d)
	}
	// an offline board is windowable by exact mac6.
	w = asMap(ok(8, map[string]any{"type": "window_open", "board": "a1b2c3"})["window"])
	if asStr(w["board"]) != "a1b2c3" || asStr(w["scope"]) != "board" {
		t.Fatalf("offline mac6 window: %#v", w)
	}
	// re-opening over the active window renews: opened_at preserved,
	// deadline moved, reason replaced.
	w2 := asMap(ok(9, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 60000, "reason": "why"})["window"])
	if asStr(w2["opened_at"]) != asStr(w["opened_at"]) {
		t.Fatalf("renew moved opened_at: %q -> %q", w["opened_at"], w2["opened_at"])
	}
	expires2, _ := time.Parse(time.RFC3339, asStr(w2["expires_at"]))
	if d := expires2.Sub(expires); d >= 0 {
		t.Fatalf("renew did not move the deadline: %s -> %s", expires, expires2)
	}
	if asStr(w2["reason"]) != "why" {
		t.Fatalf("renew reason: %q", w2["reason"])
	}

	st := ok(10, map[string]any{"type": "window_status"})
	if asInt(st["active"]) != 2 {
		t.Fatalf("window_status active = %d, want 2", st["active"])
	}
	if _, has := st["all"]; has {
		t.Fatalf("window_status all with no fleet window: %#v", st["all"])
	}
	if boards := asMap(st["boards"]); boards[seatB1] == nil || boards["a1b2c3"] == nil {
		t.Fatalf("window_status boards: %#v", st["boards"])
	}

	api(11, map[string]any{"type": "window_close"})                               // neither target
	api(12, map[string]any{"type": "window_close", "board": seatB1, "all": true}) // both targets

	// close-all sweeps both per-board windows (no fleet window open, so
	// the closedAll flag stays false).
	r := ok(13, map[string]any{"type": "window_close", "all": true})
	if r["closed"] != true || r["all"] != false {
		t.Fatalf("window_close all reply: %#v", r)
	}
	swept, _ := r["boards"].([]any)
	if len(swept) != 2 || asStr(swept[0]) != "a1b2c3" || asStr(swept[1]) != seatB1 {
		t.Fatalf("window_close all swept %v, want [a1b2c3 %s]", swept, seatB1)
	}
	st = ok(14, map[string]any{"type": "window_status"})
	if asInt(st["active"]) != 0 {
		t.Fatalf("window_status after close-all: %#v", st)
	}
	if _, has := st["boards"]; has {
		t.Fatalf("window_status boards after close-all: %#v", st["boards"])
	}
}

// TestSeatWindowStoreWiringFromOpts: New wires Opts.SeatWindowPath into
// the persistent store — a window opened on one daemon is alive on the
// next one started against the same state file.
func TestSeatWindowStoreWiringFromOpts(t *testing.T) {
	dir := testutil.ShortSockDir(t)
	path := filepath.Join(dir, "seat-window.json")

	// newSrv builds a hermetic zero-board daemon over the state file;
	// the caller owns Close (the two servers share the sock path).
	newSrv := func() *Server {
		t.Helper()
		reg := discover.NewRegistry(nil, nil,
			discover.WithUSB(func(ctx context.Context) ([]discover.Board, error) { return nil, nil }),
			discover.WithMDNS(func(ctx context.Context) ([]discover.Board, error) { return nil, nil }),
		)
		srv, err := New(Opts{
			SockPath:         filepath.Join(dir, "d.sock"),
			Registry:         reg,
			RefreshInterval:  -1,
			DisableProvision: true,
			BootRecordsDir:   filepath.Join(dir, "bootrec"),
			BoardLogsDir:     filepath.Join(dir, "boardlogs"),
			VaultDir:         filepath.Join(dir, "vault"),
			SeatWindowPath:   path,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		return srv
	}

	srv := newSrv()
	c := dialSock(t, srv.SockPath())
	wantSeatWindow(t, c, 1, map[string]any{"type": "window_open", "board": "0a0b0c", "ttl_ms": 300000})
	srv.Close()

	srv2 := newSrv()
	t.Cleanup(func() { srv2.Close() })
	c2 := dialSock(t, srv2.SockPath())
	rep, _ := c2.call(1, map[string]any{"type": "window_status"})
	st := resOf(t, rep)
	if asInt(st["active"]) != 1 {
		t.Fatalf("window did not survive the restart: %#v", st)
	}
	if boards := asMap(st["boards"]); asMap(boards["0a0b0c"]) == nil {
		t.Fatalf("restarted store missing the board window: %#v", st["boards"])
	}
}

// TestSeatWindowStatusListsLiveLeases: window_status's reply carries
// "leases" — the live leases keyed by mac6, each entry the same shape
// list_boards' lease column renders — as a NON-nil map even when
// nothing is held ({}), with zero board contact, and without leaking
// into any other face (daemon_info's seat_windows stays lease-free).
func TestSeatWindowStatusListsLiveLeases(t *testing.T) {
	e := newSeatEnv(t)
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1, seatB2)

	st := callRes(t, c, 1, map[string]any{"type": "window_status"})
	leases, ok := st["leases"].(map[string]any)
	if !ok || len(leases) != 0 {
		t.Fatalf("window_status with no lease: leases = %#v, want an empty map", st["leases"])
	}

	// seatB1's lease (holder h1), then query again: exactly one entry,
	// the list_boards lease shape, zero board contact (the lease
	// itself is TCP-lazy — nothing warmed — and the status read must
	// stay so).
	if rep, _ := c.call(2, map[string]any{"type": "lease", "board": seatB1, "holder": "h1"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease %s: %v", seatB1, rep["error"])
	}
	baseOps, baseDials := opCount(e, seatB1), e.dialedTCP(seatB1)
	st = callRes(t, c, 3, map[string]any{"type": "window_status"})
	leases, ok = st["leases"].(map[string]any)
	if !ok || len(leases) != 1 {
		t.Fatalf("window_status with one live lease: leases = %#v, want exactly one entry", st["leases"])
	}
	ls := asMap(leases[seatB1])
	if ls == nil || asStr(ls["holder"]) != "h1" || asStr(ls["since"]) == "" {
		t.Fatalf("window_status leases[%s] = %#v, want holder h1 and a since timestamp", seatB1, leases[seatB1])
	}
	if _, has := ls["session"]; !has {
		t.Fatalf("window_status lease carries no session: %#v", ls)
	}
	if _, has := ls["grace_deadline"]; has {
		t.Fatalf("a live lease carries grace_deadline: %#v", ls)
	}
	if got := opCount(e, seatB1); got != baseOps {
		t.Fatalf("window_status crossed the leased board: %d ops, want 0", got-baseOps)
	}
	if got := e.dialedTCP(seatB1); got != baseDials {
		t.Fatalf("window_status dialed the leased board: %d dials, want 0", got-baseDials)
	}

	// leak firewall: another board's window puts seat_windows in
	// daemon_info, but a leases key must never appear there — nor at
	// the reply's top level. The checks are ordered so the firewall
	// cannot pass vacuously: seat_windows must really be present with
	// a window active before its shape is trusted to be lease-free.
	wantSeatWindow(t, c, 4, map[string]any{"type": "window_open", "board": seatB2, "ttl_ms": 60000, "reason": "flash"})
	rep, _ := c.call(5, map[string]any{"type": "daemon_info"})
	info := resOf(t, rep)
	if _, has := info["leases"]; has {
		t.Fatalf("daemon_info carries top-level leases: %#v", info["leases"])
	}
	sw := asMap(info["seat_windows"])
	if len(sw) == 0 {
		t.Fatalf("daemon_info missing seat_windows with an active window: %#v", info)
	}
	if _, has := sw["leases"]; has {
		t.Fatalf("daemon_info seat_windows carries leases: %#v", info["seat_windows"])
	}
}

// TestSeatWindowStatusNeverFiresExpiredGraceTeardown: listing the
// leases must not be the call that tears a due grace lease down —
// window_status reads the same no-teardown snapshot the open's held
// check reads. The setup is TestSeatWindowOpenNeverFiresExpiredGrace
// Teardown's: the reaper is parked inside seatB1's gated teardown, so
// seatB2's grace lease sits past its deadline UNCLAIMED — exactly the
// state a status query can land on. The query stays zero-contact and
// the due lease stays the reaper's.
func TestSeatWindowStatusNeverFiresExpiredGraceTeardown(t *testing.T) {
	e := newEnvTTL(t, 400*time.Millisecond, nil, mkBoard(seatB1, "b1.local"), mkBoard(seatB2, "b2.local"))
	lc1 := dialSock(t, e.sock) // leases seatB1 (holder conn binding: one holder per connection)
	lc2 := dialSock(t, e.sock) // leases seatB2
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1, seatB2)
	if rep, _ := lc1.call(1, map[string]any{"type": "lease", "board": seatB1, "holder": "h-b1"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease %s: %v", seatB1, rep["error"])
	}
	if rep, _ := lc2.call(1, map[string]any{"type": "lease", "board": seatB2, "holder": "h-b2"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease %s: %v", seatB2, rep["error"])
	}
	// park the reaper inside seatB1's expired-grace teardown: its
	// session.reset blocks until released, so seatB2's later deadline
	// passes while its entry is still grace (unclaimed).
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	e.fakes[seatB1].on("session.reset", func(args map[string]any) (map[string]any, *replclient.OpError) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return map[string]any{"stopped": int64(0)}, nil
	})
	t.Cleanup(func() { close(release) }) // LIFO: unblocks before the env's srv.Close
	e.srv.leases.OnAgentGone("h-b1")
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the reaper never reached seatB1's parked teardown — the setup never armed")
	}
	e.srv.leases.OnAgentGone("h-b2")
	time.Sleep(600 * time.Millisecond) // seatB2's grace deadline passes; the reaper stays parked

	baseOps, baseDials := opCount(e, seatB2), e.dialedTCP(seatB2)
	st := callRes(t, c, 2, map[string]any{"type": "window_status"})
	if leases, _ := st["leases"].(map[string]any); leases != nil {
		if _, has := leases[seatB2]; has {
			t.Fatalf("window_status lists the due grace lease (the reaper owns it): %#v", st["leases"])
		}
	}
	// zero board contact, and still zero 300ms later — a lazy-expiry
	// Snapshot() here would land seatB2's session.reset on the board
	// inside that window.
	if got := opCount(e, seatB2); got != baseOps || e.dialedTCP(seatB2) != baseDials {
		t.Fatalf("window_status crossed the due-grace board: %d ops, %d dials (want 0, 0)", got-baseOps, e.dialedTCP(seatB2)-baseDials)
	}
	time.Sleep(300 * time.Millisecond)
	if got := opCount(e, seatB2); got != baseOps {
		t.Fatalf("window_status fired the due lease's teardown: %d ops landed, want 0", got-baseOps)
	}
	if _, leased := e.srv.leases.Session(seatB2); !leased {
		t.Fatal("the reaper owns the due lease")
	}
}
