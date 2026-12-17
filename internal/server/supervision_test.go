package server

// supervision_test.go — the lease-period link supervisor's unit face
// (supervision.go): while a board holds a lease (held or grace) a
// per-board goroutine watches the daemon's controller link and speaks
// the board.link events. The three frozen semantics this file pins:
//
//   - busy ≠ dead: an op in flight IS the liveness probe (the loop
//     skips its tick), and a ping timeout is log-only — never a close,
//     never a redial, never an event. The ONLY down verdict is the
//     controller link actually dying.
//   - the loop never reboots a board: the USB redial is the strict
//     no-reset open (ConnectUSBNoReset — B4's seam), so a busy or
//     wedged board is never reset by daemon background activity.
//   - no double billing: board.reboot (noteBootSighting, fired by the
//     tap's hello on an epoch delta) is the sole reboot authority;
//     board.link carries pure link state — state/cause, no reboot
//     vocabulary.
//
// The loop's timing fields (tick, backoff, ping bound) are the test
// seam: supEnv shrinks all three so cycles run in milliseconds.

import (
	"context"
	"testing"
	"time"

	"xuansi/internal/discover"
	"xuansi/internal/replclient"
)

// supEnv arms the supervision loop on the standard test env: shrunk
// tick, backoff and ping timings (set before the first lease — the
// loop reads them when it starts, so no concurrent access exists).
func supEnv(t *testing.T, boards ...discover.Board) *env {
	t.Helper()
	return supArm(newEnv(t, nil, boards...))
}

// supUSBEnv is supEnv over a USB-route-only board: the mdns face
// returns nothing, so the registry's merge keeps the board off the
// TCP route and the startup audit never touches it (the keepalive
// tests' shape — the redial under test is the USB no-reset dial).
func supUSBEnv(t *testing.T) *env {
	t.Helper()
	b := rebootBoard()
	reg := discover.NewRegistry(nil, nil,
		discover.WithUSB(func(ctx context.Context) ([]discover.Board, error) {
			return []discover.Board{b}, nil
		}),
		discover.WithMDNS(func(ctx context.Context) ([]discover.Board, error) { return nil, nil }),
	)
	return supArm(newEnvReg(t, 10*time.Second, 0, reg, b))
}

// supArm sets the shrunk supervision timings on a built env.
func supArm(e *env) *env {
	e.srv.supTick = 20 * time.Millisecond
	e.srv.supBackoff = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}
	e.srv.supPing = 10 * time.Millisecond
	return e
}

// countCalls counts one fake's op calls by name (the ping/redial
// ledger these tests read).
func countCalls(f *fakeCtl, op string) int {
	n := 0
	for _, m := range f.got() {
		if m.op == op {
			n++
		}
	}
	return n
}

// awaitPings waits bounded for n pings on f — proof the loop is
// ticking over the live warm link (the down-edge detector's "up"
// memory is armed by the first tick that sees the link).
func awaitPings(t *testing.T, f *fakeCtl, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if countCalls(f, "ping") >= n {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("the supervision loop never pinged %d time(s) within 2s (got %d)", n, countCalls(f, "ping"))
}

// supervisingOf reads the per-board supervision goroutine's running
// flag (the loop's exit observation).
func supervisingOf(s *Server, mac6 string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	db, ok := s.sups[mac6]
	return ok && db.supervising
}

// linkEventData digs {state, cause} out of one board.link push and
// asserts the event carries NO reboot vocabulary — board.reboot owns
// that (the no-double-billing discipline).
func linkEventData(t *testing.T, ev map[string]any) map[string]any {
	t.Helper()
	if asStr(ev["type"]) != "event" || asStr(ev["board"]) != "d75884" {
		t.Fatalf("push = %#v", ev)
	}
	inner := asMap(ev["event"])
	if asStr(inner["source"]) != "board" {
		t.Fatalf("source = %#v, want board", inner)
	}
	d := asMap(inner["data"])
	if asStr(d["kind"]) != "link" {
		t.Fatalf("kind = %#v, want link (%#v)", d["kind"], d)
	}
	for _, leak := range []string{"rebooted", "reset_reason", "boot_epoch", "prev_epoch", "new_epoch"} {
		if _, has := d[leak]; has {
			t.Fatalf("board.link carries the reboot vocabulary %q — board.reboot owns it: %#v", leak, d)
		}
	}
	return d
}

// supLease acquires the lease directly (the manager, not the RPC — no
// dial, no hook: the loop is driven explicitly for determinism) and
// releases it at cleanup.
func supLease(t *testing.T, e *env, holder string) {
	t.Helper()
	if err := e.srv.leases.Acquire("d75884", holder); err != nil {
		t.Fatalf("acquire lease: %v", err)
	}
	t.Cleanup(func() { _ = e.srv.leases.Release("d75884", holder) })
}

// TestSupervisionSkipsWhenOpInFlight: ops > 0 → the tick skips whole
// (busy ≠ dead: an op in flight IS the liveness probe): zero pings,
// zero events, for many shrunk ticks.
func TestSupervisionSkipsWhenOpInFlight(t *testing.T) {
	e := supEnv(t, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	awaitAudit(t, c, "d75884")
	w := dialSock(t, e.sock)
	if rep, _ := w.call(1, map[string]any{"type": "watch_events", "board": "d75884"}); asMap(rep["error"]) != nil {
		t.Fatalf("watch: %#v", rep)
	}

	b, err := e.srv.reg.Resolve("d75884")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	db := e.srv.supervisor(b)
	supLease(t, e, "sup")

	db.opEnter() // one op in flight — the busy marker
	defer db.opLeave()

	e.srv.startSupervision(b)
	time.Sleep(150 * time.Millisecond) // ≥ 7 shrunk ticks

	if got := countCalls(e.fakes["d75884"], "ping"); got != 0 {
		t.Fatalf("pings = %d, want 0 — an op in flight must skip every tick", got)
	}
	w.recvNone() // zero events
}

// TestSupervisionPingTimeoutNeverActs: the ping times out (the board
// wedged behind a long op) but the link is NOT Dead — no events, the
// controller is NOT closed, no redial, and the loop keeps ticking
// (later pings still fire). A timeout is not a death verdict.
func TestSupervisionPingTimeoutNeverActs(t *testing.T) {
	e := supEnv(t, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	awaitAudit(t, c, "d75884")
	w := dialSock(t, e.sock)
	if rep, _ := w.call(1, map[string]any{"type": "watch_events", "board": "d75884"}); asMap(rep["error"]) != nil {
		t.Fatalf("watch: %#v", rep)
	}

	b, err := e.srv.reg.Resolve("d75884")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	supLease(t, e, "sup")
	warm := e.fakes["d75884"]
	dials := e.dialedTCP("d75884") // the audit's one dial — the baseline

	// the timeout shape (the keepalive tests' pattern): the ping's
	// reply times out — a raw timeout error, not a death verdict.
	warm.failOnce("ping", replclient.ErrOpTimeout)

	e.srv.startSupervision(b)
	awaitPings(t, warm, 3) // the loop keeps ticking through the timeouts

	if warm.Dead() {
		t.Fatal("a ping timeout closed the controller — a timeout is not a death verdict")
	}
	if got := e.dialedTCP("d75884"); got != dials {
		t.Fatalf("tcp dials = %d, want %d — a ping timeout must not redial", got, dials)
	}
	w.recvNone() // no events
}

// TestSupervisionDeadRedialsAndRecovers: the link dies under the lease
// → exactly ONE board.link{down}; the redial lands the REBOOTED board
// (epoch +1) → the tap's hello fires exactly ONE board.reboot (not the
// loop — no double billing), the post-recovery resync runs, and
// exactly ONE board.link{up} closes the window.
func TestSupervisionDeadRedialsAndRecovers(t *testing.T) {
	e := supEnv(t, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	awaitAudit(t, c, "d75884") // the audit's tap is the baseline sighting (epoch 0)
	w := dialSock(t, e.sock)
	if rep, _ := w.call(1, map[string]any{"type": "watch_events", "board": "d75884"}); asMap(rep["error"]) != nil {
		t.Fatalf("watch: %#v", rep)
	}

	b, err := e.srv.reg.Resolve("d75884")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	supLease(t, e, "sup")
	warm := e.fakes["d75884"]

	e.srv.startSupervision(b)
	awaitPings(t, warm, 1) // the first tick saw the link live — the down-edge memory

	// the board dies and reboots while we are away: the recovery dial
	// lands the fresh boot (epoch 0 → 1, power-on)
	fresh := newFakeCtl()
	scriptHello(fresh, 1, "aaabbb", "0.2.0", "power-on")
	e.dmu.Lock()
	e.fakes["d75884"] = fresh
	e.dmu.Unlock()
	warm.markDead()

	down := linkEventData(t, w.recv())
	if asStr(down["state"]) != "down" || asStr(down["cause"]) != "link dead" {
		t.Fatalf("down event = state %q cause %q, want down / link dead (%#v)", down["state"], down["cause"], down)
	}
	reboot := rebootEventData(t, w.recv()) // the tap's own event — the loop never emits one
	if asInt(reboot["prev_epoch"]) != 0 || asInt(reboot["new_epoch"]) != 1 {
		t.Fatalf("reboot epochs = %v → %v, want 0 → 1 (exactly one reboot, no double billing)", reboot["prev_epoch"], reboot["new_epoch"])
	}
	if asStr(reboot["reset_reason"]) != "power-on" {
		t.Fatalf("reset_reason = %#v, want power-on", reboot["reset_reason"])
	}
	up := linkEventData(t, w.recv())
	if asStr(up["state"]) != "up" || asStr(up["cause"]) != "link dead" {
		t.Fatalf("up event = state %q cause %q, want up / link dead — the cause that took it down (%#v)", up["state"], up["cause"], up)
	}

	// the post-recovery resync ran on the fresh link (the re-baseline)
	if got := countCalls(fresh, "script.list"); got < 1 {
		t.Fatalf("script.list on the fresh link = %d, want ≥ 1 — the recovery must resync", got)
	}
	w.recvNone() // exactly the three events — nothing more, nothing duplicated
}

// TestSupervisionExitsWithoutLease: the lease RPC arms the loop (the
// hLease hook) and the lease's end self-terminates it — the loop exits
// within ≤2 shrunk ticks of the release.
func TestSupervisionExitsWithoutLease(t *testing.T) {
	e := supEnv(t, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	awaitAudit(t, c, "d75884")

	// the lease itself starts the loop (the hLease success-path hook)
	if rep, _ := c.call(1, map[string]any{"type": "lease", "board": "d75884", "holder": "sup"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease: %#v", rep)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !supervisingOf(e.srv, "d75884") {
		time.Sleep(2 * time.Millisecond)
	}
	if !supervisingOf(e.srv, "d75884") {
		t.Fatal("the lease did not start the supervision loop (the hLease hook)")
	}
	awaitPings(t, e.fakes["d75884"], 1) // it is live and ticking

	start := time.Now()
	if rep, _ := c.call(2, map[string]any{"type": "release", "board": "d75884", "holder": "sup"}); asMap(rep["error"]) != nil {
		t.Fatalf("release: %#v", rep)
	}
	bound := 2*e.srv.supTick + 150*time.Millisecond
	for time.Now().Sub(start) < bound && supervisingOf(e.srv, "d75884") {
		time.Sleep(2 * time.Millisecond)
	}
	if supervisingOf(e.srv, "d75884") {
		t.Fatalf("the supervision loop outlived the lease — still running %v after release (bound %v)", time.Since(start), bound)
	}
}

// TestSupervisionCloseSettlesWithHeldLease: the daemon's Close stands
// the supervision loop down even while a lease row persists — the
// conn drop moves the held lease to grace (the row survives up to
// GraceTTL; leases.Close stops the reaper without clearing it), so a
// loop keyed on the lease row alone would re-arm and churn (dial/ping
// a "closed" board, holding wg — and srv.Done() — open). The close
// guard: Done() fires promptly and no post-Close board contact moves
// the counters.
func TestSupervisionCloseSettlesWithHeldLease(t *testing.T) {
	e := supEnv(t, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	awaitAudit(t, c, "d75884")
	// the lease RPC arms the loop (the hLease hook) and STAYS HELD —
	// no release: the Close below is the everyday held-lease shutdown.
	if rep, _ := c.call(1, map[string]any{"type": "lease", "board": "d75884", "holder": "sup"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease: %#v", rep)
	}
	warm := e.fakes["d75884"]
	awaitPings(t, warm, 1) // live and ticking

	dials := e.dialedTCP("d75884")
	pings := countCalls(warm, "ping")

	e.srv.Close() // conns drop → agent-gone → grace row kept; reaper stopped

	// the settle contract: every server goroutine — the supervision
	// loop included — stood down.
	select {
	case <-e.srv.Done():
	case <-time.After(5 * time.Second):
		t.Fatalf("server Done() never fired within 5s of Close with a held (grace-frozen) lease — the supervision loop outlived the daemon")
	}

	// no post-Close churn: several shrunk ticks + backoffs pass and the
	// board sees no new dial, no new ping.
	time.Sleep(150 * time.Millisecond)
	if got := e.dialedTCP("d75884"); got != dials {
		t.Fatalf("tcp dials = %d after Close, want %d — the closed daemon must not redial the board", got, dials)
	}
	if got := countCalls(warm, "ping"); got != pings {
		t.Fatalf("pings = %d after Close, want %d — the closed daemon must not ping the board", got, pings)
	}
	if supervisingOf(e.srv, "d75884") {
		t.Fatal("the supervision loop re-armed after Close")
	}
}

// TestSupervisionNeverResetsUSB: a USB-route board whose hello never
// answers — the loop redials repeatedly (each attempt the honest
// no-reset failure) and the one-shot reset fallback NEVER fires: the
// reset dial counter stays 0. A busy/wedged board is never rebooted by
// daemon background activity.
func TestSupervisionNeverResetsUSB(t *testing.T) {
	e := supUSBEnv(t) // USB-route-only: no TCP face, the audit stays off this board
	// (no watch_events here: the watcher's own subscribe is an unleased
	// crossing that warm-dials the board and would hold the link the
	// loop is supposed to be redialing for.)

	// the never-answering board: every USB hello fails — the strict
	// no-reset dial surfaces the honest error instead of resetting
	e.usbFakes["d75884"].on("hello", func(args map[string]any) (map[string]any, *replclient.OpError) {
		return nil, &replclient.OpError{Op: "hello", Class: "api", Msg: "wedged"}
	})

	b, err := e.srv.reg.Resolve("d75884")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	supLease(t, e, "sup")

	e.srv.startSupervision(b)

	// the loop keeps trying: repeated redial errors, bounded iterations
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && e.dialedUSB("d75884") < 3 {
		time.Sleep(2 * time.Millisecond)
	}
	if got := e.dialedUSB("d75884"); got < 3 {
		t.Fatalf("usb redials = %d, want ≥ 3 — the loop must keep trying", got)
	}
	if got := e.dialedUSBReset("d75884"); got != 0 {
		t.Fatalf("usb reset dials = %d, want 0 — the supervision loop must NEVER reset the board (ConnectUSBNoReset)", got)
	}
}
