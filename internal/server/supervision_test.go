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
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xuansi/internal/board"
	"xuansi/internal/discover"
	"xuansi/internal/replclient"
	"xuansi/internal/testutil"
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

// collectEvents drains the event pushes that arrive within a short
// window (the event-shape tests' filter input — a quiet window ends
// the drain).
func collectEvents(t *testing.T, w *sockClient, window time.Duration) []map[string]any {
	t.Helper()
	var out []map[string]any
	deadline := time.Now().Add(window)
	for {
		d := time.Until(deadline)
		if d <= 0 {
			break
		}
		w.conn.SetDeadline(time.Now().Add(d))
		var m map[string]any
		if err := ReadMsg(w.conn, &m); err != nil {
			break // the window closed with no more pushes
		}
		out = append(out, m)
	}
	w.conn.SetDeadline(time.Now().Add(recvDeadline))
	return out
}

// eventKind digs the data.kind out of one event push ("" when the
// push is not a board event).
func eventKind(ev map[string]any) string {
	return asStr(asMap(asMap(ev["event"])["data"])["kind"])
}

// TestSupervisionYieldedRouteUpgradeEmitsNoDown (final review I3/M1):
// a deliberate yield is not a link death — the USB→TCP route upgrade
// at a default re-lease yields the warm USB controller while the loop
// holds the link up; the loop must re-baseline silently (NO
// board.link{down}) and keep supervising, the switch speaking through
// board.transport alone.
func TestSupervisionYieldedRouteUpgradeEmitsNoDown(t *testing.T) {
	e := supEnv(t, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	awaitAudit(t, c, "d75884")
	w := dialSock(t, e.sock)
	if rep, _ := w.call(1, map[string]any{"type": "watch_events", "board": "d75884"}); asMap(rep["error"]) != nil {
		t.Fatalf("watch: %#v", rep)
	}

	// a USB lease rides the CDC route; the loop arms and sees the link live
	if rep, _ := c.call(2, map[string]any{"type": "lease", "board": "d75884", "holder": "sup", "transport": "usb"}); asMap(rep["error"]) != nil {
		t.Fatalf("usb lease: %#v", rep)
	}
	awaitPings(t, e.usbFakes["d75884"], 1)

	// the audit's warm TCP fake died under the USB lease's displacement
	// (adoptUSB closes the old link): install the recovery target first
	// so the post-yield re-establishment has a live endpoint to land.
	tcpFresh := newFakeCtl()
	e.dmu.Lock()
	e.fakes["d75884"] = tcpFresh
	e.dmu.Unlock()

	// the default re-lease upgrades the route back to TCP: the warm USB
	// controller is YIELDED (a deliberate close, never a death)
	if rep, _ := c.call(3, map[string]any{"type": "lease", "board": "d75884", "holder": "sup"}); asMap(rep["error"]) != nil {
		t.Fatalf("default re-lease: %#v", rep)
	}

	// the loop survives the yield silently: it re-establishes TCP and
	// keeps servicing the fresh link
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && countCalls(tcpFresh, "ping") == 0 {
		time.Sleep(2 * time.Millisecond)
	}
	if got := countCalls(tcpFresh, "ping"); got == 0 {
		t.Fatal("the supervision loop never re-established the yielded link (no pings on the fresh TCP fake within 2s)")
	}

	// the whole upgrade window emitted NO board.link — the route switch
	// speaks through board.transport (hLease's own event) alone
	for _, ev := range collectEvents(t, w, 250*time.Millisecond) {
		if eventKind(ev) == "link" {
			t.Fatalf("board.link fired on a deliberate yield/route switch: %#v", ev)
		}
	}
}

// TestSupervisionFirstEstablishStaysSilent (final review I3/M2): a
// loop that never saw the link live dials for the first time — first
// establishment is SILENT (no up without a matching down window, no
// false "cause: link dead"), while the link itself is established and
// supervised.
func TestSupervisionFirstEstablishStaysSilent(t *testing.T) {
	e := supEnv(t, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	awaitAudit(t, c, "d75884")
	w := dialSock(t, e.sock)
	if rep, _ := w.call(1, map[string]any{"type": "watch_events", "board": "d75884"}); asMap(rep["error"]) != nil {
		t.Fatalf("watch: %#v", rep)
	}

	// the warm link dies BEFORE the loop ever saw it live: the loop
	// starts cold, so its first dial is a first establishment
	warm := e.fakes["d75884"]
	fresh := newFakeCtl()
	e.dmu.Lock()
	e.fakes["d75884"] = fresh
	e.dmu.Unlock()
	warm.markDead()

	b, err := e.srv.reg.Resolve("d75884")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	supLease(t, e, "sup")
	e.srv.startSupervision(b)
	awaitPings(t, fresh, 1) // the loop established the fresh link and services it

	for _, ev := range collectEvents(t, w, 250*time.Millisecond) {
		if k := eventKind(ev); k == "link" || k == "board.reboot" {
			t.Fatalf("first establishment emitted %q — it must stay silent: %#v", k, ev)
		}
	}
}

// TestSupervisionDialSeamHonorsSeatWindow (final review I2): the
// shared dial seam re-checks the seat window under connectMu
// (warmController's invariant — no queued crossing can dial a
// windowed board): busy refusal with ZERO dial, and the re-sight
// window returns the refusal at once instead of retrying it.
func TestSupervisionDialSeamHonorsSeatWindow(t *testing.T) {
	e := supEnv(t, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	awaitAudit(t, c, "d75884")
	b, err := e.srv.reg.Resolve("d75884")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	db := e.srv.supervisor(b)
	dials := e.dialedTCP("d75884")

	if rep, _ := c.call(1, map[string]any{"type": "window_open", "board": "d75884", "ttl_ms": 60000, "reason": "supervision seam test", "force": true}); asMap(rep["error"]) != nil {
		t.Fatalf("window_open: %#v", rep)
	}
	t.Cleanup(func() {
		_, _ = c.call(2, map[string]any{"type": "window_close", "board": "d75884"})
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, derr := e.srv.dialNoReset(ctx, b, db)
	var rpc *RPCError
	if !errors.As(derr, &rpc) || rpc.Class != "busy" {
		t.Fatalf("dialNoReset under a window = %v (%T), want the busy refusal", derr, derr)
	}
	if got := e.dialedTCP("d75884"); got != dials {
		t.Fatalf("tcp dials = %d, want %d — a windowed board is never dialed by the seam", got, dials)
	}

	// resight returns the busy refusal IMMEDIATELY — no 250ms retry
	// treadmill against a windowed board
	start := time.Now()
	rerr := e.srv.resight(ctx, b, db, "eval", fmt.Errorf("eval failed: %w", replclient.ErrDead), nil)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("resight ground against the window for %v — the busy refusal must return at once", elapsed)
	}
	var rrpc *RPCError
	if !errors.As(rerr, &rrpc) || rrpc.Class != "busy" {
		t.Fatalf("resight under a window = %v (%T), want the busy refusal crossing verbatim", rerr, rerr)
	}
}

// TestSupervisionRedialRouteSwitchSpeaksTransport (final review I2):
// a supervised dial that lands a route the board was not last known
// to ride is an actual route switch — db.route updates and
// board.transport speaks (rebooted:false, the no-reset dial); a
// same-route redial stays silent. The env runs with the supervision
// cadence OFF (newEnv, no supArm): this test pins the dial seam's own
// bookkeeping, not the loop's verdicts (I3's tests hold those).
func TestSupervisionRedialRouteSwitchSpeaksTransport(t *testing.T) {
	e := newEnv(t, nil, mkBoard("d75884", "xuansi-d75884.local"))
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

	// the board was last known to ride TCP (the default lease's record)
	if rep, _ := c.call(2, map[string]any{"type": "lease", "board": "d75884", "holder": "sup"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease: %#v", rep)
	}
	// the redial's natural precondition: the TCP link the board rode
	// died — the no-reset redial lands on the route the pin names
	e.fakes["d75884"].markDead()
	// an explicit USB pin forces the redial's route
	e.srv.mu.Lock()
	db.routePin = "usb"
	e.srv.mu.Unlock()

	if _, err := e.srv.dialNoReset(context.Background(), b, db); err != nil {
		t.Fatalf("dialNoReset (usb pin): %v", err)
	}
	e.srv.mu.Lock()
	route := db.route
	e.srv.mu.Unlock()
	if route != "usb" {
		t.Fatalf("db.route = %q, want usb — the supervised route switch must update the route record", route)
	}

	// the switch SPOKE: exactly one board.transport tcp→usb, rebooted:false
	switches := 0
	for _, ev := range collectEvents(t, w, 250*time.Millisecond) {
		if eventKind(ev) != "transport" {
			t.Fatalf("unexpected event during the supervised route switch: %#v", ev)
		}
		d := asMap(asMap(ev["event"])["data"])
		if asStr(d["from"]) != "tcp" || asStr(d["to"]) != "usb" || d["rebooted"] != false {
			t.Fatalf("transport event = from %q to %q rebooted %#v, want tcp→usb rebooted:false (the no-reset dial): %#v", d["from"], d["to"], d["rebooted"], ev)
		}
		switches++
	}
	if switches != 1 {
		t.Fatalf("transport events = %d, want exactly 1 (the switch speaks once)", switches)
	}

	// a same-route redial stays silent. The supervisor's USB open
	// yields the warm controller first, so the redial needs a live
	// endpoint to land: swap a fresh USB fake (the closed one never
	// accepts a second connection — the fake kit's one-shot shape).
	usbFresh := newFakeCtl()
	e.dmu.Lock()
	e.usbFakes["d75884"] = usbFresh
	e.dmu.Unlock()
	if _, err := e.srv.dialNoReset(context.Background(), b, db); err != nil {
		t.Fatalf("dialNoReset (same route): %v", err)
	}
	for _, ev := range collectEvents(t, w, 250*time.Millisecond) {
		if k := eventKind(ev); k == "transport" || k == "link" {
			t.Fatalf("same-route redial emitted %q — mere redials fire nothing: %#v", k, ev)
		}
	}
}

// TestSupervisionDialPreflightsSourceGone (final review I2): a board
// whose registry entry has gone source-less (stale last-known) — the
// seam refuses with ZERO dial (cause "source gone") instead of
// retrying a stale endpoint.
func TestSupervisionDialPreflightsSourceGone(t *testing.T) {
	b := mkBoard("d75884", "xuansi-d75884.local")
	live := true
	reg := discover.NewRegistry(nil, nil,
		discover.WithUSB(func(ctx context.Context) ([]discover.Board, error) {
			if live {
				return []discover.Board{b}, nil
			}
			return nil, nil
		}),
		discover.WithMDNS(func(ctx context.Context) ([]discover.Board, error) {
			if live {
				return []discover.Board{b}, nil
			}
			return nil, nil
		}),
	)
	e := supArm(newEnvReg(t, 10*time.Second, 0, reg, b))
	c := dialSock(t, e.sock)
	awaitAudit(t, c, "d75884") // let the audit settle its dial first

	live = false
	if err := e.srv.reg.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh to stale: %v", err)
	}
	bb, err := e.srv.reg.Resolve("d75884")
	if err != nil {
		t.Fatalf("resolve stale: %v", err)
	}
	db := e.srv.supervisor(bb)
	dials := e.dialedTCP("d75884")

	_, derr := e.srv.dialNoReset(context.Background(), bb, db)
	if derr == nil || !strings.Contains(derr.Error(), "no live discovery source") {
		t.Fatalf("dialNoReset on a source-gone board = %v, want the source-gone refusal", derr)
	}
	if got := e.dialedTCP("d75884"); got != dials {
		t.Fatalf("tcp dials = %d, want %d — a source-gone board is never dialed (zero-dial refusal)", got, dials)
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

// newSupUSBDialFailEnv builds the held-but-unlinked world (the M4
// pin): a USB-route-only board whose CDC dial ALWAYS fails with the
// machine refusal chain (a device the host cannot open), the
// supervision timings shrunk, the dial retry wait shrunk, and the
// server log captured — the zero-board.link assertion reads the log
// because the loop's only down/up emission sites log exactly when
// they broadcast (no watcher is possible here: a watch's own
// subscribe is a crossing that would have to dial the board this test
// keeps undialed).
func newSupUSBDialFailEnv(t *testing.T) (*env, func() []string) {
	t.Helper()
	b := rebootBoard()
	reg := discover.NewRegistry(nil, nil,
		discover.WithUSB(func(ctx context.Context) ([]discover.Board, error) {
			return []discover.Board{b}, nil
		}),
		discover.WithMDNS(func(ctx context.Context) ([]discover.Board, error) { return nil, nil }),
	)
	e := &env{
		t:              t,
		fakes:          map[string]*fakeCtl{},
		dialed:         map[string]int{},
		usbFakes:       map[string]*fakeCtl{},
		usbDialed:      map[string]int{},
		usbResetFakes:  map[string]*fakeCtl{},
		usbResetDialed: map[string]int{},
	}
	sock := filepath.Join(testutil.ShortSockDir(t), "sup-fail.sock")
	srvLog, logGet := newSeatLogf(t, "srv: ")
	srv, err := New(Opts{
		SockPath:         sock,
		Registry:         reg,
		GraceTTL:         10 * time.Second,
		RefreshInterval:  -1,
		Log:              srvLog,
		BootRecordsDir:   filepath.Join(testutil.ShortSockDir(t), "bootrec"),
		DisableProvision: true,
		VaultDir:         filepath.Join(testutil.ShortSockDir(t), "vault"),
		NewSupervisor: func(ref board.BoardRef) *board.Supervisor {
			return board.NewSupervisor(ref, board.SupOpts{
				Log:       newTestLogf(t, "sup: "),
				RetryWait: time.Millisecond,
				DialTCP: func() (board.Controller, error) {
					return nil, fmt.Errorf("no tcp endpoint (usb-only board)")
				},
				DialUSB: func() (board.Controller, error) {
					e.dmu.Lock()
					e.usbDialed[ref.MAC6]++
					e.dmu.Unlock()
					return nil, fmt.Errorf("replclient: open /dev/ttyACM0: no such file or directory")
				},
				DialUSBReset: func() (board.Controller, error) {
					e.dmu.Lock()
					e.usbResetDialed[ref.MAC6]++
					e.dmu.Unlock()
					return newFakeCtl(), nil
				},
			})
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.srv = srv
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	awaitSweep(t, srv.reg, 1)
	return supArm(e), logGet
}

// TestSupervisionHeldButUnlinkedUSBStaysSilent (M4): a board holds a
// lease but the USB link NEVER establishes — every CDC dial fails.
// Across a bounded number of shrunk ticks: ZERO board.link events
// (a first establishment is silent and failed dials never emit), the
// reset counter stays 0 (the loop never reboots), the loop keeps
// retrying (the dial counter advances), and the loop does NOT exit
// while the lease row exists.
func TestSupervisionHeldButUnlinkedUSBStaysSilent(t *testing.T) {
	e, logGet := newSupUSBDialFailEnv(t)

	b, err := e.srv.reg.Resolve("d75884")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	supLease(t, e, "sup")
	e.srv.startSupervision(b)

	// bounded ticks: at least two full redial rounds (each dialNoReset
	// burns the dial loop's three seam calls)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && e.dialedUSB("d75884") < 6 {
		time.Sleep(2 * time.Millisecond)
	}
	if got := e.dialedUSB("d75884"); got < 6 {
		t.Fatalf("usb dial attempts = %d, want ≥ 6 (two full redial rounds) — the loop must keep retrying while the lease row exists", got)
	}
	if got := e.dialedUSBReset("d75884"); got != 0 {
		t.Fatalf("usb reset dials = %d, want 0 — the supervision loop must NEVER reset the board (ConnectUSBNoReset)", got)
	}
	if !supervisingOf(e.srv, "d75884") {
		t.Fatal("the supervision loop exited while the lease row still exists — held-but-unlinked is a supervised state, not loop death")
	}
	// zero board.link: the only emission sites log exactly when they
	// broadcast — neither may fire for a link that never established
	for _, l := range logGet() {
		if strings.Contains(l, "board.link{") {
			t.Fatalf("board.link fired on a never-established link: %q", l)
		}
	}
}

// TestSupervisionRecoveryResyncIsCloseBound (B3's carried
// out-of-scope): a redial that succeeds right before Close enters its
// post-recovery Resync — under the old context (Background +
// AuditTimeout) a board that stops answering mid-resync wedges the
// loop (and Close's own connectMu wait) for the full audit bound,
// while serve's settle bar is a fraction of it. The resync context is
// close-bound: Close cuts it, the board's wedge releases, the loop
// stands down, and Done() settles far inside the audit bound.
func TestSupervisionRecoveryResyncIsCloseBound(t *testing.T) {
	e := supEnv(t, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	awaitAudit(t, c, "d75884")

	b, err := e.srv.reg.Resolve("d75884")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	supLease(t, e, "sup")
	// the audit-bound wedge depth this test runs against — shrunk from
	// the 20s default so a RED run fails inside the 2s settle bar
	// without burning the full production bound (set before the loop
	// arms: no concurrent reader exists)
	e.srv.opts.AuditTimeout = 4 * time.Second

	e.srv.startSupervision(b)
	warm := e.fakes["d75884"]
	awaitPings(t, warm, 1) // live and ticking — the down-edge memory armed

	// the board dies and its recovery target stops answering mid-resync:
	// the dial and hello land (the redial succeeds), but script.list —
	// the resync's first op — sits on the caller's ctx forever
	fresh := newFakeCtl()
	fresh.wedgeOn("script.list")
	e.dmu.Lock()
	e.fakes["d75884"] = fresh
	e.dmu.Unlock()
	warm.markDead()

	// wait until the recovery actually entered the resync (the wedged
	// op records its call before it blocks)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && countCalls(fresh, "script.list") == 0 {
		time.Sleep(2 * time.Millisecond)
	}
	if countCalls(fresh, "script.list") == 0 {
		t.Fatal("the supervision recovery never reached its resync within 2s")
	}

	start := time.Now()
	e.srv.Close()
	select {
	case <-e.srv.Done():
	case <-time.After(2 * time.Second):
		t.Fatalf("Done() never fired within 2s of Close — the recovery resync is not close-bound (wedge depth = the audit bound %v)", e.srv.opts.AuditTimeout)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("Close→Done settled in %v, want well under the audit bound %v — the resync context must be cut by Close", el, e.srv.opts.AuditTimeout)
	}
}
