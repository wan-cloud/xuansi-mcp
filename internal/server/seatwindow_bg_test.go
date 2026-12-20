// seatwindow_bg_test.go — the seat window's background and lifecycle
// guards: the startup audit, the provision sweep and lane, the
// keepalive sweep, the board-log sync (sweep, tap wake, and the shared
// helper), the lease teardown, the idle-handoff census, and the
// connect-mutex re-checks at the dial seams — warmController, hLease's
// USB open, otaLane, and provisionLane, the last seams an in-flight
// request that slipped past the process() gate the instant before
// window_open persisted can ever reach.
package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"xuansi/internal/board"
	"xuansi/internal/creds"
	"xuansi/internal/discover"
	"xuansi/internal/replclient"
	"xuansi/internal/testutil"
)

// newSeatLogf is newTestLogf's capturing sibling: the same buffered,
// race-free shape (dumped on failure or -v from the test goroutine),
// plus a getter the test can assert against — the seat-window bg
// tests pin specific guard log lines.
func newSeatLogf(t *testing.T, prefix string) (fn func(format string, args ...any), get func() []string) {
	var mu sync.Mutex
	var lines []string
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		if !t.Failed() && !testing.Verbose() {
			return
		}
		for _, l := range lines {
			t.Logf("%s", l)
		}
	})
	fn = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, prefix+fmt.Sprintf(format, args...))
	}
	get = func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), lines...)
	}
	return
}

// newSeatBGEnv builds the background-guard env: newEnvReg's
// fake-controller wiring plus the two knobs those paths need — the
// seat-window state file (the caller pre-writes it: a window opened
// while the daemon was down, honored from the first millisecond it
// starts) and the provisioner's enablement (the standard env stands
// the zero-ritual sweep down; the provision guards need it live). The
// background loops stay disarmed (interval 0): the tests drive every
// sweep directly, so the op-count deltas are deterministic.
func newSeatBGEnv(t *testing.T, seatPath, vaultDir string, boards ...discover.Board) *env {
	return newSeatBGEnvOpts(t, seatPath, vaultDir, 0, boards...)
}

// newSeatBGEnvOpts is newSeatBGEnv plus the board-log sync interval
// knob: 0 keeps the background loop disarmed (every other bg test's
// deterministic op counts); a positive value arms it in Start exactly
// like production — the wake-path test needs the loop live with a
// tick it can never reach.
func newSeatBGEnvOpts(t *testing.T, seatPath, vaultDir string, logSyncInterval time.Duration, boards ...discover.Board) *env {
	t.Helper()
	e := &env{
		t:              t,
		fakes:          map[string]*fakeCtl{},
		dialed:         map[string]int{},
		usbFakes:       map[string]*fakeCtl{},
		usbDialed:      map[string]int{},
		usbResetFakes:  map[string]*fakeCtl{},
		usbResetDialed: map[string]int{},
	}
	for _, b := range boards {
		e.fakes[b.MAC6] = newFakeCtl()
		e.usbFakes[b.MAC6] = newFakeCtl()
		e.usbResetFakes[b.MAC6] = newFakeCtl()
	}
	// only boards that actually carry an mDNS source answer mDNS (the
	// USB-only provision habitat stays mdns-silent — newProvEnv's
	// filter).
	reg := discover.NewRegistry(nil, nil,
		discover.WithUSB(func(ctx context.Context) ([]discover.Board, error) {
			return boards, nil
		}),
		discover.WithMDNS(func(ctx context.Context) ([]discover.Board, error) {
			var out []discover.Board
			for _, b := range boards {
				if hasSource(b, discover.SourceMDNS) {
					out = append(out, b)
				}
			}
			return out, nil
		}),
	)
	dir := testutil.ShortSockDir(t)
	provisionOn := vaultDir != ""
	if !provisionOn {
		vaultDir = filepath.Join(dir, "vault")
	}
	e.sock = filepath.Join(dir, "bg.sock")
	srvLog, srvLogGet := newSeatLogf(t, "srv: ")
	srv, err := New(Opts{
		SockPath:        e.sock,
		Registry:        reg,
		GraceTTL:        10 * time.Second,
		RefreshInterval: -1,
		Log:             srvLog,
		BootRecordsDir:  filepath.Join(dir, "bootrec"),
		BoardLogsDir:    filepath.Join(dir, "boardlogs"),
		VaultDir:        vaultDir,
		// the provision guards' env keeps the zero-ritual sweep live
		// (short association wait so a Consider goroutine never
		// outlives its env); every other test stands it down exactly
		// like the standard env does.
		DisableProvision:     !provisionOn,
		ProvisionWait:        1500 * time.Millisecond,
		SeatWindowPath:       seatPath,
		BoardLogSyncInterval: logSyncInterval,
		NewSupervisor: func(ref board.BoardRef) *board.Supervisor {
			return board.NewSupervisor(ref, board.SupOpts{
				Log: newTestLogf(t, "sup: "),
				DialTCP: func() (board.Controller, error) {
					e.dmu.Lock()
					e.dialed[ref.MAC6]++
					f := e.fakes[ref.MAC6]
					e.dmu.Unlock()
					if f == nil {
						return nil, fmt.Errorf("no fake for %s", ref.MAC6)
					}
					return f, nil
				},
				DialUSB: func() (board.Controller, error) {
					e.dmu.Lock()
					e.usbDialed[ref.MAC6]++
					f := e.usbFakes[ref.MAC6]
					e.dmu.Unlock()
					if f == nil {
						return nil, fmt.Errorf("no usb fake for %s", ref.MAC6)
					}
					return f, nil
				},
				DialUSBReset: func() (board.Controller, error) {
					e.dmu.Lock()
					e.usbResetDialed[ref.MAC6]++
					f := e.usbResetFakes[ref.MAC6]
					e.dmu.Unlock()
					if f == nil {
						return nil, fmt.Errorf("no usb-reset fake for %s", ref.MAC6)
					}
					return f, nil
				},
			})
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.srv = srv
	e.srvLogGet = srvLogGet
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	awaitSweep(t, srv.reg, len(boards))
	return e
}

// writeSeatWindowState persists one board window through the real
// store — the exact on-disk shape a window opened while the daemon was
// down leaves behind, loaded by New before anything else runs.
func writeSeatWindowState(t *testing.T, path, mac6, reason string) {
	t.Helper()
	st, err := NewSeatWindowStore(path, nil)
	if err != nil {
		t.Fatalf("seat window store: %v", err)
	}
	if _, err := st.Open(mac6, false, time.Hour, reason, false); err != nil {
		t.Fatalf("seat window open: %v", err)
	}
}

// usbOpCount reads the USB fake's op-call count (the CDC lane's
// crossings — the TCP fakes never see them).
func usbOpCount(e *env, mac string) int {
	return len(e.usbFakes[mac].got())
}

// TestSeatWindowStartupAuditSkipsPersistedWindow: a window persisted
// while the daemon was down is honored from the first millisecond of
// the startup audit — the windowed board's leg never dials, never
// Resyncs, never taps, while the clean board's leg runs in full.
func TestSeatWindowStartupAuditSkipsPersistedWindow(t *testing.T) {
	dir := testutil.ShortSockDir(t)
	path := filepath.Join(dir, "seat-window.json")
	writeSeatWindowState(t, path, seatB1, "external flasher")

	e := newSeatBGEnv(t, path, "", mkBoard(seatB1, "b1.local"), mkBoard(seatB2, "b2.local"))

	// the clean board's audit leg lands its full footprint; the audit
	// is sequential per board, so hold the negative window long enough
	// that a windowed board's leg would have run had the guard been
	// absent (the RED evidence exits early the moment a dial lands).
	waitSeatSettled(t, e, seatB2)
	deadline := time.Now().Add(1200 * time.Millisecond)
	for time.Now().Before(deadline) && e.dialedTCP(seatB1) == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if got := e.dialedTCP(seatB1); got != 0 {
		t.Fatalf("windowed board %s saw %d startup-audit dials, want 0", seatB1, got)
	}
	if got := opCount(e, seatB1); got != 0 {
		t.Fatalf("windowed board %s saw %d startup-audit ops, want 0 (no Resync, no tap)", seatB1, got)
	}
	if got := e.dialedTCP(seatB2); got < 1 {
		t.Fatalf("clean board %s was never audited", seatB2)
	}
	// the skip is honest in the log too: the windowed board's leg
	// leaves its zero-contact line
	sawSkip := false
	for _, l := range e.srvLogGet() {
		if strings.Contains(l, fmt.Sprintf("startup audit board %s: seat window active", seatB1)) {
			sawSkip = true
		}
	}
	if !sawSkip {
		t.Fatalf("the startup audit never logged the %s skip line", seatB1)
	}
}

// TestSeatWindowBlocksProvisionSweepAndLane: a windowed board is never
// considered by the zero-ritual sweep (no CDC open — the armed vault
// would otherwise dial) and the lane itself refuses at entry with the
// seat-window error, before any dial.
func TestSeatWindowBlocksProvisionSweepAndLane(t *testing.T) {
	dir := testutil.ShortSockDir(t)
	path := filepath.Join(dir, "seat-window.json")
	writeSeatWindowState(t, path, seatB2, "bench tool")

	// armed vault + USB-only never-sighted board: without the window
	// the sweep dials CDC within milliseconds of every pass.
	vdir := filepath.Join(dir, "vault")
	if err := creds.SaveWiFi(vdir, provDummySSID, provDummyPSK); err != nil {
		t.Fatalf("arm vault: %v", err)
	}
	e := newSeatBGEnv(t, path, vdir, usbBoard(seatB2))

	// the startup audit's tail sweep plus one direct sweep: both stand
	// down (the quiet windows only exist so a RED dial cannot slip past
	// unobserved; with the guard nothing can dial at all).
	time.Sleep(300 * time.Millisecond)
	e.srv.provisionSweep(context.Background())
	time.Sleep(250 * time.Millisecond)
	if got := e.dialedUSB(seatB2); got != 0 {
		t.Fatalf("windowed board %s saw %d provision CDC dials, want 0", seatB2, got)
	}
	if got := usbOpCount(e, seatB2); got != 0 {
		t.Fatalf("windowed board %s saw %d provision ops, want 0", seatB2, got)
	}

	// the lane itself refuses at entry — no CDC open, no warm reuse.
	_, err := e.srv.provisionLane(context.Background(), seatB2)
	if err == nil || !strings.Contains(err.Error(), "seat window active") {
		t.Fatalf("provisionLane under a window: err = %v, want a seat window active refusal", err)
	}
	if got := e.dialedUSB(seatB2); got != 0 {
		t.Fatalf("provisionLane dialed the windowed board %d times, want 0", got)
	}
}

// TestSeatWindowBlocksKeepaliveAndBoardLogSync: both idle-path sweeps
// skip a windowed board even when a live target exists — a controller
// re-warmed behind the gate with a stale last_seen (the shape an audit
// leg racing the window leaves behind) is never pinged, never
// log.read; the shared sync helper refuses internal callers too.
func TestSeatWindowBlocksKeepaliveAndBoardLogSync(t *testing.T) {
	e := newSeatBGEnv(t, "", "", mkBoard(seatB1, "b1.local"), mkBoard(seatB2, "b2.local"))
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1, seatB2)

	wantSeatWindow(t, c, 1, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 60000})

	// the sweeps only ever service WARM controllers, and the open
	// yielded this board's link — a vacuous pass would prove nothing.
	// Re-warm the controller behind the gate (a direct supervisor
	// connect, bypassing warmController the way an audit leg racing the
	// window does) and stale the last crossing: both sweeps now hold a
	// live target the guards must stand down.
	reviveFake(e.fakes[seatB1])
	b, ok := e.srv.lookupExact(seatB1)
	if !ok {
		t.Fatalf("board %s missing from the registry", seatB1)
	}
	db := e.srv.supervisor(b)
	db.connectMu.Lock()
	_, err := db.sup.Connect(context.Background())
	db.connectMu.Unlock()
	if err != nil {
		t.Fatalf("re-warm: %v", err)
	}
	e.srv.mu.Lock()
	db.lastSeen = time.Now().Add(-time.Hour) // stale: the keepalive sweep's target filter passes
	e.srv.mu.Unlock()

	baseOps, baseDials := opCount(e, seatB1), e.dialedTCP(seatB1)
	ctx := context.Background()
	e.srv.keepaliveSweep(ctx)
	if got := opCount(e, seatB1); got != baseOps {
		t.Fatalf("keepalive sweep pinged the windowed board: %d ops, want 0", got-baseOps)
	}
	e.srv.boardLogSyncSweep(ctx)
	if got := opCount(e, seatB1); got != baseOps {
		t.Fatalf("log sync sweep crossed the windowed board: %d ops, want 0", got-baseOps)
	}
	// the deepest belt: the shared helper refuses any internal caller
	// (the tap wake rides it; a window armed between a caller's check
	// and the call still costs the board zero ops).
	if _, err := e.srv.syncBoardLogs(ctx, seatB1, db, db.sup.Client()); err == nil || !strings.Contains(err.Error(), "seat window active") {
		t.Fatalf("syncBoardLogs under a window: err = %v, want the seat window refusal", err)
	}
	if got := opCount(e, seatB1); got != baseOps {
		t.Fatalf("syncBoardLogs crossed the windowed board: %d ops, want 0", got-baseOps)
	}
	if got := e.dialedTCP(seatB1); got != baseDials {
		t.Fatalf("the sweeps dialed the windowed board %d times, want 0", got-baseDials)
	}
}

// TestSeatWindowBoardLogSyncWakeSkip: the sync loop's TAP-WAKE path
// (the one branch the sweep tests cannot cover — a single board's
// hint, a warm-controller lookup, then the window guard) skips a
// windowed board. The skip is proven POSITIVELY, not by a fixed
// sleep: a MARKER hint sent after the windowed one is consumed only
// after the earlier case's body — the guard included — returned (the
// loop is one goroutine), so the marker's consumption is the signal
// that the skip was decided while the window still holds; a broken
// guard would have logged the belt's "log sync (tap wake)" refusal
// by then. The same hint after the close DOES sync (the loop was
// live) — pinned to log.read ops specifically, the one op that
// proves the wake's own sync path ran — under its own fresh deadline.
func TestSeatWindowBoardLogSyncWakeSkip(t *testing.T) {
	// the loop is armed at build time with a tick it can never reach
	// (1h) — only the wake path can ever run.
	e := newSeatBGEnvOpts(t, "", "", time.Hour, mkBoard(seatB1, "b1.local"))
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1)
	// script the log ring AFTER the audit (the builder owns the fake
	// until then): the audit's own tap-wake sync failed against the
	// unscripted op — pre-baseline noise this test does not assert on.
	// logReads counts log.read ops SPECIFICALLY: the liveness phase
	// below must prove the wake synced the board's LOGS, not merely
	// that some board op crossed — opCount cannot tell the two apart.
	var logReads atomic.Int64
	e.fakes[seatB1].on("log.read", func(args map[string]any) (map[string]any, *replclient.OpError) {
		logReads.Add(1)
		since, _ := args["since"].(int64)
		if since == 0 {
			return map[string]any{"lines": toAny([]string{"[0] t=1ms boot: reset=software"}), "next": int64(1)}, nil
		}
		return map[string]any{"lines": []any{}, "next": int64(1)}, nil
	})

	wantSeatWindow(t, c, 1, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 60000})
	// re-warm behind the gate (the keepalive test's shape): the wake
	// must hold a live target for the skip to mean anything. The
	// re-warm's own hello taps a wake hint too — it is skipped like
	// the test's own, leaving no trace.
	reviveFake(e.fakes[seatB1])
	b, ok := e.srv.lookupExact(seatB1)
	if !ok {
		t.Fatalf("board %s missing from the registry", seatB1)
	}
	db := e.srv.supervisor(b)
	db.connectMu.Lock()
	_, err := db.sup.Connect(context.Background())
	db.connectMu.Unlock()
	if err != nil {
		t.Fatalf("re-warm: %v", err)
	}

	baseOps, baseLogReads := opCount(e, seatB1), logReads.Load()
	logLen := len(e.srvLogGet()) // only lines after the hint are this test's to judge
	if db.sup.Client() == nil {
		t.Fatal("the warm controller link is dead — a dead-link skip would stand in for the window guard's skip")
	}
	// the windowed hint under test, then the marker behind it — the
	// ordering argument is in the doc comment
	e.srv.logSyncWake <- seatB1
	e.srv.logSyncWake <- seatB1
	markerDeadline := time.Now().Add(3 * time.Second)
	for len(e.srv.logSyncWake) > 0 && time.Now().Before(markerDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := len(e.srv.logSyncWake); n != 0 {
		t.Fatalf("the marker hint was never consumed (%d buffered)", n)
	}
	if got := opCount(e, seatB1); got != baseOps {
		t.Fatalf("the windowed wake synced the board: %d ops, want 0", got-baseOps)
	}
	if got := logReads.Load(); got != baseLogReads {
		t.Fatalf("the windowed wake read the board's logs: %d log.read ops, want 0", got-baseLogReads)
	}
	for _, l := range e.srvLogGet()[logLen:] {
		if strings.Contains(l, "log sync (tap wake)") {
			t.Fatalf("the wake reached syncBoardLogs (its belt refused) instead of the loop's own skip: %q", l)
		}
	}

	// liveness: the same hint after the close DOES sync — pinned to
	// log.read ops specifically, the one op the wake's sync path
	// issues — under its OWN fresh deadline, so a slow drain cannot
	// eat this poll's budget for no real reason.
	if _, _, _, err := e.srv.seatWindows.Close(seatB1, false); err != nil {
		t.Fatalf("seat window close: %v", err)
	}
	e.srv.logSyncWake <- seatB1
	liveDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(liveDeadline) && logReads.Load() == baseLogReads {
		time.Sleep(10 * time.Millisecond)
	}
	if got := logReads.Load(); got <= baseLogReads {
		t.Fatalf("the post-close wake never log.read the board — the loop was never live")
	}
}

// TestSeatWindowOpenPersistErrorStillYields: a persist failure (the
// state directory is read-only) must not strand the external tool
// behind the daemon's warm controller: the window arms in memory
// (fail-closed), the open runs the yield anyway, and the reply is the
// honest server-class error saying the disk state is stale — with
// zero board ops across the whole crossing.
func TestSeatWindowOpenPersistErrorStillYields(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the read-only directory trick is POSIX-only")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := testutil.ShortSockDir(t)
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	e := newSeatBGEnv(t, filepath.Join(ro, "seat-window.json"), "", mkBoard(seatB1, "b1.local"))
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1)

	baseOps, baseDials := opCount(e, seatB1), e.dialedTCP(seatB1)
	rep, _ := c.call(1, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 60000})
	em := errOf(t, rep)
	if asStr(em["class"]) != "server" || !strings.Contains(asStr(em["msg"]), "on-disk state is stale") {
		t.Fatalf("window_open over a read-only state dir: %#v, want the server-class stale-disk error", em)
	}
	if !e.fakes[seatB1].Dead() {
		t.Fatal("the warm controller survived the persist-failed window_open — the external tool would sit blocked behind it")
	}
	if got := opCount(e, seatB1); got != baseOps {
		t.Fatalf("persist-failed window_open crossed the board: %d ops, want 0", got-baseOps)
	}
	if got := e.dialedTCP(seatB1); got != baseDials {
		t.Fatalf("persist-failed window_open dialed the board: %d dials, want 0", got-baseDials)
	}
	// fail-closed: the in-memory gate is armed and enforcing
	st := callRes(t, c, 2, map[string]any{"type": "window_status"})
	if got := asInt(st["active"]); got != 1 {
		t.Fatalf("window_status active = %d, want 1 (fail-closed)", got)
	}
	rep, _ = c.call(3, map[string]any{"type": "eval", "board": seatB1, "holder": "h1", "code": "return 1"})
	if asStr(asMap(rep["error"])["class"]) != "busy" {
		t.Fatalf("eval under the persist-failed window: %#v, want the busy refusal", rep["error"])
	}
}

// TestSeatWindowBlocksLeaseTeardown: a lease ending while the window
// holds the board (the expiry reaper's shape) ends host-side only —
// no route-pin sweep, no disarm ops, no session.reset, no dial.
func TestSeatWindowBlocksLeaseTeardown(t *testing.T) {
	e := newSeatBGEnv(t, "", "", mkBoard(seatB1, "b1.local"))
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1)

	wantSeatWindow(t, c, 1, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 60000})
	// a redialable link: without the guard the teardown would dial and
	// cross session.reset; with it the board never hears about the
	// lease ending.
	reviveFake(e.fakes[seatB1])

	baseOps, baseDials := opCount(e, seatB1), e.dialedTCP(seatB1)
	// a stale route pin the windowed skip must still clear host-side
	// (the same clear the full teardown path runs): pin it, then check
	// it died with the lease.
	dbPin, ok := e.srv.lookupSupervisorBoard(seatB1)
	if !ok {
		t.Fatalf("board %s has no supervisor to pin a route on", seatB1)
	}
	e.srv.mu.Lock()
	dbPin.routePin = "198.18.9.9:3333"
	e.srv.mu.Unlock()
	if err := e.srv.leaseTeardown(context.Background(), seatB1, "h1", []int{1}); err != nil {
		t.Fatalf("leaseTeardown under a window: %v, want the clean nil skip", err)
	}
	e.srv.mu.Lock()
	pin := dbPin.routePin
	e.srv.mu.Unlock()
	if pin != "" {
		t.Fatalf("route pin %q survived the windowed teardown skip, want cleared", pin)
	}
	for _, call := range e.fakes[seatB1].got()[baseOps:] {
		if call.op == "session.reset" {
			t.Fatalf("lease teardown crossed session.reset on the windowed board")
		}
	}
	if got := opCount(e, seatB1); got != baseOps {
		t.Fatalf("lease teardown crossed the windowed board: %d ops, want 0", got-baseOps)
	}
	if got := e.dialedTCP(seatB1); got != baseDials {
		t.Fatalf("lease teardown dialed the windowed board %d times, want 0", got-baseDials)
	}
}

// TestSeatWindowPreventsShutdownIfIdle: an active window is
// maintenance-in-progress — the idle handoff census counts it as busy
// (shutdown:false, seat_windows:1) and never arms the handoff timer;
// closing the window lets the same ask stand the daemon down.
func TestSeatWindowPreventsShutdownIfIdle(t *testing.T) {
	seam := installIdleSeam(t)
	e := newSeatBGEnv(t, "", "", mkBoard(seatB1, "b1.local"))
	c := dialSock(t, e.sock)
	waitConns(t, e.srv, 1)
	waitSeatSettled(t, e, seatB1)

	wantSeatWindow(t, c, 1, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 60000, "reason": "bench"})

	rep, _ := c.call(2, map[string]any{"type": "shutdown_if_idle"})
	r := resOf(t, rep)
	if asBool(r["shutdown"]) || !asBool(r["busy"]) {
		t.Fatalf("shutdown_if_idle under a window: %#v, want the busy refusal", r)
	}
	if got := asInt(r["seat_windows"]); got != 1 {
		t.Fatalf("seat_windows = %v, want 1 (%#v)", r["seat_windows"], r)
	}
	if got := asInt(r["clients"]); got != 0 {
		t.Fatalf("clients = %v, want 0 (the sole connection is the caller's own)", got)
	}
	if got := asInt(r["leases"]); got != 0 {
		t.Fatalf("leases = %v, want 0", got)
	}
	if got := asInt(r["captures"]); got != 0 {
		t.Fatalf("captures = %v, want 0", got)
	}
	if fn, _, n := seam.armed(); fn != nil || n != 0 {
		t.Fatal("a window-busy refusal armed the handoff timer")
	}
	assertNoIdleExit(t, e.srv, 150*time.Millisecond)

	// the window closes: the handoff promise fires.
	if rep, _ := c.call(3, map[string]any{"type": "window_close", "board": seatB1}); asMap(rep["error"]) != nil {
		t.Fatalf("window_close: %v", rep["error"])
	}
	rep, _ = c.call(4, map[string]any{"type": "shutdown_if_idle"})
	r = resOf(t, rep)
	if !asBool(r["shutdown"]) {
		t.Fatalf("shutdown_if_idle after window_close: %#v, want shutdown:true", r)
	}
	fn, _, n := seam.armed()
	if fn == nil || n != 1 {
		t.Fatal("the idle ask never armed exactly one handoff timer")
	}
	fn()
	select {
	case <-e.srv.IdleExited():
	case <-time.After(2 * time.Second):
		t.Fatal("IdleExited never closed after the handoff fired")
	}
}

// TestSeatWindowWarmControllerRecheckUnderConnectMu: the dial-time
// defense in depth. (a) the seam itself — warmController refuses a
// windowed board under connectMu before any dial or warm reuse;
// (b) the race it exists for — an eval that passed the process() gate
// in the last instant before window_open persisted, already queued on
// connectMu, still refuses busy once the mutex grants it (the yield's
// no-redial promise holds at the last seam), and the board is fully
// reachable again after the window closes.
func TestSeatWindowWarmControllerRecheckUnderConnectMu(t *testing.T) {
	e := newSeatBGEnv(t, "", "", mkBoard(seatB1, "b1.local"), mkBoard(seatB2, "b2.local"))
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1, seatB2)

	// (a) the seam: the board's controller can never be warmed while
	// the window holds it.
	wantSeatWindow(t, c, 1, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 60000})
	reviveFake(e.fakes[seatB1]) // a redial would find a live board
	b, ok := e.srv.lookupExact(seatB1)
	if !ok {
		t.Fatalf("board %s missing from the registry", seatB1)
	}
	baseDials := e.dialedTCP(seatB1)
	_, err := e.srv.warmController(context.Background(), b)
	if err == nil {
		t.Fatal("warmController under a window: nil error, want the busy refusal")
	}
	var rpc *RPCError
	if !errors.As(err, &rpc) || rpc.Class != "busy" || !strings.Contains(err.Error(), "expires_at") {
		t.Fatalf("warmController under a window: err = %v, want a class-busy refusal naming the expiry", err)
	}
	if got := e.dialedTCP(seatB1); got != baseDials {
		t.Fatalf("warmController dialed the windowed board %d times, want 0", got-baseDials)
	}

	// (b) the race. Close (a)'s window, lease the board (a TCP lease
	// dials nothing), then park an eval behind a held connectMu: it
	// passes the open gate and queues where warmController would run.
	if rep, _ := c.call(2, map[string]any{"type": "window_close", "board": seatB1}); asMap(rep["error"]) != nil {
		t.Fatalf("window_close: %v", rep["error"])
	}
	if rep, _ := c.call(3, map[string]any{"type": "lease", "board": seatB1, "holder": "h1"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease: %v", rep["error"])
	}
	db, ok := e.srv.lookupSupervisorBoard(seatB1)
	if !ok {
		t.Fatalf("board %s has no supervisor", seatB1)
	}
	db.connectMu.Lock() // the in-flight connect the request queues behind
	baseOps, baseDials := opCount(e, seatB1), e.dialedTCP(seatB1)
	evalDone := make(chan map[string]any, 1)
	go func() {
		rep, _ := c.call(10, map[string]any{"type": "eval", "board": seatB1, "holder": "h1", "code": "return 1"})
		evalDone <- rep
	}()
	// the eval's walk from the socket read to warmController is
	// gate-then-mutex with nothing else blocking; 100ms is three
	// orders beyond it. Even if the scheduler stalls past it, the gate
	// itself refuses instead — the same observable.
	time.Sleep(100 * time.Millisecond)

	// window_open on a second connection: it persists the window FIRST
	// (the gate arms), then its yield queues behind the held connectMu.
	// force: the eval's lease is live and the open must take the board.
	c2 := dialSock(t, e.sock)
	winDone := make(chan map[string]any, 1)
	go func() {
		rep, _ := c2.call(20, map[string]any{"type": "window_open", "board": seatB1, "ttl_ms": 60000, "force": true})
		winDone <- rep
	}()
	// the persisted window is observable from a third connection
	// without ever touching connectMu.
	c3 := dialSock(t, e.sock)
	deadline := time.Now().Add(3 * time.Second)
	for {
		rep, _ := c3.call(30, map[string]any{"type": "window_status"})
		if asInt(resOf(t, rep)["active"]) >= 1 {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatal("window_open never persisted the window")
		}
		time.Sleep(10 * time.Millisecond)
	}
	db.connectMu.Unlock() // the queued eval meets the armed window

	rep := <-evalDone
	em := errOf(t, rep)
	if asStr(em["class"]) != "busy" || !strings.Contains(asStr(em["msg"]), seatB1) {
		t.Fatalf("in-flight eval under a window: %#v, want the busy refusal naming the board", em)
	}
	if got := opCount(e, seatB1); got != baseOps {
		t.Fatalf("in-flight eval crossed the windowed board: %d ops, want 0", got-baseOps)
	}
	if got := e.dialedTCP(seatB1); got != baseDials {
		t.Fatalf("in-flight eval dialed the windowed board %d times, want 0", got-baseDials)
	}
	if wrep := <-winDone; asMap(wrep["error"]) != nil {
		t.Fatalf("window_open: %v", wrep["error"])
	}

	// the refusal was the window, not a wedged seam: closed, the board
	// answers again (the force drop ended the lease — lease it fresh).
	reviveFake(e.fakes[seatB1])
	if rep, _ := c.call(40, map[string]any{"type": "window_close", "board": seatB1}); asMap(rep["error"]) != nil {
		t.Fatalf("window_close: %v", rep["error"])
	}
	if rep, _ := c.call(41, map[string]any{"type": "lease", "board": seatB1, "holder": "h1"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease after window_close: %v", rep["error"])
	}
	if rep, _ := c.call(42, map[string]any{"type": "eval", "board": seatB1, "holder": "h1", "code": "return 1"}); asMap(rep["error"]) != nil {
		t.Fatalf("eval after window_close: %v", rep["error"])
	}
}

// TestSeatWindowHLeaseUSBRecheck: the lease USB branch's dial-seam
// re-check. A lease that passed the process() gate, acquired the board,
// and queued behind a held connectMu (window_open persisted while it
// waited) refuses class busy at the seam with ZERO USB dial — and the
// lease the branch had acquired is dropped WITHOUT teardown (the route
// pin dying with it, release's pattern), so the board is free the
// moment the window closes.
func TestSeatWindowHLeaseUSBRecheck(t *testing.T) {
	e := newSeatBGEnv(t, "", "", mkBoard(seatB1, "b1.local"))
	c := dialSock(t, e.sock)
	waitSeatSettled(t, e, seatB1)

	db, ok := e.srv.lookupSupervisorBoard(seatB1)
	if !ok {
		t.Fatalf("board %s has no supervisor", seatB1)
	}
	db.connectMu.Lock() // the in-flight connect the lease queues behind
	leaseDone := make(chan error, 1)
	go func() {
		_, err := e.srv.hLease(context.Background(), nil, &Request{Board: seatB1, Holder: "h1", Transport: "usb"})
		leaseDone <- err
	}()
	// the lease's walk from resolve to the connectMu queue is
	// acquire-then-park with nothing else blocking; 100ms is three
	// orders beyond it (the warmController race test's precedent).
	time.Sleep(100 * time.Millisecond)
	if _, leased := e.srv.leases.Session(seatB1); !leased {
		t.Fatal("the parked lease never acquired the board — the seam's drop could never run")
	}
	// the window arms while the lease is parked. Opened store-direct,
	// no force: an RPC window_open would need force over the live
	// lease and drop it ITSELF — here the SEAM's own drop is what must
	// run once the mutex grants.
	if _, err := e.srv.seatWindows.Open(seatB1, false, time.Hour, "bench", false); err != nil {
		t.Fatalf("seat window open: %v", err)
	}
	db.connectMu.Unlock()

	err := <-leaseDone
	var rpc *RPCError
	if !errors.As(err, &rpc) || rpc.Class != "busy" || !strings.Contains(err.Error(), "expires_at") {
		t.Fatalf("lease at the dial seam under a window: err = %v, want a class-busy refusal naming the expiry", err)
	}
	if got := e.dialedUSB(seatB1); got != 0 {
		t.Fatalf("the seam dialed the windowed board's CDC %d times, want 0", got)
	}
	// the seam dropped the lease it had acquired (host-side only) and
	// the route pin died with it.
	if _, leased := e.srv.leases.Session(seatB1); leased {
		t.Fatal("the refused lease is still held — the seam's drop-without-teardown never ran")
	}
	e.srv.mu.Lock()
	pin := db.routePin
	e.srv.mu.Unlock()
	if pin != "" {
		t.Fatalf("route pin %q survived the seam's refusal, want cleared", pin)
	}

	// the refusal was the window, not a wedged seam: closed, the same
	// USB lease succeeds and dials exactly once.
	if rep, _ := c.call(2, map[string]any{"type": "window_close", "board": seatB1}); asMap(rep["error"]) != nil {
		t.Fatalf("window_close: %v", rep["error"])
	}
	if rep, _ := c.call(3, map[string]any{"type": "lease", "board": seatB1, "holder": "h1", "transport": "usb"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease after window_close: %v", rep["error"])
	}
	if got := e.dialedUSB(seatB1); got != 1 {
		t.Fatalf("USB lease after window_close dialed %d times, want 1", got)
	}
}

// TestSeatWindowOTALaneRecheck: the OTA lane's dial-seam re-check. An
// ota crossing that passed the process() gate and queued behind a held
// connectMu (window_open persisted while it waited) refuses class busy
// at the seam — zero fresh connects, zero warm reuse (a warm controller
// is live here, so a missing guard would ride it and return nil) — and
// the lane answers the warm controller again once the window closes.
func TestSeatWindowOTALaneRecheck(t *testing.T) {
	e := newSeatBGEnv(t, "", "", mkBoard(seatB1, "b1.local"))
	waitSeatSettled(t, e, seatB1)

	db, ok := e.srv.lookupSupervisorBoard(seatB1)
	if !ok {
		t.Fatalf("board %s has no supervisor", seatB1)
	}
	db.connectMu.Lock()
	laneDone := make(chan error, 1)
	go func() {
		_, err := e.srv.otaLane(context.Background(), seatB1)
		laneDone <- err
	}()
	time.Sleep(100 * time.Millisecond)
	select {
	case err := <-laneDone:
		t.Fatalf("otaLane returned before the mutex granted it: %v", err)
	default:
	}
	if _, err := e.srv.seatWindows.Open(seatB1, false, time.Hour, "bench", false); err != nil {
		t.Fatalf("seat window open: %v", err)
	}
	db.connectMu.Unlock()

	err := <-laneDone
	var rpc *RPCError
	if !errors.As(err, &rpc) || rpc.Class != "busy" || !strings.Contains(err.Error(), "expires_at") {
		t.Fatalf("otaLane under a window: err = %v, want a class-busy refusal naming the expiry", err)
	}
	if got := e.dialedTCP(seatB1); got != 1 {
		t.Fatalf("otaLane dialed the windowed board %d times, want the audit's 1 only", got)
	}
	if got := opCount(e, seatB1); got != seatAuditOps {
		t.Fatalf("otaLane crossed the windowed board: %d ops, want the audit's %d only", got, seatAuditOps)
	}

	// the refusal was the window, not a wedged seam: closed, the lane
	// answers the warm controller without a new dial.
	if _, _, _, err := e.srv.seatWindows.Close(seatB1, false); err != nil {
		t.Fatalf("seat window close: %v", err)
	}
	ctl, err := e.srv.otaLane(context.Background(), seatB1)
	if err != nil || ctl == nil {
		t.Fatalf("otaLane after window_close: ctl=%v err=%v, want the warm controller", ctl, err)
	}
	if got := e.dialedTCP(seatB1); got != 1 {
		t.Fatalf("otaLane redialed after window_close: %d dials, want still 1 (warm reuse)", got)
	}
}

// TestSeatWindowProvisionLaneRecheckUnderConnectMu: the provision
// lane's second, under-connectMu re-check. A lane call that passed the
// entry check and queued behind a held connectMu (window_open persisted
// while it waited) is refused by the SEAM — the entry check had already
// let it past — with zero CDC dial; the lane provisions normally again
// once the window closes.
func TestSeatWindowProvisionLaneRecheckUnderConnectMu(t *testing.T) {
	// provision disabled (no vault): the startup sweep stands down, so
	// nothing but this test's own direct lane calls can ever dial.
	e := newSeatBGEnv(t, "", "", usbBoard(seatB2))
	b, ok := e.srv.lookupExact(seatB2)
	if !ok {
		t.Fatalf("board %s missing from the registry", seatB2)
	}
	db := e.srv.supervisor(b)
	db.connectMu.Lock()
	laneDone := make(chan error, 1)
	go func() {
		_, err := e.srv.provisionLane(context.Background(), seatB2)
		laneDone <- err
	}()
	// the entry check runs BEFORE the queue point: 100ms in, the call
	// has passed it (no window yet) and is parked on the mutex — an
	// early return here would mean the ENTRY check refused, not the
	// seam.
	time.Sleep(100 * time.Millisecond)
	select {
	case err := <-laneDone:
		t.Fatalf("provisionLane returned before the mutex granted it: %v", err)
	default:
	}
	if _, err := e.srv.seatWindows.Open(seatB2, false, time.Hour, "bench", false); err != nil {
		t.Fatalf("seat window open: %v", err)
	}
	db.connectMu.Unlock()

	err := <-laneDone
	if err == nil || !strings.Contains(err.Error(), "seat window active") {
		t.Fatalf("provisionLane at the seam under a window: err = %v, want the seat window active refusal", err)
	}
	if got := e.dialedUSB(seatB2); got != 0 {
		t.Fatalf("the seam dialed the windowed board's CDC %d times, want 0", got)
	}
	if got := usbOpCount(e, seatB2); got != 0 {
		t.Fatalf("the seam crossed the windowed board: %d ops, want 0", got)
	}

	// the refusal was the window, not a wedged seam: closed, the same
	// call dials and answers the lane.
	if _, _, _, err := e.srv.seatWindows.Close(seatB2, false); err != nil {
		t.Fatalf("seat window close: %v", err)
	}
	ctl, err := e.srv.provisionLane(context.Background(), seatB2)
	if err != nil || ctl == nil {
		t.Fatalf("provisionLane after window_close: ctl=%v err=%v, want the lane controller", ctl, err)
	}
	if got := e.dialedUSB(seatB2); got != 1 {
		t.Fatalf("provisionLane after window_close dialed %d times, want 1", got)
	}
}
