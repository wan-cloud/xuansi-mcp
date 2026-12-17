package server

// supervision.go — the lease-period link supervisor: while a board
// holds a lease (held or grace), a per-board goroutine watches the
// daemon's controller link and speaks the board.link events.
//
// The three frozen semantics (spec §九 / plan B3):
//
//   - busy ≠ dead: an op in flight IS the liveness probe — while
//     ops > 0 (daemonBoard.ops, the opEnter/opLeave defer pairs
//     wrapped around every outermost op path) the tick skips whole;
//     and an idle link's bounded ping timing out is LOG-ONLY (a
//     wedged board or a busy dispatch queue is not a death) — never
//     a close, never a redial, never an event. The ONLY down
//     verdict is the controller link actually dying.
//   - the loop never reboots a board: the redial is route-aware and
//     USB always rides ConnectUSBNoReset (B4's seam — the strict
//     no-reset open whose unresponsive hello surfaces the honest
//     error, never the one-shot reset fallback). Daemon background
//     activity must never reboot a busy board.
//   - no double billing: board.reboot (noteBootSighting, fired by
//     the tap's hello on a boot_epoch delta) is the sole reboot
//     authority. board.link is pure link state — {kind, state,
//     cause} with the four-value cause taxonomy, never a reboot
//     field — following noteTransport's discipline (its reboot half
//     rides board.reboot the same way).
//
// Lifecycle: started fire-and-forget from hLease's success paths
// (startSupervision — idempotent via the per-board supervising
// flag), self-terminating the tick a lease row (held OR grace)
// stops naming the board. Every sleep also watches Server.Close.

import (
	"context"
	"errors"
	"time"

	"xuansi/internal/board"
	"xuansi/internal/discover"
	"xuansi/internal/replclient"
)

// defaultSupervisionBackoff is the redial retry schedule, capped at
// its last entry: polite to a board mid-reboot (its RPC comes up
// seconds in), bounded so a gone board costs one dial per 8s.
var defaultSupervisionBackoff = []time.Duration{
	time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
}

// supervisionPingDefault bounds the idle liveness ping: the protocol
// table's 2s ping ceiling. A board that cannot answer inside it is
// busy, not dead — log-only, the link untouched.
const supervisionPingDefault = 2 * time.Second

// opEnter/opLeave bracket one request path's board crossings: the
// outermost op function on every lane (boardOpStream, withController,
// the stream/capture/la/ota lanes — see each call site) enters on
// request start and leaves on return, so ops reads the number of
// in-flight request paths currently able to cross the board. The
// supervision loop skips its tick while ops > 0: an op in flight IS
// the liveness probe (busy ≠ dead).
func (db *daemonBoard) opEnter() { db.ops.Add(1) }
func (db *daemonBoard) opLeave() { db.ops.Add(-1) }

// opInFlight reports the in-flight op-crossing count (the loop's
// busy-skip read).
func (db *daemonBoard) opInFlight() int32 { return db.ops.Load() }

// startSupervision arms the per-board supervision goroutine — the
// hLease success-path hook, fire-and-forget, non-blocking and
// error-free. Idempotent: the supervising flag (under s.mu) collapses
// a re-lease while the loop still runs; a loop that exited clears the
// flag, so the next lease re-arms it. A supTick of zero keeps the
// loop off entirely (the hermetic-test default; the serve face arms
// the production cadence). The close guard: never arm after
// Server.Close started — the loop's exit-path re-arm (a grace-frozen
// lease row survives Close for up to GraceTTL) and a late in-flight
// lease RPC would otherwise dial and ping a "closed" board while
// holding wg — and Done() — open forever.
func (s *Server) startSupervision(b discover.Board) {
	if s.supTick <= 0 {
		return
	}
	select {
	case <-s.closed:
		return // the daemon is closed: no new supervision, whatever the lease row says
	default:
	}
	db := s.supervisor(b)
	s.mu.Lock()
	if db.supervising {
		s.mu.Unlock()
		return
	}
	db.supervising = true
	// A NEW loop starts with a clean down-edge memory: this lease has
	// no down window open, so its first establishment stays silent (up
	// closes a down window and nothing else — a stale true from a prior
	// lease's loop would fire a false down on the first nil read).
	db.supLinkUp = false
	s.mu.Unlock()
	s.wg.Add(1)
	go s.superviseLoop(b, db)
}

// superviseLoop is the per-board supervisor: every tick first checks
// the lifecycle (no lease row — held or grace — names the board →
// exit), then the busy skip (ops > 0 → this tick is the op's own),
// then the link verdict. The link verdict is transition-based on the
// loop's up-memory (db.supLinkUp, under s.mu — DELIBERATE closes clear
// it in-flight: a route upgrade's yield, a release-time yield, a
// drift rebuild, a seat-window yield are not link deaths, so the next
// nil read re-baselines silently instead of emitting a false down).
// Client() reads nil for a DEAD warm link (it filters Dead) and for
// no link at all, so a link this loop saw live now reading nil IS the
// Dead verdict — the one and only down criterion. The up event closes
// a down window and nothing else: a first establishment (never seen
// live) stays silent, no up without a matching down.
func (s *Server) superviseLoop(b discover.Board, db *daemonBoard) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		db.supervising = false
		s.mu.Unlock()
		// A lease acquired inside the exit window (between this loop's
		// last check and the flag clear) must not be left unsupervised:
		// re-arm. Only a live lease row restarts anything, so this
		// cannot loop without a lease to serve.
		if s.leaseRowFor(b.MAC6) {
			s.startSupervision(b)
		}
	}()
	tick, backoff, ping := s.supTick, s.supBackoff, s.supPing
	pingTimeouts := 0
	for {
		// the close guard: the loop stands down when the daemon closes,
		// regardless of lease state — a grace-frozen row (agent-gone at
		// the conn drop, reaper stopped at leases.Close) must never keep
		// a closed daemon's supervisor dialing or pinging its board.
		select {
		case <-s.closed:
			return
		default:
		}
		if !s.leaseRowFor(b.MAC6) {
			return // the lease is gone (held or grace): the loop's work is done
		}
		// the seat window's background guard (the keepalive loop's
		// discipline): a windowed board belongs to an external tool —
		// the supervisor neither pings nor dials it, and the lease row
		// that armed this loop dies with the window's force-drop.
		if _, blocked := s.seatWindowBlocked(b.MAC6); blocked {
			if !s.supSleep(tick) {
				return
			}
			continue
		}
		if n := db.opInFlight(); n > 0 {
			// busy ≠ dead: an op in flight IS the liveness probe — skip
			// the tick whole (no ping, no verdict, no event).
			if !s.supSleep(tick) {
				return
			}
			continue
		}
		ctl := cachedClient(s, db)
		if ctl == nil {
			// the down-edge read: the up-memory under s.mu (the yield
			// paths clear it in-flight — a deliberate close is not a
			// death), consumed atomically with the transition.
			s.mu.Lock()
			wasUp := db.supLinkUp
			db.supLinkUp = false
			s.mu.Unlock()
			if wasUp {
				// the down transition (the only emission site): a link
				// this loop saw live is now dead. Pure link state — no
				// reboot fields (board.reboot owns those; the recovery's
				// tap fires it on an epoch delta).
				s.logf("server: board %s: controller link died under the lease — board.link{down,cause:%q}, redialing (route-aware, never a reset)", b.MAC6, linkDownCause)
				s.broadcast(b.MAC6, replclient.Event{Source: "board", Data: map[string]any{
					"kind":  "link",
					"state": "down",
					"cause": linkDownCause,
				}})
			}
			// redial mode: entered from the dead verdict (a down window
			// to close) or from no link at all (never connected, rebuilt
			// away, or deliberately yielded — no down event: there was
			// no up). Returns false when the lease is gone (or the
			// daemon closing) — the loop exits.
			if !s.supRedial(b, db, wasUp, backoff) {
				return
			}
			continue // supRedial's recovery re-baselines the up-memory
		}
		s.mu.Lock()
		// Residual straddle window (benign, one tick): cachedClient's
		// live read and this store are two steps — a drift rebuild that
		// swaps db.sup and clears supLinkUp BETWEEN them loses the clear
		// to this store, so the next tick's nil read emits one down
		// (the recovery's up closes it inside the same window). The
		// yield-clearing sites shrink this window but cannot close it;
		// the pair is truthful about the old link's death and harmless
		// to the lease.
		db.supLinkUp = true // the link is live: the down-edge memory arms
		s.mu.Unlock()
		// live and idle: the liveness ping, bounded. Reply or timeout —
		// a timeout is LOG-ONLY (counted): busy ≠ dead, the link is
		// never closed and no event fires. An answered error is still
		// the board talking (the keepalive sweep's same reading).
		pctx, cancel := context.WithTimeout(context.Background(), ping)
		_, err := ctl.Op(pctx, "ping", nil)
		cancel()
		if err == nil {
			s.noteBoardContact(b.MAC6)
		} else {
			var oe *replclient.OpError
			switch {
			case errors.As(err, &oe):
				s.noteBoardContact(b.MAC6) // an error reply is a crossing
			default:
				// timeout (or a half-open death the next tick's Client()
				// nil will verdict): log-only, the link untouched
				pingTimeouts++
				s.logf("server: board %s: supervision ping unanswered (%d so far) — busy, not dead; link untouched", b.MAC6, pingTimeouts)
			}
		}
		if !s.supSleep(tick) {
			return
		}
	}
}

// linkDownCause is the board.link event's cause for a link death —
// the four-value pathology taxonomy's word for "the op could not
// complete over the link and the daemon will re-establish it" (the
// down window's cause; the closing up event carries the same word,
// the cause that took the link down).
const linkDownCause = "link dead"

// supRedial is the redial mode: route-aware no-reset dials (the dial
// the failed-op re-sight window rides — dialNoReset) under
// connectMu, backoff-capped, retrying until the link recovers or the
// lease is gone. On recovery: the post-recovery resync (the startup
// audit's shape and bound), then the up event — ONLY when it closes a
// down window (downEmitted); a first establishment stays silent. A
// seat-window busy refusal costs zero board contact and rides the
// backoff schedule (the window force-dropped the lease row — the next
// lease check stands down — or the window lifts and the dial
// proceeds).
func (s *Server) supRedial(b discover.Board, db *daemonBoard, downEmitted bool, backoff []time.Duration) bool {
	for i := 0; ; i++ {
		select {
		case <-s.closed:
			return false // the daemon is closing: stand down mid-redial, lease row or not
		default:
		}
		if !s.leaseRowFor(b.MAC6) {
			s.logf("server: board %s: lease gone mid-redial — supervision stands down", b.MAC6)
			return false
		}
		if _, err := s.dialNoReset(context.Background(), b, db); err == nil {
			// the recovery re-baselines the up-memory (the loop's next
			// live read re-arms the down edge)
			s.mu.Lock()
			db.supLinkUp = true
			s.mu.Unlock()
			// the post-recovery resync: re-baseline the world the
			// window may have missed (scripts, pins, wifi), the startup
			// audit's shape — bounded by the audit timeout, under
			// connectMu (serialized with every other connect). The
			// bound is CLOSE-TIED too: a redial that succeeds right
			// before Close enters this resync with a board that stops
			// answering — under a bare Background ctx the wedge holds
			// the loop (and Close's own connectMu wait) for the full
			// audit bound, while serve's settle bar is a fraction of
			// it. Close cuts the budget instead: the watcher cancels
			// the ctx with the daemon, the resync aborts, the loop
			// stands down. This block runs exactly once per supRedial
			// call (the recovery returns right after), so cancel and
			// the watcher's exit are unconditional.
			rctx, cancel := context.WithTimeout(context.Background(), s.opts.AuditTimeout)
			go func() {
				select {
				case <-s.closed:
					cancel()
				case <-rctx.Done():
				}
			}()
			db.connectMu.Lock()
			_, rerr := db.sup.Resync(rctx)
			db.connectMu.Unlock()
			cancel()
			if rerr != nil {
				s.logf("server: board %s: post-recovery resync failed (link is up; the next op re-baselines): %v", b.MAC6, rerr)
			}
			if downEmitted {
				s.logf("server: board %s: controller link recovered — board.link{up,cause:%q}", b.MAC6, linkDownCause)
				s.broadcast(b.MAC6, replclient.Event{Source: "board", Data: map[string]any{
					"kind":  "link",
					"state": "up",
					"cause": linkDownCause,
				}})
			} else {
				s.logf("server: board %s: controller link established (first sight this lease — no down window, no event)", b.MAC6)
			}
			return true
		} else {
			s.logf("server: board %s: supervision redial failed (attempt %d, no reset — the strict no-reset dial): %v", b.MAC6, i+1, err)
		}
		wait := backoff[len(backoff)-1]
		if i < len(backoff) {
			wait = backoff[i]
		}
		if !s.supSleep(wait) {
			return false
		}
	}
}

// dialNoReset is the route-aware no-reset dial shared by the failed-op
// re-sight window (resight) and the supervision redial: under
// connectMu (serialized with every other connect), the route truth
// the lease applied decides the dial — the explicit pin, else the
// live sources — with the unleased-crossing rule (warmController's:
// no CDC dial without a holder's route acceptance). USB rides
// ConnectUSBNoReset (a busy or unresponsive board is NEVER rebooted
// by this dial — the one-shot reset fallback is the request paths'
// alone); TCP rides the supervisor's dial loop behind a source
// preflight (the cold-redial seam's zero-dial refusal when the
// registry shows no live source — a stale endpoint is not worth a
// dial). The seat-window re-check (warmController's invariant: every
// connectMu dial seam re-checks, so no queued crossing can dial a
// windowed board) refuses busy under the mutex. A successful dial is
// tapped (the tap hello sights; board.reboot fires on an epoch
// delta — the reboot disclosure rides board.reboot, never the
// caller's own events), and its route bookkeeping follows
// warmController's contract: a dial that landed a route the board was
// not last known to ride updates db.route and speaks board.transport
// (rebooted:false — a no-reset dial is never a reboot); a same-route
// redial and a first establishment stay silent ("mere redials fire
// nothing").
func (s *Server) dialNoReset(ctx context.Context, b discover.Board, db *daemonBoard) (board.Controller, error) {
	db.connectMu.Lock()
	defer db.connectMu.Unlock()
	// the seat-window dial-seam re-check (warmController's pattern):
	// this crossing passed the top-of-loop checks in the last instant
	// before window_open persisted and queued HERE behind connectMu —
	// the window owns the board; refuse busy with zero dial.
	if w, blocked := s.seatWindowBlocked(b.MAC6); blocked {
		return nil, seatWindowBusyRPC(b.MAC6, w)
	}
	s.mu.Lock()
	pin := db.routePin
	s.mu.Unlock()
	route := decideRoute(b, pin)
	if route == "usb" && pin == "" {
		// the unleased-crossing rule (warmController's): no CDC dial
		// without a holder's route acceptance
		if _, leased := s.leases.Session(b.MAC6); !leased {
			route = "tcp"
		}
	}
	if route != "usb" {
		// the cold-redial preflight (warmController's fast half): a
		// registry with no live source refuses with zero dial — the
		// stale endpoint is not retried every backoff.
		if perr := s.preflightSource(b.MAC6); perr != nil {
			return nil, s.boardFailVerbatim(b.MAC6, perr)
		}
	}
	var ctl board.Controller
	var err error
	if route == "usb" {
		ctl, err = db.sup.ConnectUSBNoReset(ctx)
	} else {
		ctl, err = db.sup.Connect(ctx)
	}
	if err == nil {
		s.tap(b.MAC6, db, ctl) // the tap hello sights (board.reboot fires on an epoch delta)
		s.mu.Lock()
		from := db.route
		if route != from {
			db.route = route
		}
		s.mu.Unlock()
		if from != "" && route != from {
			s.noteTransport(b.MAC6, from, route, false)
		}
	}
	return ctl, err
}

// leaseRowFor reports whether any lease row (held OR grace) names the
// board — the supervision loop's lifecycle gate: the loop lives
// exactly as long as the lease does.
func (s *Server) leaseRowFor(mac6 string) bool {
	for _, ls := range s.leases.Snapshot() {
		if ls.Board == mac6 {
			return true
		}
	}
	return false
}

// supSleep waits d, aborting on daemon Close. False = the loop must
// exit now (Close's wg.Wait must not hang on a supervisor mid-cycle).
func (s *Server) supSleep(d time.Duration) bool {
	if d <= 0 {
		d = time.Millisecond // a zero wait would spin; keep a floor
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-s.closed:
		return false
	}
}
