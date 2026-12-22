package server

// provision.go — the zero-ritual provisioner's server half (the
// credential zero-ritual flow): the sweep that considers every
// CDC-sighted board after each
// discovery refresh (and once after the startup audit), the gentle USB
// lane over the daemon's own supervisor plumbing, the provision_state
// derivation feeding boardView, and the board.provisioned event (the
// board.reboot family's sibling — zero secret fields). The
// USB-sighting reconcile rides the same sweep: a provisioned board is
// considered too (once per sighting, over the observer lane below),
// and every USB-sighted board is reported to the provisioner's
// ObserveUSB so a board that left USB and came back re-reconciles.
//
// THE CDC RULE (the CDC contact discipline, as amended by the USB no-reset default): the
// CDC open is no-reset now (the board's live session is preserved),
// but the contact discipline is unchanged — a board the daemon knows
// carries credentials is ZERO-CONTACT for the SETUP flow (the cred-less
// knowledge without touching comes from a hello sighting or a live
// mDNS source; internal/creds guards it with dial-counter tests). A
// leased board is the holder's for the SETUP flow: the cred-less path
// skips leased boards (a crossing under their session — let alone the
// one-shot reset fallback's reboot — is never the daemon's to cause).
// The reconcile lane is deliberately exempt from both halves: it
// disturbs nothing (observer role, read-only status first, a PSK write
// the USB authority licenses regardless of role), so leased and
// cred-present boards are still considered — "the PSK is wrong, so
// plug it in over USB" happens most often while a holder is watching.
// The kill-switch
// (Opts.DisableProvision, default OFF = provisioning enabled per the
// spec's on-by-default rule) stands the whole flow down.
//
// THE OBSERVER LANE (provisionObserverLane): the reconcile's USB lane
// reuses the warm CDC controller VERBATIM when the warm link IS the
// CDC (no hello — an observer hello on a controller connection would
// release the slot and demote the holder's session; the lane's Hello
// refuses structurally), and otherwise opens an INDEPENDENT temporary
// CDC connection through Server.usbLaneDial: never
// Supervisor.connectUSB (that route yields and closes a warm TCP
// controller and adopts the link — exactly the disturbance the
// reconcile must not cause), never tapped, never a transport route
// switch, never a board.transport event, released exactly once at the
// crossing's end.
//
// Host-side no-log discipline: this file logs op names and outcomes
// only. wifi.setup carries the WiFi PSK and sec.psk_write the device
// PSK over the wire — neither ever reaches a log line (the server
// tests assert the whole daemon log buffer against the material).

import (
	"context"
	"fmt"
	"time"

	"xuansi/internal/board"
	"xuansi/internal/creds"
	"xuansi/internal/discover"
	"xuansi/internal/replclient"
)

// provisionBound is one Consider run's ceiling: the CDC open's drain
// window (4.5s) + hello + the two provisioning ops + the 30s
// association wait, with margin.
const provisionBound = 90 * time.Second

// provisionSweep considers every CDC-sighted board — leased boards
// included (the reconcile lane is non-disturbing; the cred-less SETUP
// path still refuses them through Sight.Leased). Called from the
// refresh loop and once after the startup audit — the
// plug-in-and-it-works entry point. Each consideration runs in its own
// goroutine (a CDC open must never block the refresh loop); the
// provisioner's own per-board busy lock collapses overlapping sweeps.
// After the loop, the sweep reports the USB-sighted set once: a board
// that left USB drops its reconcile memo (ObserveUSB), so its next
// appearance reconciles again.
func (s *Server) provisionSweep(ctx context.Context) {
	if s.opts.DisableProvision {
		return
	}
	usbSeen := make([]string, 0, 8)
	for _, b := range s.reg.Snapshot() {
		if !hasSource(b, discover.SourceUSB) {
			continue // the zero-ritual serves physically-present boards
		}
		usbSeen = append(usbSeen, b.MAC6)
		// the seat window's background guard: a windowed board belongs
		// to an external tool — no CDC open, no setup crossing, not
		// even the gentle no-reset lane, and no reconcile either. The
		// sweep is periodic, so the skip is silent (a log per refresh
		// tick would only be noise).
		if _, blocked := s.seatWindowBlocked(b.MAC6); blocked {
			s.noteWindowed(b.MAC6, true)
			continue
		}
		// The windowed→not-windowed edge since the previous sweep: the
		// window ended without any close request reaching this daemon
		// (the TTL prunes lazily — only the sweep observes it), so the
		// board's bookkeeping is stale evidence. The drop lands BEFORE
		// the crossing goroutine below fires — a drop that raced a
		// fresh memo would spend a second crossing on one sighting.
		if s.noteWindowed(b.MAC6, false) && s.prov != nil {
			s.prov.NoteWindowExit(b.MAC6)
		}
		// A leased board is no longer skipped outright: the reconcile
		// lane is non-disturbing (observer role, zero session contact),
		// and a lease holder watching is exactly the "PSK is wrong, so
		// plug it in" moment. The cred-less SETUP path still skips
		// leased boards — that decision rides the Sight (Leased) into
		// the provisioner, which owns both paths' guards.
		mac6, sight := b.MAC6, s.sightOf(b)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			sctx, cancel := context.WithTimeout(ctx, provisionBound)
			defer cancel()
			s.prov.Consider(sctx, mac6, sight)
		}()
	}
	// once per sweep: the USB sighting set. A board that vanished from
	// USB (unplug, re-enumeration) drops its reconcile memo here.
	s.prov.ObserveUSB(usbSeen...)
	// the windowed record stays small: a board that left USB leaves it
	// (ObserveUSB already dropped its bookkeeping; a returning board
	// starts fresh).
	s.pruneWindowed(usbSeen)
}

// noteWindowed records one board's seat-window verdict for THIS sweep
// and answers whether the PREVIOUS sweep saw it windowed — the
// windowed→not-windowed edge that re-arms the reconcile bookkeeping
// for a window no close request ever ended (the TTL prunes lazily;
// only the sweep observes it). windowedMu is a leaf lock: nothing
// under it takes any other lock, and the sweep (the refresh loop, the
// startup path, the tests) is its only writer.
func (s *Server) noteWindowed(mac6 string, windowed bool) (wasWindowed bool) {
	s.windowedMu.Lock()
	defer s.windowedMu.Unlock()
	was := s.windowedLast[mac6]
	if windowed {
		s.windowedLast[mac6] = true
	} else {
		delete(s.windowedLast, mac6)
	}
	return was
}

// pruneWindowed drops the windowed record of every board that is no
// longer USB-sighted (the record tracks sweep-to-sweep edges of
// present boards only).
func (s *Server) pruneWindowed(usbSeen []string) {
	seen := make(map[string]bool, len(usbSeen))
	for _, m := range usbSeen {
		seen[m] = true
	}
	s.windowedMu.Lock()
	defer s.windowedMu.Unlock()
	for m := range s.windowedLast {
		if !seen[m] {
			delete(s.windowedLast, m)
		}
	}
}

// sightOf reads everything the daemon knows about one board WITHOUT
// touching it — the guard's whole evidence (creds.Sight): the hello
// sighting's credential and channel-security words, a live mDNS
// source, and the lease manager's verdict (the cred-less path's skip
// input).
func (s *Server) sightOf(b discover.Board) creds.Sight {
	st := creds.Sight{WifiLive: hasSource(b, discover.SourceMDNS)}
	if b.Hello != nil {
		st.Sighted = true
		if ssid, ok := b.Hello.Net["ssid"].(string); ok {
			st.SSID = ssid
		}
		st.Sec = b.Hello.Sec
	}
	_, st.Leased = s.leases.Session(b.MAC6)
	return st
}

// provisionStateOf derives the board face's provision_state (the provision face's states)
// from the zero-contact sight and the LIVE vault (the CLI can arm it
// any moment). "" = honestly absent (never sighted). A vault read
// failure is vault-error once the sighting is cred-less — NOT
// vault-empty: only a broken creds.json errors Load (the pairwise
// vault reads no key files here — the per-board keys generate on
// first need, and a corrupt one is named in the log at its use, never
// a state on this face).
func (s *Server) provisionStateOf(b discover.Board) creds.State {
	v, err := creds.Load(s.vaultDir)
	return creds.StateOf(s.sightOf(b), creds.VaultHealth{WiFi: err == nil && v.WiFiPresent(), Err: err})
}

// provisionLane answers the board's USB lane — the no-reset CDC open
// (the CDC contact discipline, as amended by the USB no-reset default: the open keeps the
// board's live session, so even the setup-state crossing preserves
// whatever the board holds; only an unresponsive board would trip the
// supervisor's one-shot reset fallback, disclosed through the returned
// rebooted flag which the setup flow may log but never hides). A live
// warm controller is REUSED instead (no new open — strictly gentler);
// a dead one is redialed over CDC. The returned board.Controller's
// hellos enrich the registry so the sighting (and provision_state)
// track the crossing.
func (s *Server) provisionLane(ctx context.Context, mac6 string) (creds.Board, error) {
	// the seat window's lane guard: refuse at entry — BEFORE the
	// registry lookup and long before any CDC open — so a windowed
	// board is never dialed, warm or cold. The sweep skips windowed
	// boards on every pass; this entry check also covers a window
	// opened after the sweep's pass (or any direct lane caller).
	if w, blocked := s.seatWindowBlocked(mac6); blocked {
		return nil, fmt.Errorf("board %s: provision lane refused: seat window active (scope %s, expires_at %s)",
			mac6, w.Scope, w.ExpiresAt.UTC().Format(time.RFC3339))
	}
	b, ok := s.lookupExact(mac6)
	if !ok {
		return nil, fmt.Errorf("board %s: %w", mac6, errSourceGone)
	}
	db := s.supervisor(b)
	db.connectMu.Lock()
	defer db.connectMu.Unlock()
	// the connect-mutex re-check (warmController's pattern): a lane
	// call that passed the entry check above in the last instant
	// before window_open persisted is queued HERE behind connectMu —
	// the gate armed while it waited — so the seam refuses too, with
	// zero CDC dial (warm or cold). Same message shape as the entry
	// refusal: the caller cannot tell which check fired, only that the
	// window owns the board.
	if w, blocked := s.seatWindowBlocked(mac6); blocked {
		return nil, fmt.Errorf("board %s: provision lane refused: seat window active (scope %s, expires_at %s)",
			mac6, w.Scope, w.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if ctl := db.sup.Client(); ctl != nil {
		return enrichLane{Controller: ctl, s: s, mac6: mac6}, nil
	}
	if err := s.preflightSource(mac6); err != nil {
		return nil, err
	}
	ctl, rebooted, err := db.sup.ConnectUSB(ctx)
	if err != nil {
		return nil, err
	}
	if rebooted {
		s.logf("server: board %s: provision lane's unresponsive board needed the one-shot reset fallback (board REBOOTED) — setup continues on the fresh session", mac6)
	}
	s.tap(mac6, db, ctl)
	return enrichLane{Controller: ctl, s: s, mac6: mac6}, nil
}

// provisionObserverLane answers the reconcile path's USB lane — the
// non-disturbing half of this file's contract: the warm controller is
// REUSED verbatim when it is the CDC link (the tty's TIOCEXCL means
// an independent open of the same device would EBUSY anyway, and the
// lane never re-hellos it), and otherwise an INDEPENDENT temporary CDC
// connection opens through Server.usbLaneDial — never
// Supervisor.connectUSB (that route yields and closes a warm TCP
// controller and adopts the link), never tapped, never a route
// switch, never a board.transport event, never closing an existing
// TCP controller. The two seat-window checks and the connectMu
// discipline are provisionLane's own.
func (s *Server) provisionObserverLane(ctx context.Context, mac6 string) (creds.Board, error) {
	// the seat window's lane guard: refuse at entry — BEFORE the
	// registry lookup and long before any CDC open — so a windowed
	// board is never dialed, warm or cold (provisionLane's rule; the
	// reconcile is every bit as subject to the external tool's
	// ownership).
	if w, blocked := s.seatWindowBlocked(mac6); blocked {
		return nil, fmt.Errorf("board %s: provision lane refused: seat window active (scope %s, expires_at %s)",
			mac6, w.Scope, w.ExpiresAt.UTC().Format(time.RFC3339))
	}
	b, ok := s.lookupExact(mac6)
	if !ok {
		return nil, fmt.Errorf("board %s: %w", mac6, errSourceGone)
	}
	db := s.supervisor(b)
	db.connectMu.Lock()
	defer db.connectMu.Unlock()
	// the connect-mutex re-check (provisionLane's pattern): a lane
	// call that passed the entry check above in the last instant
	// before window_open persisted is queued HERE behind connectMu —
	// the gate armed while it waited — so this seam refuses too, with
	// zero CDC dial (warm or cold). Same message shape as the entry
	// refusal: the caller cannot tell which check fired, only that the
	// window owns the board.
	if w, blocked := s.seatWindowBlocked(mac6); blocked {
		return nil, fmt.Errorf("board %s: provision lane refused: seat window active (scope %s, expires_at %s)",
			mac6, w.Scope, w.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if db.sup.ClientIsUSB() {
		if ctl := db.sup.Client(); ctl != nil {
			// the warm controller IS the CDC link: reuse it verbatim.
			// No hello — the connection is already identified, and an
			// observer hello would release the controller slot and
			// demote the holder's session (warmObserverLane refuses
			// structurally). sec.psk_status is read-only and USB
			// carries the authority for the PSK ops — no role needed.
			return warmObserverLane{enrichLane{Controller: ctl, s: s, mac6: mac6}}, nil
		}
		// the warm CDC link died between the two reads: fall through
		// to the independent lane (the corpse's close is the
		// supervisor's own redial business, never this lane's).
	}
	if b.USBPath == "" {
		return nil, fmt.Errorf("board %s: no USB path for the reconcile lane: %w", mac6, board.ErrNoDialEndpoint)
	}
	if err := s.preflightSource(mac6); err != nil {
		return nil, err
	}
	ctl, err := s.usbLaneDial(ctx, b)
	if err != nil {
		return nil, err
	}
	// The temporary lane OWNS this connection: released exactly once
	// at the crossing's end (tempUSBLane.Release), never adopted by
	// the supervisor, never tapped.
	return tempUSBLane{enrichLane{Controller: ctl, s: s, mac6: mac6}}, nil
}

// warmObserverLane is the reconcile lane over the daemon's warm CDC
// controller. It performs NO hello — structurally: the connection
// already holds the controller slot (its hello history is the
// supervisor's own), and an observer hello on a controller connection
// makes the board RELEASE the slot and demote the connection (the
// firmware's arb hello) — exactly the session disturbance the
// reconcile must never cause. Hello answers an error without sending
// anything to the controller; the sec ops need no role (the USB
// transport is the PSK authority). Not a Releaser: the controller is
// the supervisor's, never the lane's to release.
type warmObserverLane struct {
	enrichLane
}

// Hello refuses — see the type comment. The error is a statement
// about the lane's shape, never about the controller's health.
func (warmObserverLane) Hello(bool, string) (*replclient.HelloInfo, error) {
	return nil, fmt.Errorf("reconcile lane on the warm controller never re-hellos (an observer hello would demote the holder's controller session)")
}

// tempUSBLane is the reconcile lane over an independent temporary CDC
// connection: the lane owns the connection (Releaser), so the
// provisioner hellos it exactly once as observer — the connection
// never takes the controller slot, so closing it needs no yield —
// and Release closes it exactly once at the crossing's end. The
// connection never enters the supervisor: no tap, no route switch, no
// board.transport event.
type tempUSBLane struct {
	enrichLane
}

// Release closes the owned temporary connection — the one and only
// cleanup this lane owes.
func (l tempUSBLane) Release() { _ = l.Controller.Close() }

// usbSourceFunc adapts the provisioner's two server lane functions to
// the creds.Source seam: usb is the cred-less path's lane (the gentle
// no-reset CDC open the supervisor adopts — provisionLane),
// usbObserver the reconcile path's observer lane
// (provisionObserverLane).
type usbSourceFunc struct {
	usb         func(ctx context.Context, mac6 string) (creds.Board, error)
	usbObserver func(ctx context.Context, mac6 string) (creds.Board, error)
}

// USB satisfies creds.Source's cred-less lane.
func (f usbSourceFunc) USB(ctx context.Context, mac6 string) (creds.Board, error) {
	return f.usb(ctx, mac6)
}

// USBObserver satisfies creds.Source's reconcile lane.
func (f usbSourceFunc) USBObserver(ctx context.Context, mac6 string) (creds.Board, error) {
	return f.usbObserver(ctx, mac6)
}

// enrichLane wraps a controller so every hello crossing refreshes the
// registry sighting (post-provisioning, the net section shows the new
// ssid — provision_state flips to ok without waiting for the next tap).
type enrichLane struct {
	board.Controller
	s    *Server
	mac6 string
}

func (w enrichLane) Hello(observer bool, name string) (*replclient.HelloInfo, error) {
	h, err := w.Controller.Hello(observer, name)
	if err == nil && h != nil {
		w.s.reg.Enrich(w.mac6, h)
	}
	return h, err
}

// emitProvisioned broadcasts the board.provisioned event — the provisioned
// synthesized board event (source "board", the board.reboot family):
// kind/board/ssid/ip and NOTHING else. SSID is not classified secret
// (the frozen discipline); the PSK never appears anywhere.
func (s *Server) emitProvisioned(mac6, ssid, ip string) {
	data := map[string]any{
		"kind":  "board.provisioned",
		"board": mac6,
		"ssid":  ssid,
		"ip":    ip,
	}
	s.broadcast(mac6, replclient.Event{Source: "board", Data: data})
	s.logf("server: board %s: board.provisioned event (wifi associated, psk stored — zero secret fields)", mac6)
}
