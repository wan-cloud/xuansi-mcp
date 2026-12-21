package server

// ota.go — the OTA face's server half (protocol v10):
// the ota.push fleet orchestration (internal/ota's Push over the
// daemon's board plumbing) and the ota.status observation request.
// The CDC policy (2026-11-15) lives in the lane adapter below:
// OTA CARGO never crosses USB — a board whose live route is CDC is
// refused for the push, and a cold board dials TCP only (no fallback),
// unlike the lease machinery's route seam. The policy's scope is the
// write/cargo face (it predates the USB no-reset default and stays:
// cargo lanes keep off the CDC route, where a mid-fleet reset open
// would reboot a board under write load): the read-only
// ota.status rides a warm controller of ANY transport (2026-11-23
// — otaWarmLane); only fresh dials stay TCP-only. The fleet push is
// lease-gated (2026-11-23): the pusher must hold every
// pushed board's lease — otaLeaseGate below, force cannot bypass it.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"xuansi/internal/board"
	"xuansi/internal/lease"
	"xuansi/internal/ota"
	"xuansi/internal/replclient"
)

// otaPushCeil is the extra request ceiling ota.push runs with (on top
// of RequestTimeout): the activate leg's bounded 60s reboot-return
// wait plus the transport and dial margins. la_capture's per-seconds
// ceiling precedent (server.go process).
const otaPushCeil = 90 * time.Second

// otaLane answers mac6's CURRENT controller for the OTA face: the live
// warm controller when warm (never a USB one — the policy refusal), a
// fresh TCP dial when the last link died (the activate reboot heals
// here). Unlike warmController there is NO USB fallback: the route
// decision for OTA is TCP-or-refuse, and the reachability precheck
// still runs first (cause "source gone" with zero dial).
func (s *Server) otaLane(ctx context.Context, mac6 string) (ota.Board, error) {
	b, ok := s.lookupExact(mac6)
	if !ok {
		return nil, s.boardFailVerbatim(mac6, fmt.Errorf("board %s: %w", mac6, errSourceGone))
	}
	db := s.supervisor(b)
	// the supervision loop's busy marker (busy ≠ dead): otaLane's OWN
	// connectMu window — the warm reuse or the fresh TCP dial — is one
	// in-flight op, and the defers release it when otaLane RETURNS.
	// The cargo crossings on the lane it hands out are NOT covered:
	// the push (up to 90s, otaPushCeil) runs after the release,
	// uncovered — benign, because the busy-skip is advisory (the worst
	// an uncovered cargo costs is the loop's bounded log-only ping
	// timeouts; a timeout is never a close, a verdict, or an event).
	// Wrap-count note: the busy marker wraps 9 outermost op paths as of
	// this writing (boardOpStream, withController, watch_events, the
	// stream arm and sweep, capture, the two la lanes, and this lane's
	// own window) — an earlier doc figure of 11 overcounted.
	db.opEnter()
	defer db.opLeave()
	db.connectMu.Lock()
	defer db.connectMu.Unlock()
	// the seat window's dial-seam re-check (warmController's pattern):
	// an ota crossing that passed the process() gate in the last
	// instant before window_open persisted is queued HERE behind
	// connectMu — the gate armed while it waited — so the seam refuses
	// busy too: zero dials, zero warm reuse. (The pusher's lease, if
	// any, stays the window_open story: a force open already dropped it
	// without teardown, a plain one refused to open over it — either
	// way this refusal only ends the crossing.)
	if w, blocked := s.seatWindowBlocked(mac6); blocked {
		return nil, seatWindowBusyRPC(mac6, w)
	}
	if ctl := db.sup.Client(); ctl != nil {
		if db.sup.Transport() == "usb" {
			return nil, &RPCError{Class: "server", Msg: fmt.Sprintf(
				"ota: board %s's live route is USB (CDC) — the daemon never crosses CDC for OTA (policy: OTA cargo stays TCP-only); release and re-lease over TCP first", mac6)}
		}
		return ctl, nil
	}
	if err := s.preflightSource(mac6); err != nil {
		return nil, s.boardFailVerbatim(mac6, err)
	}
	ctl, err := db.sup.Connect(ctx) // the supervisor's TCP dial loop — CDC is a separate, deliberately unreached seam
	if err != nil {
		if errors.Is(err, board.ErrControllerSlotHeld) {
			return nil, s.boardFail(mac6, err)
		}
		// The sec-dial verdicts cross as themselves (warmController's
		// shape): a PSK mismatch or a legacy-plaintext refusal keeps
		// its typed chain — the class and hint must reach the RPC face
		// (ota.status's request error) and the push row's story, not a
		// stringified unreachable wrap. The OTA lane is exactly where
		// an agent first meets a Noise board whose key does not match
		// this host's vault (pushing an image).
		if errors.Is(err, replclient.ErrPSKMismatch) || errors.Is(err, ErrLegacyRefused) {
			return nil, s.boardFailVerbatim(mac6, fmt.Errorf("%w: %w", errUnreachable, err))
		}
		return nil, s.boardFail(mac6, fmt.Errorf("%w: %v", errUnreachable, err))
	}
	s.tap(mac6, db, ctl)
	return ctl, nil
}

// otaWarmLane answers mac6's warm controller when one exists — ANY
// transport (2026-11-23): the read-only ota.status observation
// rides a link ALREADY in hand; the 2026-11-15 never-USB policy's
// scope is the OTA cargo (fresh cargo dials stay TCP-only — the
// policy predates the USB no-reset default and stays), and a warm link
// opens nothing — board_op's op ota.status over the same warm USB link
// is the same read, so refusing it was the read/write two-face gap.
// Same accessor pattern as otaLane's top, deliberately WITHOUT the
// transport check. nil when no warm link: the caller falls to otaLane,
// whose TCP-or-refuse policy still owns every fresh dial.
func (s *Server) otaWarmLane(mac6 string) ota.Board {
	if db, ok := s.lookupSupervisorBoard(mac6); ok && db != nil {
		db.connectMu.Lock()
		ctl := db.sup.Client()
		db.connectMu.Unlock()
		if ctl != nil {
			return ctl
		}
	}
	return nil
}

// otaEraGate is the per-board hard refusal: a board THIS daemon has
// sighted at a protocol era older than v10 has no ota.* ops at all —
// force cannot help. An unsighted board (0) passes: the push itself is
// the first sighting (the begin refusal would carry the era honestly
// if the fw is old).
func (s *Server) otaEraGate(mac6 string) string {
	if v := s.protocolVer(mac6); v > 0 && v < 10 {
		return fmt.Sprintf("board reports protocol_ver=%d (sighted by this daemon) — the ota.* face is a v10 overlay; the board's fw must be upgraded before an OTA push (force cannot help)", v)
	}
	return ""
}

// otaOccupants lists the board's occupants a non-forced push refuses
// against: active leases (daemon-side truth) EXCEPT the
// pusher's own — the 2026-11-23 rule turns the own lease from an
// obstruction into the push's authorization (otaLeaseGate holds that
// door; the own line here would refuse the pusher for holding it) —
// running scripts (script.list over the board), and live LA captures
// (la.info's board-side caps — armed or stopped-undisarmed, a reboot
// destroys both). Each line is one disclosure; ota.Push renders the
// refusal and the force override.
func (s *Server) otaOccupants(holder string) func(ctx context.Context, mac6 string, lane ota.Board) []string {
	return func(ctx context.Context, mac6 string, lane ota.Board) []string {
		var out []string
		for _, ls := range s.leases.Snapshot() {
			if ls.Board == mac6 && ls.Holder != holder {
				out = append(out, fmt.Sprintf("lease: holder %q (session %d, since %s)",
					ls.Holder, ls.Session, ls.Since.Format(time.RFC3339)))
			}
		}
		if db, ok := s.lookupSupervisorBoard(mac6); ok {
			sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			if names, err := db.sup.ScriptList(sctx); err == nil && len(names) > 0 {
				out = append(out, "running scripts: "+strings.Join(names, ", "))
			} else if err != nil {
				// the under-disclosure edge: a dying
				// script could go unlisted in the refusal's detail — one
				// log line keeps the broken discovery leg visible.
				s.logf("server: ota.push %s: occupant discovery: script.list failed (%v) — a refused row's detail may under-list running scripts", mac6, err)
			}
			cancel()
		}
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if res, err := lane.Op(sctx, "la.info", map[string]any{}); err == nil {
			if caps, ok := res["caps"].([]any); ok && len(caps) > 0 {
				var nums []string
				for _, c := range caps {
					m, ok := c.(map[string]any)
					if !ok {
						continue
					}
					switch v := m["cap"].(type) {
					case int64:
						nums = append(nums, fmt.Sprintf("cap=%d", v))
					case int:
						nums = append(nums, fmt.Sprintf("cap=%d", v))
					}
				}
				if len(nums) > 0 {
					out = append(out, "la captures board-side: "+strings.Join(nums, ", "))
				}
			}
		} else {
			// same disclosure for the LA leg: a live capture the board
			// could not enumerate stays visible in the log.
			s.logf("server: ota.push %s: occupant discovery: la.info failed (%v) — a refused row's detail may under-list live captures", mac6, err)
		}
		cancel()
		return out
	}
}

// otaLeaseGate is the push's per-board lease gate (2026-11-23:
// the pusher must hold the board's lease — the push
// reboots the board, exactly what a lease guards). It mirrors
// ensureLiveLease's adopt semantics one-for-one (server.go): wherever
// a same-holder eval would pass, the push passes — another holder's
// lease (live or grace) refuses with lease.ErrHeld's text, a grace
// lease of THIS holder is adopted back live first (a failed adopt
// refuses), a mid-teardown entry refuses via Session, and NO lease at
// all refuses with the take-the-lease coaching. The refusal rides the
// per-board row's detail (outcome "refused"); force clears occupants
// refusals only, never this gate (pushBoard's ordering: era gate →
// RequireLease → Conflicts).
func (s *Server) otaLeaseGate(holder string) func(ctx context.Context, mac6 string) error {
	return func(ctx context.Context, mac6 string) error {
		for _, ls := range s.leases.Snapshot() {
			if ls.Board != mac6 {
				continue
			}
			if ls.Holder != holder {
				err := &lease.ErrHeld{Board: ls.Board, Holder: ls.Holder, Since: ls.Since}
				if !ls.GraceDeadline.IsZero() {
					err.GraceExpiry = ls.GraceDeadline
				}
				return err
			}
			if !ls.GraceDeadline.IsZero() {
				if !s.leases.Adopt(holder) {
					return fmt.Errorf("grace TTL expired on board %s (holder %s) — the lease was torn down at adopt; lease it fresh", mac6, holder)
				}
				s.logf("server: ota.push: holder %s adopted board %s back live", holder, mac6)
			}
			if _, ok := s.leases.Session(mac6); !ok {
				return fmt.Errorf("lease on board %s is mid-teardown (holder %s) — retry shortly or lease it fresh", mac6, holder)
			}
			return nil
		}
		return fmt.Errorf("no lease — take the lease first (MCP: xuansi_lease; CLI: xuansi lease BOARD --holder <id>) — OTA requires the pusher to hold the board's lease")
	}
}

// hOtaPush serves ota.push: resolve the selectors, then internal/ota's
// Push owns the orchestration (per-board parallel, one honest row per
// board). LEASE-GATED (2026-11-23): the pusher — the
// request's effective holder, connHolder — must hold every pushed
// board's lease; otaLeaseGate refuses the row (force cannot clear it)
// and the pusher's own lease never counts as an occupant
// (otaOccupants filters it) — the reboot a push performs is exactly
// what a lease guards, so the authority and the action sit in one
// hand. The whole-push refusals (unreadable image, over-slot size,
// bad app_desc, pinned-sha mismatch) are api-class with zero board
// contact, deliberately mirroring the board's own refusal class.
func (s *Server) hOtaPush(ctx context.Context, cc *clientConn, req *Request) (any, error) {
	if len(req.Boards) == 0 {
		return nil, &RPCError{Class: "server", Msg: "ota.push: boards[] is required (selectors, resolved daemon-side; the rows key by mac6)"}
	}
	if strings.TrimSpace(req.Path) == "" {
		return nil, &RPCError{Class: "server", Msg: "ota.push: path is required (the host-side image file)"}
	}
	if req.Sha256 != "" && !sha256HexRe.MatchString(req.Sha256) {
		return nil, &RPCError{Class: "api",
			Msg: fmt.Sprintf("ota.push: sha256 must be 64 hex chars (got %q) — refused with zero board contact", req.Sha256)}
	}
	activate := true // the wire default: push, reboot, verify
	if req.Activate != nil {
		activate = *req.Activate
	}
	macs := make([]string, 0, len(req.Boards))
	for _, sel := range req.Boards {
		b, rerr := s.resolve(sel)
		if rerr != nil {
			return nil, rerr
		}
		macs = append(macs, b.MAC6)
	}
	holder := connHolder(cc, req)
	rows, err := ota.Push(ctx, ota.Deps{
		Source:       ota.SourceFunc(s.otaLane),
		Gate:         s.otaEraGate,
		RequireLease: s.otaLeaseGate(holder),
		Conflicts:    s.otaOccupants(holder),
		Logf:         s.logf,
	}, macs, req.Path, ota.Opts{
		Sha256:   req.Sha256,
		Activate: activate,
		Confirm:  req.Confirm,
		Force:    req.Force,
	})
	if err != nil {
		return nil, &RPCError{Class: "api", Msg: err.Error()}
	}
	for _, r := range rows {
		s.logf("server: ota.push %s: %s (%.1fs) — %s", r.Board, r.Outcome, r.Seconds, r.Detail)
	}
	return map[string]any{"rows": rows}, nil
}

// hOtaStatus serves the ro observation request: the board's own
// ota.status result verbatim, plus the resolved board id. No lease
// (fs_read's read-only shape). Behavior order (2026-11-23):
// ① a warm controller of ANY transport carries the op straight (no
// open, no reboot — never-USB is the cargo policy); ② no warm link →
// otaLane, whose fresh dials stay TCP-only — a USB-only board's cold
// refusal keeps its existing text plus the read-face coach.
func (s *Server) hOtaStatus(ctx context.Context, req *Request) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	lane := s.otaWarmLane(b.MAC6)
	if lane == nil {
		var err error
		lane, err = s.otaLane(ctx, b.MAC6)
		if err != nil {
			// the USB-only cold shape (no TCP face in the ref at all —
			// TCPAddr()==""): the lane's existing refusal PLUS the
			// read-face coach. The coach IS the message — the verbatim
			// upgrade keeps the refusal text as Msg (copy-on-flag: the
			// lane's boardErr rides the chain; the class/cause fields
			// still attach at toRPC).
			if cur, ok := s.lookupExact(b.MAC6); ok {
				ref := board.BoardRef{MAC6: cur.MAC6, Host: cur.Host, IP: cur.IP, Port: cur.Port, USBPath: cur.USBPath}
				if ref.TCPAddr() == "" {
					return nil, s.boardFailVerbatim(b.MAC6, fmt.Errorf("%w — a read-only status can cross an ALREADY-WARM USB link; board_op op ota.status is the same read", err))
				}
			}
			return nil, err
		}
	}
	res, err := lane.Op(ctx, "ota.status", map[string]any{})
	if err != nil {
		return nil, s.boardFail(b.MAC6, err)
	}
	s.noteBoardContact(b.MAC6)
	if res == nil {
		res = map[string]any{}
	}
	res["board"] = b.MAC6
	return res, nil
}
