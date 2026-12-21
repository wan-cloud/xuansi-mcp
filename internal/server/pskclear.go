package server

// pskclear.go — `creds.psk_clear`: the owner's board-side PSK wipe.
// USB is the authority for the sec.* PSK ops, and a FULL wipe is an
// owner action the agent channels never see (sec.psk_clear stays out
// of the ops-face allowlist; the MCP seat refuses the sec.* family
// client-side). The request runs the clear-then-self-reconcile
// round: clear every PSK on the board over the observer lane, then —
// this host just lost its key too — reconcile it back immediately
// (ForgetPSK + ReconcileNow), instead of waiting for the next USB
// sighting. The reply is counts and verdict words only: never a
// psk_id, never key material.

import (
	"context"
	"fmt"
	"math"

	"xuansi/internal/creds"
	"xuansi/internal/discover"
)

// hCredsPSKClear serves creds.psk_clear: resolve the board, refuse
// anything not on USB (the wipe is USB-only — zero ops), open the
// observer lane (provisionObserverLane: the warm CDC controller
// reused verbatim, or an independent temporary CDC connection), run
// sec.psk_clear, release the lane BEFORE the reconcile lane opens
// (two CDC connections must never hold the same tty), then forget
// the reconcile memo and reconcile this host's own key now. The
// reply: board (the resolved mac6), cleared (the board's count),
// reconciled ("stored" | "present" | "disabled" | "failed") and —
// only on a stored reconcile whose write named a slot — slot.
func (s *Server) hCredsPSKClear(ctx context.Context, cc *clientConn, req *Request) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	mac6 := b.MAC6
	if !hasSource(b, discover.SourceUSB) {
		return nil, &RPCError{Class: "server",
			Msg: fmt.Sprintf("board %s is not on USB — plug it in (psk-clear is USB-only)", mac6)}
	}
	lane, err := s.provisionObserverLane(ctx, mac6)
	if err != nil {
		// the lane's own refusals are plain errors (seat window, no
		// USB path, the board gone) — the daemon's "server" class.
		return nil, &RPCError{Class: "server", Msg: err.Error()}
	}
	// the hello rule's one home: a temporary CDC lane is hello'd once
	// as observer and released exactly once; a reused warm controller
	// is neither hello'd nor released.
	ol, err := creds.EnterObserverLane(lane)
	if ol != nil {
		defer ol.Done()
	}
	if err != nil {
		return nil, err // the board's own hello error crosses verbatim (toRPC)
	}
	rep, err := ol.Op(ctx, "sec.psk_clear", nil)
	if err != nil {
		return nil, err // an op error is honest as-is (toRPC); nothing else happens
	}
	cleared := pskClearCount(rep)
	// the clear lane is fully released BEFORE the reconcile lane
	// dials (two CDC connections must never hold the same tty at
	// once): Done is idempotent, so the deferred Done above no-ops
	// after this one.
	ol.Done()
	s.prov.ForgetPSK(mac6)
	if s.opts.DisableProvision {
		// the kill-switch stands the reconcile down (the wipe itself
		// already ran — it is not provisioning contact).
		return map[string]any{"board": mac6, "cleared": cleared, "reconciled": "disabled"}, nil
	}
	out, slot := s.prov.ReconcileNow(ctx, mac6, s.sightOf(b))
	switch out {
	case creds.OutcomePSKStored:
		res := map[string]any{"board": mac6, "cleared": cleared, "reconciled": "stored"}
		if slot >= 0 {
			res["slot"] = slot
		}
		return res, nil
	case creds.OutcomePSKPresent:
		return map[string]any{"board": mac6, "cleared": cleared, "reconciled": "present"}, nil
	case creds.OutcomeSkip:
		// DisableProvision was checked above: the only Skip left is a
		// crossing already in flight for this board — the clear itself
		// succeeded, the reconcile reports an honest failure.
		s.logf("server: board %s: psk-clear reconcile not run — a reconcile crossing is already in flight for this board", mac6)
		return map[string]any{"board": mac6, "cleared": cleared, "reconciled": "failed"}, nil
	default:
		// failed (and blind: no fingerprint to compare) — the
		// provisioner's own log lines carry the story.
		s.logf("server: board %s: psk-clear reconcile failed (outcome %s) — see the daemon log", mac6, out)
		return map[string]any{"board": mac6, "cleared": cleared, "reconciled": "failed"}, nil
	}
}

// pskClearCount reads the sec.psk_clear reply's cleared count across
// the numeric shapes the wire and the test fakes produce
// (int/int64/uint32/uint64/float64 — boardLogNext's rule), integral
// and non-negative; anything else answers 0 (a count has no honest
// "unknown" the reply could carry). Never panics on an unexpected
// shape — a nil reply reads as zero.
func pskClearCount(rep map[string]any) int {
	var f float64
	switch n := rep["cleared"].(type) {
	case int:
		f = float64(n)
	case int64:
		f = float64(n)
	case uint32:
		f = float64(n)
	case uint64:
		f = float64(n)
	case float64:
		f = n
	default:
		return 0
	}
	if f < 0 || f != math.Trunc(f) || f > math.MaxInt32 {
		return 0
	}
	return int(f)
}
