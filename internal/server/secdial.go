package server

// secdial.go — the channel-security routing face: which transport a
// board's TCP dial speaks. The daemon knows up to three things about
// a board's channel security — the mDNS TXT's "sec" advertisement, the
// hello sighting's own "sec" word, and its own dial experience — and
// dialBoardLink turns exactly that knowledge into the route:
//
//   - TXT sec=="noise1" or hello.Sec=="noise1" → Noise only. A failure
//     is replclient.ErrPSKMismatch (the AEAD check, or the board
//     closing after message 1 — the no-slot shape: none of its slots
//     matches this host's key, so it answers nothing) or the original
//     error (a timeout among them — not a key verdict) — never a
//     plaintext fallback (misrouting a secured board).
//   - hello.Sec=="none" (a USB-sighted board that carries no PSK) →
//     Noise is never tried; the flag gates the plaintext route, else
//     the legacy_refused refusal with its hint.
//   - nothing known (pin source, older firmware) → try Noise FIRST:
//     success → "noise1"; a PSK mismatch means the board IS a Noise
//     board whose key does not match this host's vault — recorded,
//     never fallen back from; a handshake that ended in the peer
//     CLOSING after message 1 is the same mismatch once the
//     flag-gated plaintext attempt is refused too (a board that can
//     swallow the 50-byte framed message 1 but refuses plaintext is
//     no legacy board — it holds another host's key); a TIMEOUT is
//     no answer at all — the error stays itself, never the plaintext
//     route (silence is not a board testifying plaintext); any other
//     handshake answer (bad length, a legacy board's
//     protocol-error frame) falls to the flag-gated plaintext route,
//     else the legacy_refused refusal.
//
// dialBoardLink is also the ONLY writer of the per-board sec dial
// memory (daemonBoard.secSeen/pskVerdict) the board view's sec/psk
// columns read. The vault's master never travels and never enters an
// error, a hint, or a log line; every error text here is status-only.

import (
	"encoding/hex"
	"errors"
	"fmt"

	"xuansi/internal/board"
	"xuansi/internal/creds"
	"xuansi/internal/discover"
	"xuansi/internal/replclient"
)

// ErrLegacyRefused is the flag-off refusal for a board that speaks
// plaintext TCP only: the route is not allowed without the opt-in.
// toRPC classifies it (errors.Is) as the legacy_refused class with the
// coaching hint.
var ErrLegacyRefused = errors.New("server: board speaks plaintext TCP only and legacy plaintext is not allowed")

// The two channel-security hints (toRPC attaches them by class). Both
// coach the USB remedies — reconcile on sight and the clear command —
// the routes that do not weaken the channel.
const (
	hintPSKMismatch   = "the board is a Noise board whose PSK does not match this host's vault — plug it in over USB (the daemon writes this host's key on sight); if it persists, run `xuansi creds psk-clear <board>` with the board on USB"
	hintLegacyRefused = "the board speaks plaintext TCP only (no Noise handshake, or its hello reports no PSK) — reconcile it over USB (confirm its firmware or provision credentials), or restart the daemon with --allow-legacy-plaintext to allow the plaintext TCP route"
)

// pskFor derives the board's Noise PSK from the vault: read THIS
// board's own master (EnsureBoardPSK — the pairwise per-board key,
// generated on first need), hex-decode it (the psk/<mac6>.hex contract
// is exactly 64 hex chars = 32 bytes), and derive the per-channel
// subkey. Any error propagates as-is — a vault problem never
// downgrades into a plaintext dial, and no error text carries key
// material.
func (s *Server) pskFor(mac6 string) ([32]byte, error) {
	masterHex, err := creds.EnsureBoardPSK(s.vaultDir, mac6)
	if err != nil {
		return [32]byte{}, err
	}
	master, err := hex.DecodeString(masterHex)
	if err != nil {
		return [32]byte{}, err
	}
	// DerivePSK rejects a mis-sized master itself; the length is all
	// its error names.
	return replclient.DerivePSK(master)
}

// secBoard answers the board snapshot a sec dial routes on: the
// CURRENT registry entry when one exists (TXT/hello knowledge as
// fresh as the last sweep), else the ref's bare identity — the
// unknown-sec shape with the ref's own endpoint.
func (s *Server) secBoard(ref board.BoardRef) discover.Board {
	if b, ok := s.lookupExact(ref.MAC6); ok {
		return b
	}
	return discover.Board{MAC6: ref.MAC6, Host: ref.Host, IP: ref.IP, Port: ref.Port}
}

// secDialBook reads the board's daemon-side state for the dial
// verdict writes — a plain map read, never supervisor()'s drift
// rebuild: this runs INSIDE a dial (under connectMu), and the rebuild
// branch re-locks that same mutex.
func (s *Server) secDialBook(mac6 string) *daemonBoard {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sups[mac6]
}

// noteSecDial records a COMPLETED dial's verdict — dialBoardLink is
// the only writer. sec is the route actually ridden ("noise1"|"none");
// psk is the key-check verdict ("ok"|"mismatch" for a Noise dial,
// "unknown" for a plaintext success — old firmware cannot testify
// about a key it does not know). Refusals never write: an unfinished
// dial leaves the memory at its last completed verdict.
func (s *Server) noteSecDial(mac6, sec, psk string) {
	s.mu.Lock()
	if db := s.sups[mac6]; db != nil {
		db.secSeen = sec
		db.pskVerdict = psk
	}
	s.mu.Unlock()
	// A mismatch verdict is the one completed-dial evidence the
	// daemon's slot knowledge went stale — the dial itself already paid
	// the contact, and the re-arm only drops bookkeeping (the crossing
	// it buys rides the next sweep). Strictly AFTER s.mu is released:
	// noteSecDial runs inside a connectMu in the dial path, and the
	// provisioner's mutex is a leaf — the call never takes a server
	// lock, never opens a lane, never calls back into the server.
	if psk == "mismatch" && s.prov != nil {
		s.prov.NoteMismatchDial(mac6)
	}
}

// legacyRefusal is the flag-off refusal: the authored text (toRPC
// keeps it verbatim, the source-gone precedent), classed
// legacy_refused with the hint by errors.Is.
func (s *Server) legacyRefusal(b discover.Board) error {
	s.logf("server: board %s: plaintext TCP only and legacy plaintext not allowed — refusing (reconcile over USB, or --allow-legacy-plaintext)", b.MAC6)
	return fmt.Errorf("board %s: %w", b.MAC6, ErrLegacyRefused)
}

// plainDial is the flag-gated plaintext leg: the refusal when the gate
// is closed, else the plaintext dial (DialTCPLink) with the route and
// verdict recorded. why names the reason the dial reached this leg
// (the log line the operator reads).
func (s *Server) plainDial(b discover.Board, addr, why string) (replclient.Link, string, error) {
	if !s.opts.AllowLegacyPlaintext {
		return nil, "", s.legacyRefusal(b)
	}
	s.logf("server: board %s: %s — legacy plaintext TCP (allowed by --allow-legacy-plaintext)", b.MAC6, why)
	link, err := replclient.DialTCPLink(addr, replclient.DialOpts{Log: s.logf})
	if err != nil {
		return nil, "", err
	}
	s.noteSecDial(b.MAC6, "none", "unknown")
	return link, "none", nil
}

// mismatchRefusal builds the typed mismatch refusal for a failed Noise
// dial: the board identity, the verdict, and the dial's own error —
// wrapping replclient.ErrPSKMismatch only when the dial error does not
// already carry it (the AEAD shape does; the close shape does not), so
// the RPC face's class check sees psk_mismatch either way. Status
// words only — the wrapped error never carries key material.
func mismatchRefusal(mac6 string, nerr error) error {
	if !errors.Is(nerr, replclient.ErrPSKMismatch) {
		nerr = fmt.Errorf("%w: %w", replclient.ErrPSKMismatch, nerr)
	}
	return fmt.Errorf("board %s: noise handshake rejected this host's PSK: %w", mac6, nerr)
}

// dialBoardLink dials the board's TCP endpoint on the route its
// channel-security knowledge picks, and answers the route actually
// ridden ("noise1"|"none"). The routing rules are the file comment's;
// the verdicts of every COMPLETED dial land in the board's dial
// memory (noteSecDial — the only write point). addr is the dialable
// endpoint (BoardRef.TCPAddr's shape).
func (s *Server) dialBoardLink(b discover.Board, addr string) (replclient.Link, string, error) {
	helloSec := ""
	if b.Hello != nil {
		helloSec = b.Hello.Sec
	}
	knownNoise := b.Sec() == "noise1" || helloSec == "noise1"

	// A board whose own hello says it carries no PSK: Noise cannot
	// succeed — never try it, the flag decides the plaintext route.
	if helloSec == "none" && !knownNoise {
		return s.plainDial(b, addr, "hello reports no PSK")
	}

	// Every other route tries Noise — known boards Noise-ONLY, unknown
	// boards Noise-FIRST. The handshake wait is bounded by the
	// server's resolved NoiseHandshakeTimeout (a silent-but-alive
	// board would otherwise block the dial forever).
	psk, err := s.pskFor(b.MAC6)
	if err != nil {
		// A vault problem is a daemon-side failure: the error itself,
		// never a plaintext fallback (a key problem must not downgrade
		// the channel).
		return nil, "", fmt.Errorf("board %s: noise psk: %w", b.MAC6, err)
	}
	link, nerr := replclient.DialTCPNoiseLink(addr, replclient.DialOpts{Log: s.logf, HandshakeTimeout: s.opts.NoiseHandshakeTimeout}, psk)
	if nerr == nil {
		s.noteSecDial(b.MAC6, "noise1", "ok")
		return link, "noise1", nil
	}
	if errors.Is(nerr, replclient.ErrPSKMismatch) || (knownNoise && errors.Is(nerr, replclient.ErrPeerClosed)) {
		// The AEAD check is where a wrong key surfaces, and a known
		// Noise board closing right after message 1 is the no-slot
		// shape — this host's key is in none of the board's slots (the
		// board writes no message 2). Both are the same verdict:
		// record it and refuse; the flag never buys a downgrade.
		s.noteSecDial(b.MAC6, "noise1", "mismatch")
		s.logf("server: board %s: noise psk mismatch — refusing, no plaintext fallback", b.MAC6)
		return nil, "", mismatchRefusal(b.MAC6, nerr)
	}
	if knownNoise {
		// A board known to speak Noise: the failure is final — never a
		// plaintext fallback. A timeout or transport error stays itself
		// (not every refusal is a key verdict), and no verdict lands
		// in the columns.
		return nil, "", nerr
	}
	if errors.Is(nerr, replclient.ErrHandshakeTimeout) {
		// A timeout is no answer at all: the board stayed silent for
		// the whole bounded message-2 wait — stuck, or the network
		// dropped the reply. Silence is neither a key verdict nor a
		// legacy board's statement about its channel, so it never buys
		// the plaintext route (the flag's fallback is licensed by the
		// board ANSWERING — a legacy frame, the no-slot close — never
		// by the absence of an answer): the error stays itself.
		return nil, "", nerr
	}
	if !errors.Is(nerr, replclient.ErrNoiseHandshake) {
		// Not a handshake answer (a refused dial, a dead endpoint): the
		// error itself — a transport failure is not a legacy board's
		// statement about its channel.
		return nil, "", nerr
	}
	// The unknown board's handshake answer was not Noise — the legacy
	// board's reaction (a protocol-error frame, a bad length) or the
	// no-slot close. The flag gates the plaintext route; a REFUSED
	// plaintext leg turns the no-slot close into the mismatch verdict
	// (a board that swallowed the framed message 1 but refuses
	// plaintext is no legacy board — it holds another host's key),
	// and any other noise failure keeps plainDial's own error.
	link, sec, perr := s.plainDial(b, addr, "no Noise handshake")
	if perr == nil {
		return link, sec, nil
	}
	if errors.Is(nerr, replclient.ErrPeerClosed) {
		s.noteSecDial(b.MAC6, "noise1", "mismatch")
		s.logf("server: board %s: noise psk mismatch — refusing, no plaintext fallback", b.MAC6)
		return nil, "", mismatchRefusal(b.MAC6, nerr)
	}
	return nil, "", perr
}

// secDialTCP is the default supervisor factory's TCP seam: the
// Noise-aware dialBoardLink behind replclient.DialLink. addr=="" is
// the no-endpoint refusal (ErrNoDialEndpoint, dialLoop's permanent
// shape). The FIRST dial runs typed — its error (a mismatch verdict,
// a legacy refusal) returns directly so the RPC face can classify it;
// the secured link rides DialLink's initial call unchanged, and every
// Reconnect re-runs dialBoardLink with a FRESH board snapshot (the
// routing re-decides per dial: a firmware upgrade flips the route on
// the next redial).
func (s *Server) secDialTCP(ref board.BoardRef) func() (board.Controller, error) {
	return func() (board.Controller, error) {
		addr := ref.TCPAddr()
		if addr == "" {
			return nil, fmt.Errorf("board %s: no TCP endpoint to dial: %w", ref.MAC6, board.ErrNoDialEndpoint)
		}
		link, _, err := s.dialBoardLink(s.secBoard(ref), addr)
		if err != nil {
			return nil, err
		}
		// DialLink runs its closure once at build — hand it the link
		// this dial already secured; every later run re-selects the
		// route through dialBoardLink itself.
		armed := link
		c := replclient.DialLink(func() (replclient.Link, error) {
			if armed != nil {
				l := armed
				armed = nil
				return l, nil
			}
			l, _, derr := s.dialBoardLink(s.secBoard(ref), addr)
			if derr != nil {
				return nil, derr // DialLink's born-dead shape (redial semantics)
			}
			return l, nil
		}, replclient.DialOpts{Log: s.logf})
		return c, nil
	}
}
