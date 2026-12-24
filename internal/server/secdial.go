package server

// secdial.go — the channel-security routing face: which transport a
// board's TCP dial speaks. The daemon knows up to three things about
// a board's channel security — the mDNS TXT's "sec" advertisement, the
// hello sighting's own "sec" word, and its own dial experience — and
// dialBoardLink turns exactly that knowledge into the route:
//
//   - TXT sec=="noise1" or hello.Sec=="noise1" → Noise only. A failure
//     is replclient.ErrPSKMismatch (the AEAD check, or the board
//     closing right after message 1 — the no-slot shape: none of its
//     slots matches this host's key, so it answers nothing) or the original
//     error (a timeout among them — not a key verdict) — never a
//     plaintext fallback (misrouting a secured board).
//   - hello.Sec=="none" (a USB-sighted board that carries no PSK) →
//     Noise is never tried; the flag gates the plaintext route, else
//     the legacy_refused refusal with its hint.
//   - nothing known (pin source, older firmware) → try Noise FIRST:
//     success → "noise1"; a PSK mismatch means the board IS a Noise
//     board whose key does not match this host's vault — recorded,
//     never fallen back from; a handshake that ended in the peer
//     CLOSING after message 1 is the SAME mismatch verdict for an
//     unknown board as for a known one (a board that can swallow the
//     50-byte framed message 1 but answers nothing is no legacy
//     board), with ONE guard: while this daemon holds a live noise1
//     link to the board (a warm supervisor link, a registered relay)
//     the close is the board's connection table refusing the extra
//     dial, not a key verdict — the transient refusal, nothing
//     written; a handshake whose message 1 never left (the send
//     failure) is the same transient family — the board closed before
//     reading, so nothing testifies about slots or plaintext; a
//     TIMEOUT is no answer at all — the error stays itself, never the
//     plaintext route (silence is not a board testifying plaintext);
//     any other handshake answer (bad length, a legacy board's
//     protocol-error frame) falls to the flag-gated plaintext route —
//     whose verdict is licensed by the board ANSWERING the plaintext
//     hello (plainDial's probe), not by the TCP connect alone, else
//     the legacy_refused refusal.
//
// dialBoardLink is also the ONLY writer of the per-board sec dial
// memory (daemonBoard.secSeen/pskVerdict) the board view's sec/psk
// columns read. The vault's master never travels and never enters an
// error, a hint, or a log line; every error text here is status-only.

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	msgpack "github.com/vmihailenco/msgpack/v5"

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

// errSecDialTransient is the full-board/reboot refusal family: the
// board ended the dial's connection before any handshake verdict could
// be read — either a live noise1 link is in hand (a board serving this
// host's key on another connection did not refuse for key reasons) or
// message 1 never left at all. toRPC maps it to the unreachable class
// with the close-the-relays hint; no verdict is ever written on it.
var errSecDialTransient = errors.New("server: board closed the dial before the handshake answered")

// The three channel-security hints (toRPC attaches them by class). The
// first two coach the USB remedies — reconcile on sight and the clear
// command — the routes that do not weaken the channel; the third
// coaches the capacity remedy for the transient refusal.
const (
	hintPSKMismatch      = "the board is a Noise board whose PSK does not match this host's vault — plug it in over USB (the daemon writes this host's key on sight); if it persists, run `xuansi creds psk-clear <board>` with the board on USB"
	hintLegacyRefused    = "the board speaks plaintext TCP only (no Noise handshake, or its hello reports no PSK) — reconcile it over USB (confirm its firmware or provision credentials), or restart the daemon with --allow-legacy-plaintext to allow the plaintext TCP route"
	hintSecDialTransient = "the board closed this dial's connection — its connection table is likely full or it is rebooting: close other relays or connections to this board, then retry shortly"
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

// plainProbeHelloID is the plaintext probe's request id. The protocol
// pairs each frame's reply with its own id — no per-connection ledger
// — so the id the later Client assigns cannot collide with it (each
// reply is consumed by its requester).
const plainProbeHelloID = 1

// plainDial is the flag-gated plaintext leg: the refusal when the gate
// is closed, else the plaintext dial whose verdict is licensed by the
// board ANSWERING the plaintext hello (the probe) — a TCP connect
// alone proves nothing: a Noise board's listener accepts every dial
// and closes on plaintext bytes, so it must never be recorded as the
// none route. why names the reason the dial reached this leg (the log
// line the operator reads).
func (s *Server) plainDial(b discover.Board, addr, why string) (replclient.Link, string, error) {
	if !s.opts.AllowLegacyPlaintext {
		return nil, "", s.legacyRefusal(b)
	}
	s.logf("server: board %s: %s — legacy plaintext TCP (allowed by --allow-legacy-plaintext)", b.MAC6, why)
	link, err := replclient.DialTCPLink(addr, replclient.DialOpts{Log: s.logf})
	if err != nil {
		return nil, "", err
	}
	if perr := s.plainProbe(link); perr != nil {
		link.Close()
		return nil, "", fmt.Errorf("board %s: plaintext leg refused the hello probe: %w", b.MAC6, perr)
	}
	s.noteSecDial(b.MAC6, "none", "unknown")
	return link, "none", nil
}

// plainProbe verifies the plaintext leg with one observer hello on the
// very link that will be handed up: a genuine plaintext board answers
// the framed hello (the same request shape the reconcile's observer
// lane sends — the observer role claims no controller slot, so the
// caller's own later hello arbitrates untouched), while a Noise
// board's responder reads the frame's leading bytes as a handshake
// header of the wrong length and closes without a reply. The wait is
// bounded by the resolved dial-setup deadline (the same bound the
// Noise leg's message-2 wait uses); the Link interface has no read
// deadline, so the expiry closes the link — the close is what
// unblocks the reader goroutine.
func (s *Server) plainProbe(link replclient.Link) error {
	payload, err := msgpack.Marshal(map[string]any{
		"op":   "hello",
		"id":   int64(plainProbeHelloID),
		"args": map[string]any{"client": "xuansi-sec-probe", "observer": true},
	})
	if err != nil {
		return err
	}
	frame := make([]byte, 5+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(1+len(payload)))
	frame[4] = 0x01 // the frozen control-frame type
	copy(frame[5:], payload)
	if _, err := link.Write(frame); err != nil {
		return fmt.Errorf("hello write: %w", err)
	}

	type probeReply struct {
		op    string
		id    int64
		rterr bool // the board answered an error map
		err   error
	}
	ch := make(chan probeReply, 1)
	go func() {
		var hdr [5]byte
		if _, err := io.ReadFull(link, hdr[:]); err != nil {
			ch <- probeReply{err: err}
			return
		}
		n := int(binary.BigEndian.Uint32(hdr[:4]))
		if n < 1 || n > 65536 || hdr[4] != 0x01 {
			ch <- probeReply{err: fmt.Errorf("reply frame is not a control frame (type %#x, len %d)", hdr[4], n)}
			return
		}
		body := make([]byte, n-1)
		if _, err := io.ReadFull(link, body); err != nil {
			ch <- probeReply{err: err}
			return
		}
		// The typed decode normalizes the integer kinds the library
		// maps into interface values (codec.go's normalize rule) — the
		// id lands in int64 whatever fixint shape carried it.
		var rep struct {
			Op    string         `msgpack:"op"`
			ID    int64          `msgpack:"id"`
			Error map[string]any `msgpack:"error"`
		}
		if err := msgpack.Unmarshal(body, &rep); err != nil {
			ch <- probeReply{err: fmt.Errorf("reply decode: %w", err)}
			return
		}
		ch <- probeReply{op: rep.Op, id: rep.ID, rterr: rep.Error != nil}
	}()

	wait := s.opts.NoiseHandshakeTimeout
	select {
	case r := <-ch:
		if r.err != nil {
			return fmt.Errorf("hello reply: %w", r.err)
		}
		if r.op != "reply" {
			return fmt.Errorf("reply op = %q, want reply", r.op)
		}
		if r.id != plainProbeHelloID {
			return fmt.Errorf("reply id = %d, want %d", r.id, plainProbeHelloID)
		}
		if r.rterr {
			return errors.New("hello answered an error")
		}
		return nil
	case <-time.After(wait):
		// The link is discarded either way; closing it is also what
		// unblocks the reader goroutine (its result is drained into
		// the buffered channel, so nothing leaks).
		link.Close()
		<-ch
		return fmt.Errorf("hello reply did not arrive within %s", wait)
	}
}

// liveNoiseConn reports whether this daemon currently holds a live
// Noise connection to the board: a registered stream_relay whose dial
// rode noise1, or the supervisor's warm TCP controller while the dial
// memory records the noise route (a completed plaintext dial writes
// "none", so secSeen=="noise1" with a live link means the board
// demonstrably serves this host's key). Reads the relay map, the dial
// memory and the db.sup pointer under s.mu (the drift rebuild swaps
// that field under the same lock); the supervisor's own Transport() is
// queried OUTSIDE s.mu (the supervisor's mutex never wraps a call back
// into the server, but the guard discipline stays one lock at a
// time).
func (s *Server) liveNoiseConn(mac6 string) bool {
	s.mu.Lock()
	liveRelay := false
	for _, r := range s.relays {
		if r.mac6 == mac6 && r.sec == "noise1" {
			liveRelay = true
			break
		}
	}
	db := s.sups[mac6]
	secNoise := db != nil && db.secSeen == "noise1"
	// The supervisor POINTER is captured under s.mu: the drift rebuild
	// swaps this exact field under the same lock (the in-repo
	// discipline — db.sup is read under s.mu), and dialBoardLink's
	// relay leg runs under neither lock, so an unlocked field read
	// races the rebuild. Transport() itself then runs outside s.mu —
	// the supervisor's own mutex is a leaf.
	var sup *board.Supervisor
	if db != nil {
		sup = db.sup
	}
	s.mu.Unlock()
	if liveRelay {
		return true
	}
	if sup == nil || !secNoise {
		return false
	}
	return sup.Transport() == "tcp"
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
	if errors.Is(nerr, replclient.ErrPSKMismatch) {
		// The AEAD check is where a wrong key surfaces — a peer that
		// had selected a slot and STARTED writing message 2 under the
		// wrong key. Both the verdict and the refusal are the same for
		// known and unknown boards; the flag never buys a downgrade,
		// and the live-link guard does not apply (a board answering
		// under the wrong key is key evidence even with a warm link in
		// hand).
		s.noteSecDial(b.MAC6, "noise1", "mismatch")
		s.logf("server: board %s: noise psk mismatch — refusing, no plaintext fallback", b.MAC6)
		return nil, "", mismatchRefusal(b.MAC6, nerr)
	}
	if errors.Is(nerr, replclient.ErrPeerClosed) {
		// The board read (or at least swallowed) message 1 and closed
		// without a byte of message 2 — the no-slot shape, or a full
		// board's late close: the two are indistinguishable at the
		// error level, and the live-link guard is the discriminator.
		// A board serving THIS host's key on another connection did
		// not refuse for key reasons, so with a live noise1 link in
		// hand the close is the transient refusal — no verdict
		// written, no reconcile re-arm, the error never carries
		// ErrPSKMismatch, and the hint coaches the capacity remedy.
		if s.liveNoiseConn(b.MAC6) {
			s.logf("server: board %s: noise dial closed by the board with a live noise link in hand — connection table likely full, no verdict written", b.MAC6)
			return nil, "", fmt.Errorf("board %s: %w: %w", b.MAC6, errSecDialTransient, nerr)
		}
		// No live link: the same mismatch verdict as a known board's —
		// a board that swallowed the framed message 1 but answers
		// nothing holds another host's key, whatever the flag says
		// (never the plaintext route: it cannot succeed against this
		// board and its bytes would be noise to the responder).
		s.noteSecDial(b.MAC6, "noise1", "mismatch")
		s.logf("server: board %s: noise psk mismatch — refusing, no plaintext fallback", b.MAC6)
		return nil, "", mismatchRefusal(b.MAC6, nerr)
	}
	if knownNoise {
		// A board known to speak Noise: the failure is final — never a
		// plaintext fallback. A timeout, a transport error or the send
		// failure stays itself (not every refusal is a key verdict),
		// and no verdict lands in the columns.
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
	if errors.Is(nerr, replclient.ErrHandshakeSend) {
		// Message 1 never left: the board closed before reading — a
		// full connection table refusing the extra dial, or a board
		// mid-reboot. An undelivered message is no statement about
		// slots (not a key verdict) and no statement about the channel
		// (not a legacy license): the transient refusal, no verdict
		// written, no plaintext bytes sent.
		s.logf("server: board %s: noise handshake message 1 undelivered — connection table full or board rebooting, no verdict written", b.MAC6)
		return nil, "", fmt.Errorf("board %s: %w: %w", b.MAC6, errSecDialTransient, nerr)
	}
	// The unknown board's handshake answer was not Noise — the legacy
	// board's reaction (a protocol-error frame, a bad length). The
	// flag gates the plaintext route, and the route's verdict is
	// licensed by the board answering the plaintext hello (the probe),
	// never by the TCP connect alone; any other plaintext-leg failure
	// keeps plainDial's own error.
	link, sec, perr := s.plainDial(b, addr, "no Noise handshake")
	if perr == nil {
		return link, sec, nil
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
