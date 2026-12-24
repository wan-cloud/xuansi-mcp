package server

// relay.go — the stream_relay face: one admitted raw byte relay over
// the daemon's board link. A tool that cannot hold the PSK itself
// (anything that is not this daemon) rides the daemon's Noise-or-
// legacy channel: ONE framed JSON reply names the board and the
// channel's sec word, and from then on the client socket carries the
// board's own wire bytes verbatim — the relay adds no framing, exactly
// two pumps and exactly one board-side connection per relay (dialed
// through dialBoardLink every time, never the supervisor's warm
// controller).
//
// Admission: stream_relay is board-touching — inside a seat window it
// refuses busy like every other board-touching request, with ONE
// exception: the request carries the current window's relay_token
// (seatwindow.go mints it; memory-only coordination state, never a
// security boundary — anyone on the socket can window_close). No
// lease is required: the board-side controller/observer arbitration is
// per connection, and a relay is exactly one connection, so requiring
// a lease would break controller-plus-observers tooling.

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"xuansi/internal/board"
	"xuansi/internal/discover"
	"xuansi/internal/replclient"
)

// relayChunk is the pumps' buffer size — io.Copy's order of magnitude.
const relayChunk = 32 * 1024

// hintRelayUnknownHost coaches the exact-IP fallback's zero-hit
// refusal: the daemon does not know the address, and the two honest
// ways to make it known.
const hintRelayUnknownHost = "the daemon does not know this host — wait for discovery (mDNS) or pin it: `xuansi boards pin <mac6> <ip:port>`"

// hStreamRelay serves stream_relay. Validation and resolution precede
// any dial (the error table: no_board/ambiguous from the resolution —
// the IP fallback's zero hit carries the pin coaching; busy from the
// window gate and its re-check; api for the transport and endpoint
// refusals; and the dial verdicts through the server's own taxonomy —
// psk_mismatch / legacy_refused with their hints, unreachable for the
// rest). On success the relay is registered on the Server and the conn
// marked relay-bound: readLoop hands the reply over (beginRelay) and
// itself becomes the client→board pump (runRelay).
func (s *Server) hStreamRelay(cc *clientConn, req *Request) (any, error) {
	// the transport: the relay rides the board's TCP endpoint only.
	switch req.Transport {
	case "", "tcp":
	case "usb":
		return nil, &RPCError{Class: "api",
			Msg: "stream_relay: usb relay is not supported — the relay rides the board's TCP endpoint (transport \"tcp\" or empty)"}
	default:
		return nil, &RPCError{Class: "api",
			Msg: fmt.Sprintf("stream_relay: transport %q is not a relay route (\"tcp\" or empty; usb relay is not supported)", req.Transport)}
	}

	// the board: the registry first. A selector it does not know falls
	// back to an exact b.IP match over the snapshot — an address the
	// daemon can dial but cannot name; exactly one hit wins, zero hits
	// get the pin coaching, several are ambiguous.
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		if rerr.Class != "no_board" {
			return nil, rerr // ambiguous: the registry's own candidates
		}
		host := strings.TrimSpace(req.Board)
		var hits []discover.Board
		for _, cb := range s.reg.Snapshot() {
			if cb.IP != "" && cb.IP == host {
				hits = append(hits, cb)
			}
		}
		switch len(hits) {
		case 1:
			b = hits[0]
		case 0:
			e := *rerr
			e.Hint = hintRelayUnknownHost
			return nil, &e
		default:
			macs := make([]string, 0, len(hits))
			for _, hb := range hits {
				macs = append(macs, hb.MAC6)
			}
			return nil, &RPCError{Class: "ambiguous",
				Msg: fmt.Sprintf("stream_relay: address %s matches %s — address forms cannot be prefixed; name the board by mac6 or alias", host, strings.Join(macs, ", "))}
		}
	}

	// the window re-check: the generic gate resolves the selector
	// through the registry, which does not understand an address — a
	// per-board window would be bypassable by asking for the board by
	// its IP. The re-check runs on the RESOLVED mac6, before any dial,
	// with the same busy shape, hint and token exception as the gate;
	// the registration re-check below closes the arm-during-the-dial
	// race.
	if w, blocked := s.seatWindowBlocked(b.MAC6); blocked {
		if !s.relayTokenAdmits(req, w) {
			return nil, seatWindowBusyRelayRPC(req.Board, w)
		}
	}

	// the endpoint: the same BoardRef.TCPAddr the supervisor dials
	// (IP first, then Host — one source, never re-derived here).
	if !tcpDialable(b) {
		return nil, &RPCError{Class: "api",
			Msg: fmt.Sprintf("stream_relay: board %s has no dialable TCP endpoint (a pin or mDNS source with an address) — the relay rides the TCP route only", b.MAC6)}
	}
	ref := board.BoardRef{MAC6: b.MAC6, Host: b.Host, IP: b.IP, Port: b.Port, USBPath: b.USBPath}

	// the dial: ONE board-side connection per relay, the same
	// Noise-or-legacy route every daemon dial takes.
	link, sec, derr := s.dialBoardLink(b, ref.TCPAddr())
	if derr != nil {
		// errUnreachable rides under the verdict so toRPC maps the
		// channel-security classes first (psk_mismatch / legacy_refused
		// keep their hints — the same mapping every board-touching
		// failure crosses through), everything else lands unreachable.
		return nil, s.boardFailOp(b.MAC6, "stream_relay", fmt.Errorf("%w: %w", errUnreachable, derr))
	}

	r := &relay{cc: cc, mac6: b.MAC6, sec: sec, link: link}
	// check-and-register, ATOMIC against relayYield's snapshot (both
	// run under s.mu): a window armed while this dial was in flight
	// either finds the relay already registered (the yield ends its
	// board link, the board counts in yielded) or still mid-dial (this
	// re-check refuses: the dial's link closes, the busy reply crosses)
	// — the relay cannot slip past a concurrently-armed window. The
	// pre-dial re-check above keeps the zero-contact refusal for
	// windows armed before the request.
	//
	// Lock safety of the nested seatWindowBlocked call: it takes the
	// store's OWN lock, which is a leaf — the store holds no Server
	// reference and no store method calls out — so no code path can
	// hold the store lock and reach for s.mu; the s.mu → store-mu
	// ordering here opens no inversion.
	s.mu.Lock()
	if w, blocked := s.seatWindowBlocked(b.MAC6); blocked && !s.relayTokenAdmitsLocked(req, w) {
		s.mu.Unlock()
		r.link.Close()
		return nil, seatWindowBusyRelayRPC(req.Board, w)
	}
	s.relays[cc] = r
	s.mu.Unlock()
	cc.relay = r
	return map[string]any{"board": b.MAC6, "transport": "tcp", "sec": sec}, nil
}

// relay is one live stream_relay: the client conn bound to exactly one
// board-side link. end() is the single teardown — the first pump to
// finish, Server.Close and a window's yield all funnel there: the link
// closed, the conn dropped (its socket closes with the drop), each
// exactly once.
//
// sec is the route the relay's own dial rode ("noise1"|"none") — the
// dial-classification face's live-link guard reads it (a registered
// relay riding noise1 is a live Noise connection to its board).
type relay struct {
	cc   *clientConn
	mac6 string
	sec  string
	link replclient.Link

	endO sync.Once
}

// end tears the relay down (idempotent): unregister, close the
// board-side link, drop the client conn. No lock is held by the
// caller (the pumps, Close's and the yield's loops all snapshot under
// s.mu and release before ending relays).
func (r *relay) end() {
	r.endO.Do(func() {
		s := r.cc.srv
		s.mu.Lock()
		delete(s.relays, r.cc)
		s.mu.Unlock()
		r.link.Close()
		s.dropConn(r.cc)
	})
}

// relayYield ends the in-scope relays' board-side links (a window
// hands its board to an external tool; the daemon's own relay belongs
// to the normal seat) and merges the relay boards into the yielded
// list the window_open reply carries (sorted, deduplicated).
func (s *Server) relayYield(mac6 string, yielded []string) []string {
	s.mu.Lock()
	targets := make([]*relay, 0, len(s.relays))
	for _, r := range s.relays {
		if mac6 == "" || r.mac6 == mac6 {
			targets = append(targets, r)
		}
	}
	s.mu.Unlock()
	if len(targets) == 0 {
		return yielded
	}
	seen := make(map[string]struct{}, len(yielded)+len(targets))
	for _, m := range yielded {
		seen[m] = struct{}{}
	}
	for _, r := range targets {
		r.end()
		if _, ok := seen[r.mac6]; ok {
			continue
		}
		seen[r.mac6] = struct{}{}
		yielded = append(yielded, r.mac6)
	}
	sort.Strings(yielded)
	return yielded
}

// relayHandoffMsg is the relay success reply's envelope through the
// outbound queue. writeLoop must recognize THE relay reply among the
// queued messages — relaying alone is not a discriminator (an earlier
// message may still be in flight when the flag lands) — so the type
// is: writeLoop writes it, closes relayReady and exits without
// closing the conn (the two pumps own it from there).
type relayHandoffMsg struct {
	reply *Reply
}

// beginRelay queues the relay's success reply with send()'s bounded
// wait, and lands the relay flag in the SAME wmu critical section as
// the successful enqueue: from that instant every later enqueue
// refuses (enqueueLocked answers qGone while relaying — no framed
// JSON can follow the reply). false means the reply can never cross
// (the conn is dead, or the writer has already exited — wloopGone);
// the caller tears the relay down instead.
func (cc *clientConn) beginRelay(reply *Reply) bool {
	msg := relayHandoffMsg{reply}
	wait := cc.replyWait
	if wait <= 0 {
		wait = defaultReplyWait
	}
	deadline := time.Now().Add(wait)
	for {
		cc.wmu.Lock()
		if cc.wdead || cc.wloopGone {
			cc.wmu.Unlock()
			return false
		}
		switch cc.enqueueLocked(msg) {
		case qEnqueued:
			cc.relaying = true
			cc.wmu.Unlock()
			return true
		case qGone:
			cc.wmu.Unlock()
			return false
		}
		cc.wmu.Unlock() // qWedged: wmu released, the writer may drain
		if time.Now().After(deadline) {
			cc.wmu.Lock()
			defer cc.wmu.Unlock()
			if cc.wdead || cc.wloopGone {
				return false
			}
			if cc.lastResortEvictEnqueueLocked(msg) {
				cc.relaying = true
				return true
			}
			return false
		}
		time.Sleep(replyWaitPoll)
	}
}

// runRelay is the relay body on the readLoop goroutine after the
// hand-off: wait until the success reply has fully crossed (writeLoop
// closes relayReady — no board byte is written before it), leave every
// watcher set (events are framed JSON; none may follow the reply),
// then pump raw bytes both ways until either side ends. The
// client→board pump is THIS goroutine; the board→client pump gets its
// own (wg-counted). The first pump to finish ends the relay — both
// sides closed, the conn dropped exactly once — and returns.
func (cc *clientConn) runRelay() {
	s := cc.srv
	r := cc.relay
	<-cc.relayReady

	// leave every watcher set: nothing framed may follow the reply.
	s.mu.Lock()
	for mac6, set := range s.watchers {
		delete(set, cc)
		if len(set) == 0 {
			delete(s.watchers, mac6)
		}
	}
	s.mu.Unlock()

	// the board→client pump.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		buf := make([]byte, relayChunk)
		for {
			n, rerr := r.link.Read(buf)
			if n > 0 {
				if _, werr := cc.conn.Write(buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		r.end()
	}()

	// the client→board pump (this goroutine — the old readLoop).
	buf := make([]byte, relayChunk)
	for {
		n, rerr := cc.conn.Read(buf)
		if n > 0 {
			if _, werr := r.link.Write(buf[:n]); werr != nil {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	r.end()
}
