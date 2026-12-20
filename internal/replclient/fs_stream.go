package replclient

// fs_stream.go — the v8 upload lane's client half.
//
// FsStreamWrite uploads one file over the receive-state carve-out:
//
//   1. fs.stream_write{path, expected_len, sha256?} — the board acks
//      {streaming:true, path, expected_len} and the connection enters
//      the receive state (expected_len==0 answers with the commit
//      shape directly — no frames follow).
//   2. the payload as ch=253 0x02 frames, ACK-PACED: the fw replies
//      {received:N} per accepted frame and the CDC driver drops bytes
//      past its 12KB RX ring, so back-to-back frames desync the frame
//      layer (measured 2026-11-13: "frame len 3217080770" fatal). The
//      per-frame ack IS the flow control; the frame waits for its
//      {received} before the next leaves.
//   3. the frame that reaches expected_len auto-commits — the SECOND
//      reply shape on the SAME request id: {committed, path, len,
//      sha_ok?} (or the board's api refusal, .part kept for retry).
//
// A dead link mid-pump surfaces ErrDead; the caller (withController)
// redials once and reruns the whole upload — the reopen's off=0
// truncate semantics make the restart idempotent (the stream lane's
// restart idempotency, carried over).

import (
	"context"
	"encoding/binary"
	"fmt"
	"time"
)

// uplinkCh is the dedicated host→board data channel (v8): 253 — the
// only ch legal in the receive state; anything else is a fatal frame.
const uplinkCh = 253

// FsStreamChunk is the WINDOWED (TCP) pump's per-frame payload bound:
// 32768B — the TCP window's measured optimum (HIL evidence, board
// #1 fresh-fs: windowed 1MiB medians 160KB/s at 32KB frames vs
// 154KB/s at 16KB; the fw-direct strict comparator measured ~90KB/s
// at 32KB, so the window is what carries the 32KB frame). The fw
// accepts up to 65526 (=XS_FILE_MAX) per frame; this is a pure
// client-side pacing choice.
const FsStreamChunk = 32768

// usbStreamChunk is the STRICT (CDC) pump's per-frame payload bound:
// 8192B — the whole frame must FIT the fw's CDC driver RX ring
// (12288B; the driver ISR DROPS packets past a full ring — drops, not
// NAKs). A 32768B host write bursts into that ring faster than the
// conn task's 128B read loop drains it, so the burst's tail is gone
// and the fw's 2s intra-frame gap fatal kills the connection
// (measured HIL evidence: deterministic mid-frame truncation at 32768B
// frames on fw 24b6f13, identically on the earlier daemon tree; at
// 8192B the frame fits the ring whole and the upload completes at
// ~95KB/s — parity with the fw's own USB tool on the same build).
const usbStreamChunk = 8192

// uplinkWindowTCP is the flight window for TCP sources (daemon
// pump shaping): frames kept in flight before an ack must come back,
// refilled ack-driven. The fw's receive pipeline absorbs frames into a
// 256KB PSRAM ring (the per-frame ack fires on ring entry, not on
// flash write), so 6×32KB=192KB of in-flight data stays under the
// ring — acks remain fast and the pump rides the writer task's drain
// rate instead of a full stop-and-wait round trip per frame (daemon
// TCP leg measured 84-97KB/s strict vs the fw-direct 154-158KB/s
// blast; windowed closes the gap, same HIL evidence). USB sources are
// exempt — see FsStreamWrite.
const uplinkWindowTCP = 6

// uplinkFrame builds one host→board data frame:
// [u32 BE len][0x02][ch=253][u32 BE seq][payload] — the stream-frame
// header minus idx/total (stream is sequence); len counts
// type+header+payload.
func uplinkFrame(seq uint32, payload []byte) []byte {
	f := make([]byte, 10, 10+len(payload))
	binary.BigEndian.PutUint32(f[0:4], uint32(6+len(payload)))
	f[4] = 0x02
	f[5] = uplinkCh
	binary.BigEndian.PutUint32(f[6:10], seq)
	return append(f, payload...)
}

// streamWait is one reply wait on the open request's id: the ack, the
// per-frame {received}, and the commit all carry it. A reply already
// delivered as the timer fired wins over the timeout, like Op's timer
// branch. On a dead link the wait drains what was already delivered
// and classifies it: an error reply, or a reply acceptOnDead calls
// terminal, ends the wait (the caller's verdict path runs), while a
// mid-stream {received} ack is discarded — returning it would drive
// the pump to write another frame onto the dead link, and an error
// reply queued behind it would be lost. With nothing acceptable
// buffered, the death error itself is the verdict.
func (c *Client) streamWait(ctx context.Context, ch <-chan map[string]any, what string, budget time.Duration, acceptOnDead func(map[string]any) bool) (map[string]any, error) {
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case msg := <-ch:
		// The reply may have landed together with the link's death (the
		// unplug-right-after-the-reply face): classify before handing it
		// back, or a buffered mid-stream ack would drive another write
		// onto the dead link and an error queued behind it would be lost.
		select {
		case <-c.deadCh:
			return c.drainOnDead(ch, what, acceptOnDead, msg)
		default:
		}
		return msg, nil
	case <-timer.C:
		select { // the reply may have landed as the timer fired
		case msg := <-ch:
			return msg, nil
		default:
		}
		return nil, fmt.Errorf("replclient: timeout waiting %s: %w", what, ErrOpTimeout)
	case <-ctx.Done():
		// Caller cancellation is honored directly rather than draining
		// ch (the Option 1 contract): daemon RPC contexts are
		// server-side timeouts and shutdowns, never agent-initiated
		// cancels, so the context's own error is the truthful verdict.
		return nil, fmt.Errorf("replclient: %s: %w", what, ctx.Err())
	case <-c.deadCh:
		return c.drainOnDead(ch, what, acceptOnDead, nil)
	}
}

// drainOnDead classifies the replies already buffered for a wait whose
// link died: an error reply, or a reply acceptOnDead calls terminal,
// ends the wait; earlier mid-stream acks are discarded — the pump must
// never write again onto the dead link. first, when non-nil, is a
// reply already pulled off ch by the caller. When nothing acceptable
// is buffered, the death error is the verdict.
func (c *Client) drainOnDead(ch <-chan map[string]any, what string, acceptOnDead func(map[string]any) bool, first map[string]any) (map[string]any, error) {
	msg := first
	for {
		if msg != nil {
			if _, isErr := msg["error"].(map[string]any); isErr {
				return msg, nil
			}
			if acceptOnDead != nil && acceptOnDead(msg) {
				return msg, nil
			}
			// a mid-stream {received} ack on a dead link: discard it
		}
		select {
		case msg = <-ch:
		default:
			return nil, c.deadErr(what)
		}
	}
}

// FsStreamWrite uploads data to path over the v8 stream lane (see the
// file header for the wire contract). sha256hex, when non-empty, rides
// the open and the commit verdict (sha_ok must be true). The wait
// budget scales with the payload so slow flash never draws a false
// timeout: ≥64KB/s allowance plus a fixed margin.
func (c *Client) FsStreamWrite(ctx context.Context, path string, data []byte, sha256hex string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("replclient: fs.stream_write %s: %w", path, err)
	}
	if err := c.deadErr("fs.stream_write"); err != nil {
		return err
	}
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	c.mu.Unlock()

	args := map[string]any{"path": path, "expected_len": len(data)}
	if sha256hex != "" {
		args["sha256"] = sha256hex
	}
	payload, err := encodeRequest("fs.stream_write", id, args)
	if err != nil {
		return fmt.Errorf("replclient: encode fs.stream_write: %w", err)
	}
	f, err := frame(payload)
	if err != nil {
		return fmt.Errorf("replclient: fs.stream_write %s: %w", path, err)
	}

	ch := c.rt.register(id)
	defer c.rt.unregister(id)
	if _, err := c.write(f); err != nil {
		c.markDead("link write failed: " + err.Error())
		return fmt.Errorf("%w: write fs.stream_write: %v", ErrDead, err)
	}

	budget := func() time.Duration {
		b := opTimeout("fs.stream_write")
		min := time.Duration(len(data)) / (64 * 1024) * time.Second
		if min > b {
			b = min
		}
		return b + 15*time.Second
	}

	msg, err := c.streamWait(ctx, ch, "fs.stream_write ack", budget(), func(msg map[string]any) bool {
		// on a dead link only the expected_len==0 direct-commit shape
		// may end the open wait; a {streaming} ack would send the pump
		// onto the dead link
		res, _ := msg["result"].(map[string]any)
		v, _ := res["committed"].(bool)
		return v
	})
	if err != nil {
		return err
	}
	if e, ok := msg["error"].(map[string]any); ok {
		return opErrOf("fs.stream_write", e)
	}
	res, _ := msg["result"].(map[string]any)
	if v, ok := res["committed"].(bool); ok && v {
		return nil // expected_len==0: the direct-commit shape
	}
	if v, ok := res["streaming"].(bool); !ok || !v {
		return fmt.Errorf("replclient: fs.stream_write %s: unexpected ack shape: %#v", path, msg)
	}

	// The pump discipline is per source: TCP windows (uplinkWindowTCP
	// frames in flight, ack-driven refill — the fw's 256KB ring absorbs them
	// and TCP itself never reorders), CDC stays STRICT stop-and-wait — the
	// board's 12KB RX ring drops bytes past it, so one un-acked frame is the
	// most a USB link may ever have on the wire. The wire contract is
	// unchanged either way: frames in order, per-frame {received} acks
	// consumed, the final frame's reply the commit. The shared pumps carry
	// the lane's terminal-shape check (uploadLane below); ota_stream.go is
	// the second cargo.
	lane := uploadLane{name: "fs.stream_write", commit: fsCommitCheck(path, sha256hex),
		isTerminal: func(res map[string]any) bool {
			v, _ := res["committed"].(bool)
			return v
		}}
	if c.link.Kind() == "tcp" {
		return c.pumpUplinkWindowed(ctx, ch, lane, data, budget)
	}
	return c.pumpUplinkStrict(ctx, ch, lane, data, budget())
}

// uploadLane names one cargo riding the shared uplink pump (the 0x02
// receive state's two cargo types: the fs file and the v10 OTA
// image): the open op's name (error labels) and the
// commit-shape check. The frames, the per-frame {received} ledger and
// the source-shaped pacing are lane-independent — one pump, two cargo.
type uploadLane struct {
	name string
	// commit inspects one reply result: done=true means this IS the
	// lane's terminal reply (validated; err carries any shape breach);
	// done=false means it was a mere {received} ack — keep pumping.
	commit func(res map[string]any, total int) (done bool, err error)
	// isTerminal reports whether res is the lane's terminal reply
	// shape — the commit shape without the total (the dead-link drain
	// classifies buffered replies before the pump's validation runs).
	isTerminal func(res map[string]any) bool
}

// fsCommitCheck is the fs lane's terminal shape: {committed:true, len,
// sha_ok?} — the auto-commit at expected_len (the direct-commit shape
// of an expected_len==0 open is handled by the caller before the pump).
func fsCommitCheck(path, sha256hex string) func(map[string]any, int) (bool, error) {
	return func(res map[string]any, total int) (bool, error) {
		if v, ok := res["committed"].(bool); !ok || !v {
			return false, nil
		}
		if want, _ := res["len"].(int64); want != int64(total) {
			return true, fmt.Errorf("replclient: fs.stream_write %s: committed len %d, want %d", path, want, total)
		}
		if sha256hex != "" {
			if ok, _ := res["sha_ok"].(bool); !ok {
				return true, fmt.Errorf("replclient: fs.stream_write %s: commit lacks sha_ok", path)
			}
		}
		return true, nil
	}
}

// pumpUplinkStrict is the CDC-source pump: strict stop-and-wait — one
// un-acked frame on the wire at a time (the 12KB RX-ring discipline).
func (c *Client) pumpUplinkStrict(ctx context.Context, ch <-chan map[string]any, lane uploadLane, data []byte, budget time.Duration) error {
	sent := 0
	seq := uint32(0)
	for sent < len(data) {
		end := sent + usbStreamChunk
		if end > len(data) {
			end = len(data)
		}
		chunk := data[sent:end]
		if _, err := c.write(uplinkFrame(seq, chunk)); err != nil {
			c.markDead("link write failed: " + err.Error())
			return fmt.Errorf("%w: %s %dB pump: %v", ErrDead, lane.name, len(data), err)
		}
		sent = end
		seq++
		msg, err := c.streamWait(ctx, ch, fmt.Sprintf("%s frame ack (%d/%dB)", lane.name, sent, len(data)), budget, func(msg map[string]any) bool {
			// on a dead link only the terminal reply may end the frame
			// wait, and only once every byte is already on the wire —
			// an accepted mid-stream ack would write another frame
			// onto the dead link
			if sent != len(data) {
				return false
			}
			res, _ := msg["result"].(map[string]any)
			return lane.isTerminal(res)
		})
		if err != nil {
			return err
		}
		if e, ok := msg["error"].(map[string]any); ok {
			return opErrOf(lane.name, e) // mid-stream api refusal (overflow / append failure / the ota commit verdict)
		}
		res, _ := msg["result"].(map[string]any)
		done, cerr := lane.commit(res, len(data))
		if done {
			return cerr // the final frame's auto-commit (no {received} precedes it)
		}
		if got, _ := res["received"].(int64); got != int64(sent) {
			return fmt.Errorf("replclient: %s: ack received=%d, want %d", lane.name, got, sent)
		}
	}
	// All frames acked {received} without a commit: the fw's contract
	// auto-commits at expected_len — silence here is a protocol breach.
	return fmt.Errorf("replclient: %s: frames exhausted without a commit reply", lane.name)
}

// pumpUplinkWindowed is the TCP-source pump: keep up to
// uplinkWindowTCP frames in flight, refill on every ack. Acks are
// cumulative ({received} = bytes accepted so far) and arrive strictly
// in frame order (one TCP byte stream, the fw replies per frame), so
// the inflight ledger of frame-end offsets validates each ack against
// a real frame boundary: exactly the next frame's end normally, or a
// LATER in-flight frame's end when one reply was lost board-side —
// the fw answers every frame through a per-connection TX queue that
// is fire-and-forget, so a starved drain can drop a reply frame while
// the data bytes all land; the ledger is then stale, not the payload
// short, and the frames the ack covers pop together (the window skips
// a beat). A value ahead of the window, behind it, or between frame
// boundaries is still a protocol breach. The commit is legal whenever
// every byte is on the wire (the final frame's reply replaces its
// {received} ack, so a lost ack can leave stale ledger entries under
// the commit) — the commit reply's own len/sha verdict is the proof
// the payload landed. A write failure, an ack gap, or a mid-stream
// error reply surfaces exactly like the strict pump — the caller
// redials once and reruns the whole upload (the fs off=0 truncate
// restart and the ota begin's idempotent re-push are both safe
// restarts).
func (c *Client) pumpUplinkWindowed(ctx context.Context, ch <-chan map[string]any, lane uploadLane, data []byte, budget func() time.Duration) error {
	sent := 0
	seq := uint32(0)
	var inflight []int // frame-end offsets, oldest first
	for {
		for sent < len(data) && len(inflight) < uplinkWindowTCP {
			end := sent + FsStreamChunk
			if end > len(data) {
				end = len(data)
			}
			if _, err := c.write(uplinkFrame(seq, data[sent:end])); err != nil {
				c.markDead("link write failed: " + err.Error())
				return fmt.Errorf("%w: %s %dB pump: %v", ErrDead, lane.name, len(data), err)
			}
			sent = end
			seq++
			inflight = append(inflight, sent)
		}
		if len(inflight) == 0 {
			break // everything acked; the commit must have been the exit
		}
		var acceptOnDead func(map[string]any) bool
		if sent == len(data) {
			// every byte is already on the wire — the refill loop's
			// `for sent < len(data)` cannot write again — so each
			// remaining buffered ack is accepted and validated in
			// order until the buffered commit or error surfaces, or
			// the buffer empties and the next wait returns the death
			// error. While frames remain unwritten, only an error
			// reply may end the wait: an accepted {received} would
			// refill the window onto the dead link.
			acceptOnDead = func(map[string]any) bool { return true }
		}
		msg, err := c.streamWait(ctx, ch, fmt.Sprintf("%s frame ack (%d/%dB)", lane.name, sent, len(data)), budget(), acceptOnDead)
		if err != nil {
			return err
		}
		if e, ok := msg["error"].(map[string]any); ok {
			return opErrOf(lane.name, e) // mid-stream api refusal (overflow / append failure / the ota commit verdict)
		}
		res, _ := msg["result"].(map[string]any)
		done, cerr := lane.commit(res, len(data))
		if done {
			// the final frame's auto-commit. The gate is bytes-on-wire,
			// not the ledger: a reply frame lost board-side (the fw's
			// TX queue is fire-and-forget) leaves stale ledger entries,
			// not missing bytes — the commit reply's own len/sha
			// verdict is the proof the payload landed.
			if sent != len(data) {
				return fmt.Errorf("replclient: %s: commit at %dB with %dB unwritten", lane.name, len(data), len(data)-sent)
			}
			// The final-window face of the same fw defect: a {received}
			// dropped there has no later ack to name it, so the stale
			// entries surface HERE instead (the final frame's own entry
			// plus each lost ack's). One line through the client's log
			// seam, so this absorption stays visible too.
			if cerr == nil && len(inflight) > 1 {
				c.redial.opts.logf("uplink: %s: absorbed a lost cumulative ack under the commit: len=%d cleared %d stale in-flight frame(s), oldest un-acked end=%d",
					lane.name, len(data), len(inflight)-1, inflight[0])
			}
			return cerr
		}
		if got, _ := res["received"].(int64); got != int64(inflight[0]) {
			// Acks are cumulative counters, and the fw answers every
			// frame through a per-connection TX queue that is
			// fire-and-forget: a starved drain can drop ONE {received}
			// reply while the frame's bytes all land. The next ack then
			// names a LATER in-flight frame's end — accept it and pop
			// every frame it covers (the window skips a beat); the
			// ledger is stale, the payload is not short. Anything else
			// — ahead of the window, behind it, or between frame
			// boundaries — stays a protocol breach.
			hit := -1
			for i := range inflight {
				if got == int64(inflight[i]) {
					hit = i
					break
				}
			}
			if hit < 0 {
				return fmt.Errorf("replclient: %s: ack received=%d, want %d", lane.name, got, inflight[0])
			}
			// Logged, not silent: a board-side reply drop the client
			// absorbs is logged so it stays visible. The seam is the
			// client's log hook (nil for NewClient-built clients).
			c.redial.opts.logf("uplink: %s: absorbed a lost cumulative ack: received=%d covers %d in-flight frame(s), oldest expected end=%d",
				lane.name, got, hit+1, inflight[0])
			inflight = inflight[hit+1:]
			continue
		}
		inflight = inflight[1:]
	}
	// All frames acked {received} without a commit: the fw's contract
	// auto-commits at expected_len — silence here is a protocol breach.
	return fmt.Errorf("replclient: %s: frames exhausted without a commit reply", lane.name)
}

// opErrOf packs a board error reply as an *OpError.
func opErrOf(op string, e map[string]any) error {
	class, _ := e["class"].(string)
	msg, _ := e["msg"].(string)
	return &OpError{Op: op, Class: class, Msg: msg}
}
