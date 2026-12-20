package replclient

// fs_stream_test.go — the v8 upload lane's client half:
// FsStreamWrite opens a stream with fs.stream_write (ack), pumps the
// payload as ch=253 0x02 frames ack-paced (the CDC driver drops bytes
// past its 12KB ring — back-to-back frames desync; the per-frame
// {received} ack is the flow control), and lands the file on the
// expected_len auto-commit (the second reply shape carrying the open
// request's id). The mock board plays the fw's exact wire behavior:
// uplink frames consumed only after fs.stream_write (a 0x02 outside it
// is the fatal violation),
// ch checked, per-frame acks, commit with sha verdict.

import (
	"context"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// streamRecording captures what the mock board saw on the uplink lane.
// mu guards the appends (the serve goroutine) against concurrent flight
// polling from test goroutines (the window tests watch frames arrive
// while the pump is still mid-upload).
type streamRecording struct {
	mu       sync.Mutex
	frames   [][]byte // concatenated payload bytes per data frame
	chs      []byte
	fatalMsg string
}

// count reports how many frames arrived so far (safe while the pump runs).
func (r *streamRecording) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.frames)
}

// scriptStream arms the mock board's upload lane for path: the open
// reply (ack or direct commit), per-frame {received} acks, and the
// auto-commit with the sha verdict over what actually arrived.
func scriptStream(b *mockBoard, path string, wantSha string, failCommit bool) *streamRecording {
	rec := &streamRecording{}
	st := &mockUpstream{path: path, wantSha: wantSha, failCommit: failCommit, rec: rec}
	b.setUplink(st)
	return rec
}

func TestFsStreamWriteHappyPath(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	data := make([]byte, 150000)
	for i := range data {
		data[i] = byte(i*7 + 3)
	}
	rec := scriptStream(b, "/lua/big.tmp", "", false)
	if err := c.FsStreamWrite(context.Background(), "/lua/big.tmp", data, ""); err != nil {
		t.Fatalf("FsStreamWrite: %v", err)
	}
	// frames: chunk count at the lane's chunk size, byte-exact union
	wantChunks := (len(data) + FsStreamChunk - 1) / FsStreamChunk
	if len(rec.frames) != wantChunks {
		t.Fatalf("board saw %d frames, want %d", len(rec.frames), wantChunks)
	}
	var all []byte
	for _, f := range rec.frames {
		all = append(all, f...)
	}
	if string(all) != string(data) {
		t.Fatalf("uplink bytes diverge: got %d bytes, want %d", len(all), len(data))
	}
	for _, ch := range rec.chs {
		if ch != 253 {
			t.Fatalf("uplink frame ch=%d, want 253", ch)
		}
	}
}

func TestFsStreamWriteShaVerdict(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	data := []byte("stream me across the lane")
	rec := scriptStream(b, "/lua/x.tmp", "sha-will-be-computed", false)
	if err := c.FsStreamWrite(context.Background(), "/lua/x.tmp", data, "sha-will-be-computed"); err != nil {
		t.Fatalf("FsStreamWrite: %v", err)
	}
	if len(rec.frames) != 1 || string(rec.frames[0]) != string(data) {
		t.Fatalf("frames = %v", rec.frames)
	}
}

func TestFsStreamWriteCommitRefusal(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	scriptStream(b, "/lua/y.tmp", "", true)
	err := c.FsStreamWrite(context.Background(), "/lua/y.tmp", []byte("payload"), "")
	if err == nil {
		t.Fatal("commit refusal must surface")
	}
	var oe *OpError
	if !errors.As(err, &oe) || oe.Class != "api" {
		t.Fatalf("err = %v, want api OpError", err)
	}
	if !strings.Contains(oe.Msg, "stream commit failed") {
		t.Fatalf("msg = %q", oe.Msg)
	}
}

func TestFsStreamWriteDeadMidPump(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	data := make([]byte, 3*FsStreamChunk)
	st := &mockUpstream{path: "/lua/z.tmp", rec: &streamRecording{}, killAfterFrame: 1, kill: b}
	b.setUplink(st)
	err := c.FsStreamWrite(context.Background(), "/lua/z.tmp", data, "")
	if err == nil {
		t.Fatal("dead link mid-pump must surface")
	}
}

func TestFsStreamWriteEmptyFile(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	rec := scriptStream(b, "/lua/empty.tmp", "", false)
	if err := c.FsStreamWrite(context.Background(), "/lua/empty.tmp", nil, ""); err != nil {
		t.Fatalf("empty stream: %v", err)
	}
	if len(rec.frames) != 0 {
		t.Fatalf("empty stream sent %d frames", len(rec.frames))
	}
}

func TestFsStreamWriteOpenRefused(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	b.handlers["fs.stream_write"] = func(args map[string]any) (map[string]any, *boardError) {
		return nil, &boardError{class: "api", msg: "stream already active on this connection (path '/lua/a.tmp') - fs.stream_abort it first"}
	}
	err := c.FsStreamWrite(context.Background(), "/lua/b.tmp", []byte("x"), "")
	var oe *OpError
	if !errors.As(err, &oe) || oe.Class != "api" ||
		!strings.Contains(oe.Msg, "already active") {
		t.Fatalf("err = %v, want the board's refusal verbatim", err)
	}
}

// usbKindLink masks the mock's pipe as a CDC source (Kind "usb") — the
// pump discipline is per source and the strict leg must hold there.
type usbKindLink struct{ Link }

func (usbKindLink) Kind() string { return "usb" }

// parkAcks_ arms a stream's reply parking (see deliverStreamReply).
func (b *mockBoard) parkAcks_(st *mockUpstream) {
	b.mu.Lock()
	st.parkAcks = true
	b.mu.Unlock()
}

// TestFsStreamWriteTCPWindowFlight: the TCP pump keeps
// uplinkWindowTCP frames on the wire with ZERO acks returned — the
// flight window is real (strict stop-and-wait would park at 1) — and
// never exceeds it; releasing the parked acks completes the upload
// byte-exact with every per-frame ack consumed in order.
func TestFsStreamWriteTCPWindowFlight(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	const frames = 20
	data := make([]byte, frames*FsStreamChunk)
	for i := range data {
		data[i] = byte(i*11 + 5)
	}
	st := &mockUpstream{path: "/lua/w.tmp", rec: &streamRecording{}}
	b.setUplink(st)
	b.parkAcks_(st)

	type res struct {
		err error
	}
	done := make(chan res, 1)
	go func() { done <- res{c.FsStreamWrite(context.Background(), "/lua/w.tmp", data, "")} }()

	// zero acks sent, yet the window fills: exactly uplinkWindowTCP
	// frames arrive at the board (parked replies prove none came back).
	waitFor(t, func() bool { return st.rec.count() >= uplinkWindowTCP })
	time.Sleep(60 * time.Millisecond) // give a would-be 7th frame time to misbehave
	if n := st.rec.count(); n != uplinkWindowTCP {
		t.Fatalf("flight depth with zero acks = %d, want exactly %d", n, uplinkWindowTCP)
	}
	b.unparkStreamAcks(st)

	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("FsStreamWrite: %v", r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("upload did not finish after ack release")
	}
	got := st.rec.countFrames()
	if len(got) != frames {
		t.Fatalf("board saw %d frames, want %d", len(got), frames)
	}
	var all []byte
	for _, f := range got {
		all = append(all, f...)
	}
	if string(all) != string(data) {
		t.Fatalf("uplink bytes diverge: %dB vs %dB", len(all), len(data))
	}
}

// TestFsStreamWriteUSBFrameFitsDriverRing: the CDC frame bound keeps
// each frame whole inside the fw's 12288B driver RX ring (the ISR
// drops past-full packets — a burst bigger than the ring loses its
// tail however strict the pacing; pinned against regression to the
// old 32768B USB bound).
func TestFsStreamWriteUSBFrameFitsDriverRing(t *testing.T) {
	if usbStreamChunk+uplinkFrameOverhead >= 12288 {
		t.Fatalf("usb frame %dB + overhead does not fit the 12288B driver ring", usbStreamChunk)
	}
}

// uplinkFrameOverhead is the wire bytes around a frame's payload.
const uplinkFrameOverhead = 10

// TestFsStreamWriteUSBStrictPacing: the CDC pump stays strict
// stop-and-wait — with the first frame's ack parked, a second frame
// must NOT reach the board (the 12KB RX ring discipline: one un-acked
// frame is the most a USB link may have on the wire).
func TestFsStreamWriteUSBStrictPacing(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(usbKindLink{b.Link})
	defer c.Close()

	data := make([]byte, 3*usbStreamChunk)
	st := &mockUpstream{path: "/lua/u.tmp", rec: &streamRecording{}}
	b.setUplink(st)
	b.parkAcks_(st)

	done := make(chan error, 1)
	go func() { done <- c.FsStreamWrite(context.Background(), "/lua/u.tmp", data, "") }()

	waitFor(t, func() bool { return st.rec.count() >= 1 })
	time.Sleep(80 * time.Millisecond)
	if n := st.rec.count(); n != 1 {
		t.Fatalf("strict source put %d frames on the wire before the first ack, want 1", n)
	}
	b.unparkStreamAcks(st)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("FsStreamWrite: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("upload did not finish after ack release")
	}
	if n := st.rec.count(); n != 3 {
		t.Fatalf("board saw %d frames, want 3", n)
	}
}

// TestFsStreamWriteWindowAckGap: an ack that does not name exactly the
// next in-flight frame's end is refused — the ledger is strict even
// with a window open (a cumulative count skipping ahead or lagging is
// a protocol breach, not something to resync around).
func TestFsStreamWriteWindowAckGap(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	data := make([]byte, 4*FsStreamChunk)
	st := &mockUpstream{path: "/lua/g.tmp", rec: &streamRecording{}, skew: 7}
	b.setUplink(st)

	err := c.FsStreamWrite(context.Background(), "/lua/g.tmp", data, "")
	if err == nil || !strings.Contains(err.Error(), "ack received=") {
		t.Fatalf("err = %v, want the ack-ledger refusal", err)
	}
}

// ackAbsorbLogRe pins the lost-ack absorption line the windowed pump
// logs — exactly one per absorbed skip: mid-stream when a later
// in-flight frame's end names the lost reply, or under the commit
// when the lost ack's stale entries surface there instead.
var ackAbsorbLogRe = regexp.MustCompile(`^uplink: \S+: absorbed a lost cumulative ack`)

// ackAbsorbLines returns the collector's absorption lines.
func ackAbsorbLines(l *logCollector) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, s := range l.lines {
		if ackAbsorbLogRe.MatchString(s) {
			out = append(out, s)
		}
	}
	return out
}

// TestOtaAckDropAbsorbed: the production failure shape, absorbed (the
// board-side reply-drop mechanism is in the pump doc, fs_stream.go).
// The mock drops one cumulative {received} ack (the 35th frame's,
// ending at 1146880 of a 1609648B image) while the frame's bytes all
// land. The windowed pump must accept the next ack — it names a
// LATER in-flight frame's end — pop every frame it covers, and land
// the staged commit with the payload byte-exact.
func TestOtaAckDropAbsorbed(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	logs := &logCollector{} // the absorption must be visible, not silent
	c.redial.opts.Log = logs.logf

	data := make([]byte, 1609648)
	for i := range data {
		data[i] = byte(i*31 + 3)
	}
	sha := strings.Repeat("a", 64)
	rec := &streamRecording{}
	st := &mockUpstream{ota: true, wantSha: sha, rec: rec, dropAckAt: 1146880}
	b.setUplink(st)

	slot, err := c.OtaStreamWrite(context.Background(), data, sha)
	if err != nil {
		t.Fatalf("the dropped ack must be absorbed, not failed: %v", err)
	}
	if slot != "ota_1" {
		t.Fatalf("slot = %q, want ota_1", slot)
	}
	// received == expected is what makes the mock fire the auto-commit,
	// and a nil return is only reachable through the validated staged
	// reply — together they prove the commit landed.
	if st.received != len(data) {
		t.Fatalf("board received %dB, want %dB", st.received, len(data))
	}
	var all []byte
	for _, f := range rec.countFrames() {
		all = append(all, f...)
	}
	if string(all) != string(data) {
		t.Fatalf("uplink bytes diverge: %dB vs %dB", len(all), len(data))
	}
	lines := ackAbsorbLines(logs)
	if len(lines) != 1 {
		t.Fatalf("the absorbed skip must surface as exactly one anomaly line, got %d: %q", len(lines), logs.lines)
	}
	t.Logf("absorption line: %s", lines[0])
}

// TestFsAckDropAbsorbed: the same lost-ack shape on the fs cargo (one
// pump, two cargo). The drop lands past the first flight window with
// the pump in steady ack-driven refill; the upload still commits
// byte-exact.
func TestFsAckDropAbsorbed(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	logs := &logCollector{} // the absorption must be visible, not silent
	c.redial.opts.Log = logs.logf

	const frames = 10 // first window = uplinkWindowTCP frames; the drop is the ack of frame index uplinkWindowTCP — the first refill frame
	data := make([]byte, frames*FsStreamChunk)
	for i := range data {
		data[i] = byte(i*11 + 5)
	}
	rec := &streamRecording{}
	st := &mockUpstream{path: "/lua/ackdrop.tmp", rec: rec, dropAckAt: 7 * FsStreamChunk}
	b.setUplink(st)

	if err := c.FsStreamWrite(context.Background(), "/lua/ackdrop.tmp", data, ""); err != nil {
		t.Fatalf("the dropped ack must be absorbed, not failed: %v", err)
	}
	got := rec.countFrames()
	if len(got) != frames {
		t.Fatalf("board saw %d frames, want %d", len(got), frames)
	}
	var all []byte
	for _, f := range got {
		all = append(all, f...)
	}
	if string(all) != string(data) {
		t.Fatalf("uplink bytes diverge: %dB vs %dB", len(all), len(data))
	}
	lines := ackAbsorbLines(logs)
	if len(lines) != 1 {
		t.Fatalf("the absorbed skip must surface as exactly one anomaly line, got %d: %q", len(lines), logs.lines)
	}
	t.Logf("absorption line: %s", lines[0])
}

// TestOtaFinalWindowAckDropAbsorbed: the drop in the FINAL window —
// the last full frame's ack (49×FsStreamChunk of the production
// image's exact 49-frames-plus-4016B-tail shape). The final frame's
// reply is the commit itself, so it arrives with stale ledger entries;
// the bytes-on-wire commit gate accepts it (every byte was sent — the
// staged reply's len/sha verdict is the proof) instead of the old
// un-acked refusal.
func TestOtaFinalWindowAckDropAbsorbed(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	logs := &logCollector{} // the absorption must be visible, not silent
	c.redial.opts.Log = logs.logf

	data := make([]byte, 49*FsStreamChunk+4016)
	for i := range data {
		data[i] = byte(i*17 + 9)
	}
	sha := strings.Repeat("c", 64)
	rec := &streamRecording{}
	st := &mockUpstream{ota: true, wantSha: sha, rec: rec, dropAckAt: 49 * FsStreamChunk}
	b.setUplink(st)

	slot, err := c.OtaStreamWrite(context.Background(), data, sha)
	if err != nil {
		t.Fatalf("the final-window drop must be absorbed by the commit gate: %v", err)
	}
	if slot != "ota_1" {
		t.Fatalf("slot = %q, want ota_1", slot)
	}
	if st.received != len(data) {
		t.Fatalf("board received %dB, want %dB", st.received, len(data))
	}
	var all []byte
	for _, f := range rec.countFrames() {
		all = append(all, f...)
	}
	if string(all) != string(data) {
		t.Fatalf("uplink bytes diverge: %dB vs %dB", len(all), len(data))
	}
	lines := ackAbsorbLines(logs)
	if len(lines) != 1 {
		t.Fatalf("the absorbed skip must surface as exactly one anomaly line, got %d: %q", len(lines), logs.lines)
	}
	t.Logf("absorption line: %s", lines[0])
}

// TestUplinkAckSkewStillRefused: the cumulative tolerance accepts only
// REAL frame boundaries. The first frame's ack is dropped and every
// ack arriving after it is skewed +7 — a value that is neither the
// oldest in-flight end nor any later one — so the ledger refusal stays
// armed (a desynced counter is a protocol breach, not the lost-reply
// shape the tolerance exists for). This held before the change and
// must hold after it.
func TestUplinkAckSkewStillRefused(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	logs := &logCollector{} // a refusal must not be logged as an absorption
	c.redial.opts.Log = logs.logf

	data := make([]byte, 4*FsStreamChunk)
	st := &mockUpstream{path: "/lua/ackskew.tmp", rec: &streamRecording{},
		dropAckAt: FsStreamChunk, skew: 7}
	b.setUplink(st)

	err := c.FsStreamWrite(context.Background(), "/lua/ackskew.tmp", data, "")
	wantRe := regexp.MustCompile(`ack received=\d+, want \d+`)
	if err == nil || !wantRe.MatchString(err.Error()) {
		t.Fatalf("err = %v, want the ack-ledger refusal (ack received=N, want M)", err)
	}
	if lines := ackAbsorbLines(logs); len(lines) != 0 {
		t.Fatalf("a refusal is not an absorption, yet %d anomaly line(s): %q", len(lines), lines)
	}
}

func TestUplinkFrameShape(t *testing.T) {
	p := []byte{1, 2, 3}
	f := uplinkFrame(7, p)
	if len(f) != 4+1+1+4+3 {
		t.Fatalf("len = %d", len(f))
	}
	if f[4] != 0x02 || f[5] != 253 {
		t.Fatalf("type/ch = %#x/%d", f[4], f[5])
	}
	if f[6] != 0 || f[7] != 0 || f[8] != 0 || f[9] != 7 {
		t.Fatalf("seq bytes = %v", f[6:10])
	}
	if string(f[10:]) != string(p) {
		t.Fatal("payload tail mismatch")
	}
	// the length prefix counts type+subheader+payload (the stream-frame rule)
	got := int(f[0])<<24 | int(f[1])<<16 | int(f[2])<<8 | int(f[3])
	if got != 1+5+len(p) {
		t.Fatalf("len prefix = %d", got)
	}
}

// mockUpstream is the mock board's upload-lane state for one stream
// (mirrors the fw: one active stream per connection). ota flips the
// lane to the v10 cargo: the open op is ota.begin (no path, a slot
// label instead) and the auto-commit reply is the staged shape.
type mockUpstream struct {
	path           string
	wantSha        string
	failCommit     bool
	rec            *streamRecording
	received       int
	expected       int64
	id             any
	killAfterFrame int // 0 = never; 1+ = kill the link after N frames
	kill           *mockBoard

	ota  bool   // the ota cargo: ota.begin opens, {staged:true,...} commits
	slot string // the lane's slot label (ota only; default below)

	parkAcks bool             // park replies instead of sending (flight tests)
	pending  []map[string]any // parked replies (under mockBoard.mu)
	skew     int              // report received+N in acks (the ack-gap test)

	dropAckAt int // consume the frame ENDING at this byte offset but never send its {received} ack (a board-side reply drop; see the pump doc, fs_stream.go); 0 = never
}

// setUplink arms (or with nil clears) the board's upload lane; the
// fs.stream_write handler and the 0x02 consumption path both consult
// it. Outside an armed stream a host→board 0x02 stays the fatal
// violation.
func (b *mockBoard) setUplink(st *mockUpstream) {
	b.mu.Lock()
	b.uplink = st
	b.mu.Unlock()
	if st != nil {
		if st.slot == "" {
			st.slot = "ota_1"
		}
		prev := b.handlers["fs.stream_write"]
		b.handlers["fs.stream_write"] = func(args map[string]any) (map[string]any, *boardError) {
			if prev != nil {
				// a test's own script wins (the refusal tests)
				if _, berr := prev(args); berr != nil {
					return nil, berr
				}
			}
			b.mu.Lock()
			if n := len(b.requests); n > 0 {
				st.id = b.requests[n-1].id
			}
			b.mu.Unlock()
			st.expected, _ = args["expected_len"].(int64)
			st.received = 0
			if st.expected == 0 {
				return map[string]any{
					"committed": true, "path": st.path, "len": int64(0),
				}, nil
			}
			return map[string]any{
				"streaming": true, "path": st.path,
				"expected_len": st.expected,
			}, nil
		}
		if st.ota {
			// the ota cargo's open: same id-capture dance, the ack carries
			// the target slot instead of a path (the fw's frozen v10 shape)
			b.handlers["ota.begin"] = func(args map[string]any) (map[string]any, *boardError) {
				b.mu.Lock()
				if n := len(b.requests); n > 0 {
					st.id = b.requests[n-1].id
				}
				b.mu.Unlock()
				ln, _ := args["len"].(int64)
				st.expected = ln
				st.received = 0
				return map[string]any{
					"streaming": true, "slot": st.slot, "expected_len": ln,
				}, nil
			}
		}
	}
}

// consumeUplink: one host→board 0x02 body ([ch][seq][payload] — the
// reader strips the type byte) against the armed stream. Per-frame ack
// {received} or the auto-commit; false = not a legal uplink frame (the
// fatal violation the mock then plays, exactly like the pre-v8 fw).
func (b *mockBoard) consumeUplink(body []byte) bool {
	b.mu.Lock()
	st := b.uplink
	b.mu.Unlock()
	if st == nil || len(body) < 5 {
		return false
	}
	if body[0] != 253 {
		return false
	}
	payload := body[5:]
	st.rec.mu.Lock()
	st.rec.frames = append(st.rec.frames, append([]byte{}, payload...))
	st.rec.chs = append(st.rec.chs, body[0])
	st.rec.mu.Unlock()
	st.received += len(payload)
	if st.killAfterFrame > 0 && len(st.rec.countFrames()) >= st.killAfterFrame && st.kill != nil {
		st.kill.conn.Close()
		return true // consumed but the link is dying
	}
	if int64(st.received) < st.expected {
		if st.dropAckAt > 0 && st.received == st.dropAckAt {
			// the frame was consumed whole, but its {received} reply
			// never left the board: the fw's per-conn TX queue is
			// fire-and-forget and a full queue drops the reply frame —
			// the bytes land, one cumulative ack goes missing. Later
			// acks still report the true cumulative count, exactly the
			// production failure shape. (Only a {received} reply is
			// droppable; the commit reply fires at received ==
			// expected and is never affected.)
			return true
		}
		rep := map[string]any{"op": "reply", "id": st.id,
			"result": map[string]any{"received": int64(st.received + st.skew)}}
		b.deliverStreamReply(st, rep)
		return true
	}
	// auto-commit: the lane's terminal shape (the fw's frozen fs
	// verdict / v10 ota staged verdict)
	if st.failCommit {
		b.deliverStreamReply(st, map[string]any{"op": "reply", "id": st.id,
			"error": map[string]any{"class": "api",
				"msg": "stream commit failed (scripted)"}})
		return true
	}
	var res map[string]any
	if st.ota {
		res = map[string]any{"staged": true, "slot": st.slot, "len": st.expected, "sha_ok": st.wantSha != ""}
	} else {
		res = map[string]any{"committed": true, "path": st.path, "len": st.expected}
		if st.wantSha != "" {
			res["sha_ok"] = true
		}
	}
	b.deliverStreamReply(st, map[string]any{"op": "reply", "id": st.id, "result": res})
	return true
}

// countFrames snapshots the frame slice under the recording's lock.
func (r *streamRecording) countFrames() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]byte, len(r.frames))
	copy(out, r.frames)
	return out
}

// deliverStreamReply sends one lane reply now, or parks it when the
// stream's acks are parked (the flight tests hold replies back to
// observe how many frames the client puts on the wire un-acked).
func (b *mockBoard) deliverStreamReply(st *mockUpstream, rep map[string]any) {
	b.mu.Lock()
	park := st.parkAcks
	if park {
		st.pending = append(st.pending, rep)
	}
	b.mu.Unlock()
	if !park {
		b.send(rep)
	}
}

// unparkStreamAcks releases every parked reply in order and lets later
// replies flow direct. The whole flush holds the write mutex so the
// ordered pending sequence can never interleave with a newer reply
// (the client would read a later ack first and rightly refuse it).
func (b *mockBoard) unparkStreamAcks(st *mockUpstream) {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	b.mu.Lock()
	st.parkAcks = false
	pending := st.pending
	st.pending = nil
	b.mu.Unlock()
	for _, m := range pending {
		payload, err := encodeMessage(m)
		if err != nil {
			continue
		}
		f, err := frame(payload)
		if err != nil {
			continue
		}
		b.conn.Write(f)
	}
}

var _ = time.Second

// reactLink is a Link whose board side is a scripted reaction queue:
// each frame the client writes releases the next queued reaction into
// the read stream, and a reaction marked eof ends the stream with
// io.EOF — the answer-then-death interleaving the eofLink pattern
// scripts (client_test.go), one reaction per write so multi-frame
// pump scenarios can be staged. parkFrom parks the writer inside
// every write numbered >= parkFrom on the gate (0 parks nothing):
// the router consumes the reaction while the writer is held, forcing
// the delivered-reply-and-death-already-noticed state that the
// stream-lane wait must classify correctly. Writes that start after
// the stream ended fail, like writes on a real link whose board end
// is gone; wire records every frame that reached the link.
type reactLink struct {
	mu        sync.Mutex
	cond      *sync.Cond
	buf       []byte
	eof       bool
	reactions []linkReaction
	writes    int
	wire      [][]byte
	parkFrom  int
	gate      chan struct{}
	kind      string
}

// linkReaction is one scripted board reaction: reply frames released
// into the read stream when the matching client write lands, and
// whether the stream ends (io.EOF) with those bytes.
type linkReaction struct {
	frames [][]byte
	eof    bool
}

// errReactLinkClosed is the write failure after the board end is gone.
var errReactLinkClosed = errors.New("reactlink: the board end of the link is gone")

// newReactClient builds a fresh Client over a scripted reactLink; the
// scenario runner closes the gate once the router has consumed the
// reaction and the death is observed, releasing the parked writer.
func newReactClient(t *testing.T, kind string, reactions []linkReaction, parkFrom int) (*Client, *reactLink) {
	t.Helper()
	l := &reactLink{reactions: reactions, parkFrom: parkFrom, gate: make(chan struct{}), kind: kind}
	l.cond = sync.NewCond(&l.mu)
	c := NewClient(l)
	t.Cleanup(func() { c.Close() })
	return c, l
}

func (l *reactLink) Read(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for len(l.buf) == 0 && !l.eof {
		l.cond.Wait()
	}
	n := copy(p, l.buf)
	l.buf = l.buf[n:]
	var err error
	if len(l.buf) == 0 && l.eof {
		err = io.EOF
	}
	return n, err
}

func (l *reactLink) Write(p []byte) (int, error) {
	l.mu.Lock()
	l.writes++
	if l.eof {
		l.mu.Unlock()
		return 0, errReactLinkClosed
	}
	l.wire = append(l.wire, append([]byte{}, p...))
	if len(l.reactions) > 0 {
		r := l.reactions[0]
		l.reactions = l.reactions[1:]
		for _, f := range r.frames {
			l.buf = append(l.buf, f...)
		}
		if r.eof {
			l.eof = true
		}
		l.cond.Broadcast()
	}
	park := l.parkFrom > 0 && l.writes >= l.parkFrom
	l.mu.Unlock()
	if park {
		<-l.gate // hold the writer inside this write while the router drains
	}
	return len(p), nil
}

func (l *reactLink) Close() error {
	l.mu.Lock()
	l.eof = true
	l.cond.Broadcast()
	l.mu.Unlock()
	return nil
}

func (l *reactLink) Kind() string { return l.kind }

// countWire snapshots the frames that reached the link, in order.
func (l *reactLink) countWire() [][]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([][]byte, len(l.wire))
	copy(out, l.wire)
	return out
}

// streamReplyFrame builds one lane reply frame carrying the open
// request's id (1 on a fresh client) and res as its result.
func streamReplyFrame(t *testing.T, res map[string]any) []byte {
	t.Helper()
	return scriptedFrame(t, map[string]any{"op": "reply", "id": int64(1), "result": res})
}

// streamErrFrame builds one lane error reply frame (id 1).
func streamErrFrame(t *testing.T, class, msg string) []byte {
	t.Helper()
	return scriptedFrame(t, map[string]any{"op": "reply", "id": int64(1),
		"error": map[string]any{"class": class, "msg": msg}})
}

func scriptedFrame(t *testing.T, msg map[string]any) []byte {
	t.Helper()
	payload, err := encodeMessage(msg)
	if err != nil {
		t.Fatalf("encodeMessage: %v", err)
	}
	f, err := frame(payload)
	if err != nil {
		t.Fatalf("frame: %v", err)
	}
	return f
}

// TestFsStreamCommitWinsOverDeath: the commit delivered together with
// the link's end must win over the death notice — what already landed
// resolves before the wake reason is chosen, exactly like a plain Op
// reply. The gate parks the writer inside the final frame's write
// while the router delivers the commit and sees io.EOF, so the frame
// wait parks with the commit buffered and death already noticed; an
// undisciplined wait returns the death error from half of those
// parks. Both pump disciplines are covered — the strict stop-and-wait
// source and the windowed one. 32 iterations each because a single
// pass catches a reintroduced race only when Go's select picks the
// losing branch.
func TestFsStreamCommitWinsOverDeath(t *testing.T) {
	for _, leg := range []struct {
		kind  string
		chunk int
	}{
		{"usb", usbStreamChunk},
		{"tcp", FsStreamChunk},
	} {
		for i := 0; i < 32; i++ {
			runCommitWinsOverDeath(t, leg.kind, leg.chunk, i)
		}
	}
}

func runCommitWinsOverDeath(t *testing.T, kind string, chunk int, i int) {
	t.Helper()
	data := make([]byte, 2*chunk)
	path := "/lua/commit-wins.tmp"
	reactions := []linkReaction{
		{frames: [][]byte{streamReplyFrame(t, map[string]any{
			"streaming": true, "path": path, "expected_len": int64(len(data))})}},
		{frames: [][]byte{streamReplyFrame(t, map[string]any{"received": int64(chunk)})}},
		{frames: [][]byte{streamReplyFrame(t, map[string]any{
			"committed": true, "path": path, "len": int64(len(data)), "sha_ok": true})}, eof: true},
	}
	// the final write (frame 2) releases the commit and ends the stream;
	// the gate holds the writer there while the router consumes both
	c, l := newReactClient(t, kind, reactions, 3)

	done := make(chan error, 1)
	go func() { done <- c.FsStreamWrite(context.Background(), path, data, "") }()
	waitFor(t, c.Dead) // the commit is delivered and the stream end is seen
	close(l.gate)      // the writer returns; the frame wait parks with both facts

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s iteration %d: FsStreamWrite: %v — a delivered commit must outrank the death notice", kind, i, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s iteration %d: FsStreamWrite did not return after the gate opened", kind, i)
	}
	if got := len(l.countWire()); got != 3 {
		t.Fatalf("%s iteration %d: %d frames reached the link, want 3 (open + 2 payload frames)", kind, i, got)
	}
}

// TestFsStreamDirectCommitWinsOverDeath: the expected_len==0 open is
// answered with the commit shape directly, and that reply delivered
// together with io.EOF must still commit the empty file — the
// direct-commit shape is terminal, so the dead-link classify accepts
// it rather than surfacing the death error.
func TestFsStreamDirectCommitWinsOverDeath(t *testing.T) {
	for i := 0; i < 32; i++ {
		path := "/lua/empty-wins.tmp"
		commit := streamReplyFrame(t, map[string]any{"committed": true, "path": path, "len": int64(0)})
		// the open write releases the direct commit and ends the stream;
		// the gate holds the writer while the router consumes both
		c, l := newReactClient(t, "tcp", []linkReaction{{frames: [][]byte{commit}, eof: true}}, 1)

		done := make(chan error, 1)
		go func() { done <- c.FsStreamWrite(context.Background(), path, nil, "") }()
		waitFor(t, c.Dead)
		close(l.gate)

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("iteration %d: FsStreamWrite: %v — a delivered direct commit must outrank the death notice", i, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("iteration %d: FsStreamWrite did not return after the gate opened", i)
		}
		if got := len(l.countWire()); got != 1 {
			t.Fatalf("iteration %d: %d frames reached the link, want 1 (the open request only)", i, got)
		}
	}
}

// TestFsStreamMidAckOnDeadLinkDoesNotWriteAgain: a mid-stream
// {received} ack delivered together with the link's end is not a
// reason to keep pumping — handing it back would send the next frame
// onto the dead link. The wait must discard it and return the death
// error, with zero payload frames beyond the ones already on the
// wire. The strict leg gates inside frame 1's write of a 2-frame
// upload; the windowed leg carries a payload spanning the flight
// window (frame 7 of 8 never sent) and gates inside the last fill
// write, where a wrongly accepted ack would refill the window.
func TestFsStreamMidAckOnDeadLinkDoesNotWriteAgain(t *testing.T) {
	for i := 0; i < 32; i++ {
		runMidAckOnDeadStrict(t, i)
		runMidAckOnDeadWindowed(t, i)
	}
}

func runMidAckOnDeadStrict(t *testing.T, i int) {
	t.Helper()
	data := make([]byte, 2*usbStreamChunk)
	path := "/lua/mid-strict.tmp"
	reactions := []linkReaction{
		{frames: [][]byte{streamReplyFrame(t, map[string]any{
			"streaming": true, "path": path, "expected_len": int64(len(data))})}},
		{frames: [][]byte{streamReplyFrame(t, map[string]any{"received": int64(usbStreamChunk)})}, eof: true},
	}
	c, l := newReactClient(t, "usb", reactions, 2)

	done := make(chan error, 1)
	go func() { done <- c.FsStreamWrite(context.Background(), path, data, "") }()
	waitFor(t, c.Dead)
	close(l.gate)

	select {
	case err := <-done:
		if !errors.Is(err, ErrDead) {
			t.Fatalf("iteration %d: strict err = %v, want ErrDead", i, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("iteration %d: strict leg did not return after the gate opened", i)
	}
	if got := len(l.countWire()); got != 2 {
		t.Fatalf("iteration %d: strict leg put %d frames on the wire, want 2 — frame 2 must not reach the dead link", i, got)
	}
}

func runMidAckOnDeadWindowed(t *testing.T, i int) {
	t.Helper()
	// 8 frames span the flight window: only 6 are on the wire when the
	// first ack arrives together with the link's end, so a pump that
	// wrongly accepted the ack would put frame 7 onto the dead link.
	const frames = 8
	data := make([]byte, frames*FsStreamChunk)
	path := "/lua/mid-windowed.tmp"
	reactions := []linkReaction{{frames: [][]byte{streamReplyFrame(t, map[string]any{
		"streaming": true, "path": path, "expected_len": int64(len(data))})}}}
	for w := 2; w <= uplinkWindowTCP; w++ { // writes 2..6 release nothing
		reactions = append(reactions, linkReaction{})
	}
	reactions = append(reactions, linkReaction{ // write 7 (frame 6): the first ack, then death
		frames: [][]byte{streamReplyFrame(t, map[string]any{"received": int64(FsStreamChunk)})},
		eof:    true,
	})
	c, l := newReactClient(t, "tcp", reactions, uplinkWindowTCP+1)

	done := make(chan error, 1)
	go func() { done <- c.FsStreamWrite(context.Background(), path, data, "") }()
	waitFor(t, c.Dead)
	close(l.gate)

	select {
	case err := <-done:
		if !errors.Is(err, ErrDead) {
			t.Fatalf("iteration %d: windowed err = %v, want ErrDead", i, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("iteration %d: windowed leg did not return after the gate opened", i)
	}
	if got := len(l.countWire()); got != uplinkWindowTCP+1 {
		t.Fatalf("iteration %d: windowed leg put %d frames on the wire, want %d — the refill must not add a frame to the dead link", i, got, uplinkWindowTCP+1)
	}
}

// TestFsStreamWindowedTailBurstRecoversCommit: the windowed pump with
// every byte already on the wire (sent == len) faces a tail burst —
// the buffered {received} acks of the outstanding frames followed by
// the commit — delivered together with the link's end while the
// writer is parked inside the final frame's write. Each buffered ack
// must be validated in order (the inflight ledger) until the commit
// surfaces, so the upload ends committed with zero extra writes.
func TestFsStreamWindowedTailBurstRecoversCommit(t *testing.T) {
	for i := 0; i < 32; i++ {
		runTailBurstRecoversCommit(t, i)
	}
}

func runTailBurstRecoversCommit(t *testing.T, i int) {
	t.Helper()
	const frames = 8 // spans the flight window: the tail waits behind it
	data := make([]byte, frames*FsStreamChunk)
	path := "/lua/tail-burst.tmp"
	// per-frame acks arrive one write late (acks bunch behind a
	// windowed pump): write k+1 releases frame k's ack; the final
	// write releases the commit together with the stream's end
	reactions := []linkReaction{{frames: [][]byte{streamReplyFrame(t, map[string]any{
		"streaming": true, "path": path, "expected_len": int64(len(data))})}}}
	for f := 1; f < frames; f++ {
		reactions = append(reactions, linkReaction{frames: [][]byte{streamReplyFrame(t,
			map[string]any{"received": int64(f * FsStreamChunk)})}})
	}
	reactions = append(reactions, linkReaction{frames: [][]byte{streamReplyFrame(t, map[string]any{
		"committed": true, "path": path, "len": int64(len(data)), "sha_ok": true})}, eof: true})

	c, l := newReactClient(t, "tcp", reactions, frames+1) // the final write parks

	done := make(chan error, 1)
	go func() { done <- c.FsStreamWrite(context.Background(), path, data, "") }()
	waitFor(t, c.Dead)
	close(l.gate)

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("iteration %d: FsStreamWrite: %v — the buffered acks and commit must be drained and validated in order", i, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("iteration %d: FsStreamWrite did not return after the gate opened", i)
	}
	if got := len(l.countWire()); got != frames+1 {
		t.Fatalf("iteration %d: %d frames reached the link, want %d (open + %d payload frames, none extra)", i, got, frames+1, frames)
	}
}

// TestFsStreamErrorBehindAckWinsOverDeath: an api error reply queued
// behind a {received} ack must surface verbatim when the link dies
// with both buffered — the wait discards the mid-stream ack and
// returns the error, never the death notice, and never writes another
// frame. The strict 2-frame leg (gated inside frame 1's write) and a
// windowed 7-frame shape (frame 7 never sent) both pin it.
func TestFsStreamErrorBehindAckWinsOverDeath(t *testing.T) {
	for i := 0; i < 32; i++ {
		runErrorBehindAckStrict(t, i)
		runErrorBehindAckWindowed(t, i)
	}
}

func runErrorBehindAckStrict(t *testing.T, i int) {
	t.Helper()
	data := make([]byte, 2*usbStreamChunk)
	path := "/lua/err-behind.tmp"
	reactions := []linkReaction{
		{frames: [][]byte{streamReplyFrame(t, map[string]any{
			"streaming": true, "path": path, "expected_len": int64(len(data))})}},
		{frames: [][]byte{
			streamReplyFrame(t, map[string]any{"received": int64(usbStreamChunk)}),
			streamErrFrame(t, "api", "disk full"),
		}, eof: true},
	}
	c, l := newReactClient(t, "usb", reactions, 2)

	done := make(chan error, 1)
	go func() { done <- c.FsStreamWrite(context.Background(), path, data, "") }()
	waitFor(t, c.Dead)
	close(l.gate)

	select {
	case err := <-done:
		var oe *OpError
		if !errors.As(err, &oe) || oe.Class != "api" || oe.Msg != "disk full" {
			t.Fatalf("iteration %d: strict err = %v, want the board's api refusal (disk full)", i, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("iteration %d: strict leg did not return after the gate opened", i)
	}
	if got := len(l.countWire()); got != 2 {
		t.Fatalf("iteration %d: strict leg put %d frames on the wire, want 2 — no frame may follow the dead link", i, got)
	}
}

func runErrorBehindAckWindowed(t *testing.T, i int) {
	t.Helper()
	// 7 frames: the flight window fills at 6, so frame 7 is never sent
	// when the ack-plus-error burst lands with the link's end.
	const frames = 7
	data := make([]byte, frames*FsStreamChunk)
	path := "/lua/err-behind-w.tmp"
	reactions := []linkReaction{{frames: [][]byte{streamReplyFrame(t, map[string]any{
		"streaming": true, "path": path, "expected_len": int64(len(data))})}}}
	for w := 2; w <= uplinkWindowTCP; w++ { // writes 2..6 release nothing
		reactions = append(reactions, linkReaction{})
	}
	reactions = append(reactions, linkReaction{ // write 7 (frame 6): the ack, the error, then death
		frames: [][]byte{
			streamReplyFrame(t, map[string]any{"received": int64(FsStreamChunk)}),
			streamErrFrame(t, "api", "disk full"),
		}, eof: true})
	c, l := newReactClient(t, "tcp", reactions, uplinkWindowTCP+1)

	done := make(chan error, 1)
	go func() { done <- c.FsStreamWrite(context.Background(), path, data, "") }()
	waitFor(t, c.Dead)
	close(l.gate)

	select {
	case err := <-done:
		var oe *OpError
		if !errors.As(err, &oe) || oe.Class != "api" || oe.Msg != "disk full" {
			t.Fatalf("iteration %d: windowed err = %v, want the board's api refusal (disk full)", i, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("iteration %d: windowed leg did not return after the gate opened", i)
	}
	if got := len(l.countWire()); got != uplinkWindowTCP+1 {
		t.Fatalf("iteration %d: windowed leg put %d frames on the wire, want %d — no frame may follow the dead link", i, got, uplinkWindowTCP+1)
	}
}

// TestStreamWaitTimerDrainDeliversReply: a reply that lands as the
// wait's timer fires must be returned, not timed out — the same
// delivered-reply-wins rule Op already follows on its timer branch.
// A zero budget forces the expired-timer state with the reply already
// buffered, so whichever case the select commits to, the reply is the
// answer; an un-drained timer branch draws the timeout error from
// half the runs. 32 iterations because the select's pick is random.
func TestStreamWaitTimerDrainDeliversReply(t *testing.T) {
	c, _ := newReactClient(t, "tcp", nil, 0)
	for i := 0; i < 32; i++ {
		ch := make(chan map[string]any, replyBuf)
		ch <- map[string]any{"op": "reply", "id": int64(1),
			"result": map[string]any{"received": int64(7)}}
		msg, err := c.streamWait(context.Background(), ch, "timer-drain probe", 0, nil)
		if err != nil {
			t.Fatalf("iteration %d: streamWait: %v — a reply buffered as the timer fired must be returned", i, err)
		}
		res, _ := msg["result"].(map[string]any)
		if got, _ := res["received"].(int64); got != 7 {
			t.Fatalf("iteration %d: reply result = %#v", i, msg)
		}
	}
	// with nothing buffered the expired timer is the timeout, as ever
	ch := make(chan map[string]any, replyBuf)
	if _, err := c.streamWait(context.Background(), ch, "timer-drain probe", 0, nil); !errors.Is(err, ErrOpTimeout) {
		t.Fatalf("empty wait err = %v, want the timeout", err)
	}
}

// TestStreamWaitHonorsCanceledContext: the lane wait honors caller
// cancellation directly — the context's own error, with no drain of
// the reply channel (daemon RPC contexts are server-side timeouts and
// shutdowns, never agent-initiated cancels).
func TestStreamWaitHonorsCanceledContext(t *testing.T) {
	c, _ := newReactClient(t, "tcp", nil, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.streamWait(ctx, make(chan map[string]any, replyBuf), "cancel probe", time.Second, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}
