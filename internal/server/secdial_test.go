package server

// secdial_test.go — the channel-security routing face (secdial.go):
// dialBoardLink's route decisions against REAL Noise responders
// (flynn, loopback TCP) and plaintext mock boards, the two status
// columns through board_status, and the legacy-plaintext flag gate.
// Every responder is an in-process loopback listener and every vault a
// temp dir with freshly generated random keys — no real board is ever
// dialed; the only key bytes anywhere here are freshly generated.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	noise "github.com/flynn/noise"
	msgpack "github.com/vmihailenco/msgpack/v5"

	"xuansi/internal/board"
	"xuansi/internal/creds"
	"xuansi/internal/discover"
	"xuansi/internal/replclient"
	"xuansi/internal/testutil"
)

// ---------------------------------------------------------------------------
// fake boards: a loopback responder farm with dial counting
// ---------------------------------------------------------------------------

// secLog captures the server's log lines (the leak test reads them
// back; daemon goroutines may log while the test body still runs, so
// the buffer is mutex-guarded).
type secLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *secLog) logf(format string, args ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
	l.mu.Unlock()
}

func (l *secLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, len(l.lines))
	copy(out, l.lines)
	return out
}

// secVault lands a freshly generated random 32-byte master as the
// board's per-board key file (psk/<mac6>.hex — the pairwise vault's
// layout) and returns the master plus the PSK the daemon will derive
// from it.
func secVault(t *testing.T, dir, mac6 string) (master []byte, psk [32]byte) {
	t.Helper()
	master = make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "psk"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "psk", mac6+".hex"), []byte(hex.EncodeToString(master)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	psk, err := replclient.DerivePSK(master)
	if err != nil {
		t.Fatal(err)
	}
	return master, psk
}

// secKey is one more freshly generated 32-byte key (the wrong-key
// boards hold one).
func secKey(t *testing.T) [32]byte {
	t.Helper()
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	return k
}

// secHelloFace is the minimal hello result the fake boards answer
// with. secWord "" keeps the "sec" key absent (older firmware's honest
// nothing).
func secHelloFace(secWord string) map[string]any {
	res := map[string]any{
		"protocol_ver": int64(5), "role": "controller",
		"fw": "xuansi-fw v0.1.0", "fw_build": "deadbee", "fs": true,
	}
	if secWord != "" {
		res["sec"] = secWord
	}
	return res
}

// secFrame wraps one msgpack payload in the frozen wire frame
// ([u32 BE len][u8 0x01][body], len counting the type byte).
func secFrame(payload []byte) []byte {
	f := make([]byte, 5+len(payload))
	binary.BigEndian.PutUint32(f[:4], uint32(1+len(payload)))
	f[4] = 0x01
	copy(f[5:], payload)
	return f
}

// secProtocolErrorFrame is the old board's reaction to bytes that are
// not a frame start — the Noise initiator's [00 30] message-1 header
// reads as an oversize length prefix: exactly one protocol error frame
// with a nil id, then silence.
func secProtocolErrorFrame() []byte {
	payload, err := msgpack.Marshal(map[string]any{
		"op": "reply", "id": nil,
		"error": map[string]any{"class": "protocol", "msg": "frame length 12582912 exceeds 65536"},
	})
	if err != nil {
		panic(err)
	}
	return secFrame(payload)
}

// secServeBoard speaks the minimal board wire protocol over r (frames
// in) and w (replies out): framed msgpack requests, hello answered
// with the scripted face, every other op answered with a canned ok.
// Returns at stream end.
func secServeBoard(r io.Reader, w io.Writer, hello map[string]any) error {
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint32(hdr[:4]))
		if n < 1 || n > 65536 {
			return fmt.Errorf("test board: frame length %d out of range", n)
		}
		if hdr[4] != 0x01 {
			return fmt.Errorf("test board: frame type %#x", hdr[4])
		}
		body := make([]byte, n-1)
		if _, err := io.ReadFull(r, body); err != nil {
			return err
		}
		var msg map[string]any
		if err := msgpack.Unmarshal(body, &msg); err != nil {
			return fmt.Errorf("test board: decode: %w", err)
		}
		reply := map[string]any{"op": "reply", "id": msg["id"]}
		if op, _ := msg["op"].(string); op == "hello" {
			reply["result"] = hello
		} else {
			reply["result"] = map[string]any{"out": "ok"}
		}
		payload, err := msgpack.Marshal(reply)
		if err != nil {
			return err
		}
		if _, err := w.Write(secFrame(payload)); err != nil {
			return err
		}
	}
}

// secNoiseStream is the responder side of the Noise transport: Read
// decrypts [u16 n][n ct] frames (noiseTagLen..NoiseChunkPlainMax+tag),
// Write chunks plaintext through tx — the mirror of the initiator's
// noiseLink.
type secNoiseStream struct {
	conn net.Conn
	rx   *noise.CipherState // initiator -> responder
	tx   *noise.CipherState // responder -> initiator
	buf  []byte
}

func (s *secNoiseStream) Read(p []byte) (int, error) {
	for len(s.buf) == 0 {
		var hdr [2]byte
		if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n < 16 || n > replclient.NoiseChunkPlainMax+16 {
			return 0, fmt.Errorf("test responder: frame length %d", n)
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(s.conn, ct); err != nil {
			return 0, err
		}
		pt, err := s.rx.Decrypt(nil, nil, ct)
		if err != nil {
			return 0, fmt.Errorf("test responder: decrypt: %w", err)
		}
		s.buf = pt
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

func (s *secNoiseStream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > replclient.NoiseChunkPlainMax {
			chunk = chunk[:replclient.NoiseChunkPlainMax]
		}
		ct, err := s.tx.Encrypt(nil, nil, chunk)
		if err != nil {
			return total, err
		}
		wire := make([]byte, 2+len(ct))
		binary.BigEndian.PutUint16(wire, uint16(len(ct)))
		copy(wire[2:], ct)
		if _, err := s.conn.Write(wire); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

// secHandshake runs the responder side of the frozen NNpsk2 handshake
// over r (message 1 in) and w (message 2 out) with the caller's
// prologue (the fake's own derived one, or the forged-id override),
// strict [u16 48][48 bytes] message 1. Returns the transport cipher
// states, tx toward the initiator and rx from it.
func secHandshake(r io.Reader, w io.Writer, psk [32]byte, prologue []byte) (tx, rx *noise.CipherState, err error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:           noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256),
		Pattern:               noise.HandshakeNN, // v1.1.0 has no NNpsk2 constant
		Initiator:             false,
		Prologue:              prologue,
		PresharedKey:          psk[:],
		PresharedKeyPlacement: 2,
	})
	if err != nil {
		return nil, nil, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, nil, err
	}
	if n := int(binary.BigEndian.Uint16(hdr[:])); n != 48 {
		return nil, nil, fmt.Errorf("test responder: message 1 length %d, want 48", n)
	}
	m1 := make([]byte, 48)
	if _, err := io.ReadFull(r, m1); err != nil {
		return nil, nil, err
	}
	if _, _, _, err := hs.ReadMessage(nil, m1); err != nil {
		return nil, nil, err
	}
	m2, csIR, csRI, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, nil, err
	}
	wire := make([]byte, 2+len(m2))
	binary.BigEndian.PutUint16(wire, uint16(len(m2)))
	copy(wire[2:], m2)
	if _, err := w.Write(wire); err != nil {
		return nil, nil, err
	}
	return csRI, csIR, nil
}

// secBoardKind picks the fake board's personality.
type secBoardKind int

const (
	// secBoardNoise speaks the Noise channel (holding the responder's
	// key) and then the board protocol inside it; its hello carries
	// helloSec.
	secBoardNoise secBoardKind = iota
	// secBoardLegacy is plaintext-only: a Noise dial's message 1 gets
	// the old board's protocol error frame, a plaintext dial the board
	// protocol (hello without the sec key — older firmware).
	secBoardLegacy
	// secBoardNoSlot is the multi-slot board holding none of this
	// host's keys: it reads the framed message 1 in full, authenticates
	// no slot, and closes — not a byte of message 2 (the fw no-slot
	// shape; its psk field is decorative, the prologue never matches).
	secBoardNoSlot
	// secBoardSilent reads the framed message 1 and then stays silent
	// with the connection OPEN — the alive-but-unanswering board only
	// the dial's handshake deadline can bound (its kernel answers
	// keepalive, so nothing else ends the wait).
	secBoardSilent
)

// secResponder is the loopback fake board farm. Every accepted
// connection is classified by its first two wire bytes — [00 30] is a
// Noise dial, anything else a plaintext dial — and the two counters
// are the routing assertions: exactly which kind of dial reached the
// board.
type secResponder struct {
	t        *testing.T
	ln       net.Listener
	kind     secBoardKind
	psk      [32]byte // the key this board holds
	prologue []byte   // nil = the one derived from psk; the forged-id shape overrides
	helloSec string   // the hello face's sec word ("" = key absent)

	// The full-board fixtures (zero values keep the ordinary farm):
	// cap > 0 caps the responder's CONCURRENT noise links — a further
	// noise dial is refused the way a full board refuses an extra
	// connection (the frame swallowed, the connection closed without
	// a byte of reply — the read-side close shape); live counts the
	// admitted links. refusePlain closes a plaintext dial without a
	// reply — a real Noise board's reaction to plaintext bytes (its
	// responder reads them as a handshake header of the wrong length).
	// rst resets every accepted connection before reading anything —
	// the full board's accept-time close racing the client's
	// handshake write.
	cap         int
	live        int
	refusePlain bool
	rst         bool

	mu    sync.Mutex
	noise int
	plain int
	conns sync.WaitGroup
}

func startSecResponder(t *testing.T, kind secBoardKind, psk [32]byte, helloSec string) *secResponder {
	return startSecResponderPrologue(t, kind, psk, nil, helloSec)
}

// startSecResponderPrologue is startSecResponder with an explicit Noise
// prologue (nil = the one derived from the board's key).
func startSecResponderPrologue(t *testing.T, kind secBoardKind, psk [32]byte, prologue []byte, helloSec string) *secResponder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &secResponder{t: t, ln: ln, kind: kind, psk: psk, prologue: prologue, helloSec: helloSec}
	t.Cleanup(func() { ln.Close(); r.conns.Wait() })
	go r.accept()
	return r
}

// startSecResponderFixture is startSecResponderPrologue with the
// full-board fixture fields — set BEFORE the accept loop starts, so
// the serve goroutine never reads them unsynchronized.
func startSecResponderFixture(t *testing.T, kind secBoardKind, psk [32]byte, helloSec string, cap int, refusePlain, rst bool) *secResponder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &secResponder{t: t, ln: ln, kind: kind, psk: psk, helloSec: helloSec,
		cap: cap, refusePlain: refusePlain, rst: rst}
	t.Cleanup(func() { ln.Close(); r.conns.Wait() })
	go r.accept()
	return r
}

// startSecResponderForgedID is the forged-id shape: a Noise-capable
// fake that SPEAKS the daemon's psk_id in its prologue (prologue built
// from daemonPSK) while holding held — message 1 authenticates,
// message 2 arrives under the other key, and the mismatch surfaces at
// the initiator's AEAD check (the pre-multislot wrong-key shape).
func startSecResponderForgedID(t *testing.T, daemonPSK, held [32]byte, helloSec string) *secResponder {
	return startSecResponderPrologue(t, secBoardNoise, held, replclient.NoisePrologueFor(replclient.PSKID(daemonPSK)), helloSec)
}

// startSecResponderCap is startSecResponder with a concurrent-noise-
// link cap — the full-board fixture: the first cap noise links get the
// ordinary Noise service, any further noise dial the swallowed-frame
// close (no byte of reply).
func startSecResponderCap(t *testing.T, psk [32]byte, helloSec string, cap int) *secResponder {
	t.Helper()
	return startSecResponderFixture(t, secBoardNoise, psk, helloSec, cap, false, false)
}

// startSecResponderRST is the reset-at-accept board: every connection
// is reset before a byte is read — the full table's accept-time close
// racing the client's handshake write (the send-failure shape when the
// reset lands first, the close shape when it lands late).
func startSecResponderRST(t *testing.T) *secResponder {
	t.Helper()
	return startSecResponderFixture(t, secBoardNoise, secKey(t), "", 0, false, true)
}

// startSecResponderRefusePlain is the Noise board that refuses the
// plaintext leg — the real responder's reaction to plaintext bytes
// (read as a handshake header of the wrong length: close, no reply).
func startSecResponderRefusePlain(t *testing.T, kind secBoardKind, psk [32]byte, helloSec string) *secResponder {
	t.Helper()
	return startSecResponderFixture(t, kind, psk, helloSec, 0, true, false)
}

// addr is the board's dial endpoint (host:port).
func (r *secResponder) addr() (host string, port int) {
	tcp := r.ln.Addr().(*net.TCPAddr)
	return tcp.IP.String(), tcp.Port
}

// addrString is the dial address string.
func (r *secResponder) addrString() string { return r.ln.Addr().String() }

// dials reports the noise and plaintext dial counts.
func (r *secResponder) dials() (noiseN, plain int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.noise, r.plain
}

// liveConns reports the count of admitted (not yet closed) capped
// noise links — the full-board fixture's occupancy.
func (r *secResponder) liveConns() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.live
}

// awaitSecLive waits until the capacity responder's admitted-link
// count reaches want (a relay's teardown is asynchronous).
func awaitSecLive(t *testing.T, r *secResponder, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if r.liveConns() == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("live noise conns = %d, want %d (the fixture's occupancy never settled)", r.liveConns(), want)
}

func (r *secResponder) accept() {
	for {
		conn, err := r.ln.Accept()
		if err != nil {
			return
		}
		r.conns.Add(1)
		go func() {
			defer r.conns.Done()
			r.serve(conn)
		}()
	}
}

func (r *secResponder) count(p *int) {
	r.mu.Lock()
	*p++
	r.mu.Unlock()
}

func (r *secResponder) serve(conn net.Conn) {
	defer conn.Close()
	if r.rst {
		// The full board's accept-time reset: nothing is read, nothing
		// answered. The client's message-1 write fails when the reset
		// lands first (the send-failure shape), else its message-2
		// read does (the close shape) — the dial's own race, which the
		// send-shape test loops until it sees.
		r.count(&r.noise)
		if tc, ok := conn.(*net.TCPConn); ok {
			tc.SetLinger(0) // close sends the reset, not a FIN
		}
		return
	}
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return
	}
	if head[0] == 0x00 && head[1] == 0x30 { // the Noise initiator's message-1 header
		r.count(&r.noise)
		if r.cap > 0 {
			r.mu.Lock()
			full := r.live >= r.cap
			if !full {
				r.live++
			}
			r.mu.Unlock()
			if full {
				// The full board: message 1's body swallowed whole (a
				// clean FIN needs every byte consumed), no slot is
				// consulted, the connection closes without a byte of
				// message 2.
				io.CopyN(io.Discard, conn, 48)
				return
			}
			defer func() { r.mu.Lock(); r.live--; r.mu.Unlock() }()
		}
		switch r.kind {
		case secBoardLegacy:
			// The old board's fatal notice, then SILENCE — park rather
			// than close: closing with message 1's body unread would
			// RST and race the frame's delivery, and the real board
			// stays open and silent after its notice.
			conn.Write(secProtocolErrorFrame())
			io.Copy(io.Discard, conn)
			return
		case secBoardNoSlot:
			// The no-slot board: message 1's body read in full (a clean
			// FIN needs every byte consumed), no slot authenticates, the
			// connection closes without a byte of message 2.
			io.CopyN(io.Discard, conn, 48)
			return
		case secBoardSilent:
			// The silent board: message 1 swallowed, then nothing — the
			// connection stays open until the dial's deadline gives up.
			io.Copy(io.Discard, conn)
			return
		}
		pro := r.prologue
		if pro == nil {
			pro = replclient.NoisePrologueFor(replclient.PSKID(r.psk))
		}
		tx, rx, err := secHandshake(io.MultiReader(bytes.NewReader(head[:]), conn), conn, r.psk, pro)
		if err != nil {
			r.t.Errorf("noise responder handshake: %v", err)
			return
		}
		st := &secNoiseStream{conn: conn, rx: rx, tx: tx}
		if err := secServeBoard(st, st, secHelloFace(r.helloSec)); err != nil &&
			!errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			r.t.Errorf("noise board protocol: %v", err)
		}
		return
	}
	r.count(&r.plain)
	if r.refusePlain {
		// A real Noise board's plaintext reaction: the frame's leading
		// bytes read as a handshake header of the wrong length — the
		// connection closes, no reply, ever.
		return
	}
	if err := secServeBoard(io.MultiReader(bytes.NewReader(head[:]), conn), conn, secHelloFace(r.helloSec)); err != nil &&
		!errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		r.t.Errorf("plaintext board protocol: %v", err)
	}
}

// ---------------------------------------------------------------------------
// environments: a serving Server with the DEFAULT supervisor factory
// ---------------------------------------------------------------------------

// secPinRegistry builds a registry holding exactly one pin-source
// board at host:port — the unknown-sec shape (no TXT, no hello).
func secPinRegistry(t *testing.T, mac6, host string, port int) *discover.Registry {
	t.Helper()
	reg := discover.NewRegistry(nil, nil,
		discover.WithUSB(func(context.Context) ([]discover.Board, error) { return nil, nil }),
		discover.WithMDNS(func(context.Context) ([]discover.Board, error) { return nil, nil }),
	)
	if err := reg.Pin(mac6, host, port); err != nil {
		t.Fatalf("pin %s: %v", mac6, err)
	}
	return reg
}

// newSecEnv builds a serving Server with the DEFAULT supervisor
// factory (no NewSupervisor injection — the seam under test is
// secDialTCP), hermetic state under one temp root, and the caller's
// legacy-plaintext gate. vault is the credential vault's dir — the
// caller seeds it with secVault so the daemon derives the exact key
// the fake board holds. The registry must already carry the board(s).
func newSecEnv(t *testing.T, reg *discover.Registry, vault string, allowLegacy bool, log *secLog) *Server {
	return newSecEnvTO(t, reg, vault, allowLegacy, 0, log)
}

// newSecEnvTO is newSecEnv with a NoiseHandshakeTimeout override
// (non-positive = the production default; the timeout-classification
// test injects a short one).
func newSecEnvTO(t *testing.T, reg *discover.Registry, vault string, allowLegacy bool, hsTimeout time.Duration, log *secLog) *Server {
	t.Helper()
	root := t.TempDir()
	sock := filepath.Join(testutil.ShortSockDir(t), "d.sock")
	srv, err := New(Opts{
		SockPath:              sock,
		Registry:              reg,
		RefreshInterval:       -1, // no background loop; the initial sweep still runs
		GraceTTL:              10 * time.Second,
		DisableProvision:      true,
		VaultDir:              vault,
		AllowLegacyPlaintext:  allowLegacy,
		NoiseHandshakeTimeout: hsTimeout,
		Log:                   log.logf,
		BootRecordsDir:        filepath.Join(root, "bootrec"),
		BoardLogsDir:          filepath.Join(root, "boardlogs"),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	awaitSweep(t, srv.reg, len(reg.Snapshot()))
	return srv
}

// secBoard pins the responder's endpoint as a discover.Board value
// with the caller's TXT — the direct dialBoardLink calls route on
// exactly this shape.
func secBoard(mac6 string, host string, port int, txt map[string]string) discover.Board {
	return discover.Board{
		MAC6: mac6, Sources: []string{discover.SourcePin}, IP: host, Port: port, TXT: txt,
	}
}

// secErrOf returns the reply's error map (nil when the reply carried
// no error).
func secErrOf(t *testing.T, rep map[string]any) map[string]any {
	t.Helper()
	if rep["error"] == nil {
		return nil
	}
	return asMap(rep["error"])
}

// secBoardMap returns a board_status reply's board view map.
func secBoardMap(t *testing.T, rep map[string]any) map[string]any {
	t.Helper()
	res := asMap(rep["result"])
	if res == nil {
		t.Fatalf("board_status reply has no result: %#v", rep)
	}
	bm := asMap(res["board"])
	if bm == nil {
		t.Fatalf("board_status reply has no board map: %#v", res)
	}
	return bm
}

// secLeaseEval drives the lease → eval pair over the socket and
// returns the eval reply.
func secLeaseEval(t *testing.T, srv *Server, id int64, mac6 string) map[string]any {
	t.Helper()
	c := dialSock(t, srv.SockPath())
	rep, _ := c.call(id, map[string]any{"type": "lease", "board": mac6})
	if er := secErrOf(t, rep); er != nil {
		t.Fatalf("lease %s failed: %v", mac6, er)
	}
	rep, _ = c.call(id+1, map[string]any{"type": "eval", "board": mac6, "code": "return 1"})
	return rep
}

// secSetDialMemory writes the board's sec-dial memory directly (the
// tests' only hand-write; production writes live in dialBoardLink).
func secSetDialMemory(srv *Server, mac6, secSeen, pskVerdict string) {
	srv.mu.Lock()
	if db := srv.sups[mac6]; db != nil {
		db.secSeen = secSeen
		db.pskVerdict = pskVerdict
	}
	srv.mu.Unlock()
}

// ---------------------------------------------------------------------------
// the routing table
// ---------------------------------------------------------------------------

// TestSecDialKnownNoiseNoFallback: a board KNOWN to speak Noise (TXT
// sec=noise1 — the direct leg; a hello sighting — the API leg) dials
// Noise only. The responder forges the daemon's psk_id (speaking the
// initiator's prologue) while holding a different key — message 1
// authenticates, message 2 arrives under the other key, and the AEAD
// failure is the mismatch: ErrPSKMismatch, classed psk_mismatch with
// the USB-coaching hint, the two columns record the verdict — and the
// plaintext dial count stays zero: no fallback, ever.
func TestSecDialKnownNoiseNoFallback(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	master, daemonPSK := secVault(t, vault, "aabbcc")
	r := startSecResponderForgedID(t, daemonPSK, secKey(t), "noise1") // holds a DIFFERENT key
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, false, log) // flag OFF
	srv.reg.Enrich("aabbcc", &replclient.HelloInfo{Sec: "noise1"})

	// The routing rule at the dial face: the TXT-advertised noise1
	// board refuses with the typed mismatch, never a fallback.
	srv.supervisor(secBoard("aabbcc", host, port, map[string]string{"sec": "noise1"}))
	_, _, err := srv.dialBoardLink(secBoard("aabbcc", host, port, map[string]string{"sec": "noise1"}), r.addrString())
	if !errors.Is(err, replclient.ErrPSKMismatch) {
		t.Fatalf("dialBoardLink error = %v, want ErrPSKMismatch", err)
	}

	// Through the API: the eval that dials refuses with the class, the
	// hint, and the two columns recording the verdict.
	rep := secLeaseEval(t, srv, 10, "aabbcc")
	er := secErrOf(t, rep)
	if er == nil {
		t.Fatalf("eval on a mismatched board succeeded: %#v", rep)
	}
	if asStr(er["class"]) != "psk_mismatch" {
		t.Fatalf("error class = %q, want psk_mismatch (%#v)", asStr(er["class"]), er)
	}
	if hint := asStr(er["hint"]); !strings.Contains(hint, "USB") {
		t.Fatalf("error hint = %q, want it to coach the USB reconcile", hint)
	}
	rep, _ = dialSock(t, srv.SockPath()).call(30, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm := secBoardMap(t, rep)
	if bm["sec"] != "noise1" {
		t.Errorf("board.sec = %#v, want noise1", bm["sec"])
	}
	if bm["psk"] != "mismatch" {
		t.Errorf("board.psk = %#v, want mismatch", bm["psk"])
	}

	noiseN, plain := r.dials()
	if plain != 0 {
		t.Errorf("plaintext dials = %d, want 0 (a known-Noise board never falls back)", plain)
	}
	if noiseN < 1 {
		t.Errorf("noise dials = %d, want at least the dial attempts", noiseN)
	}
	if strings.Contains(fmt.Sprint(rep), hex.EncodeToString(master)) {
		t.Errorf("the reply leaks the vault's master hex")
	}
}

// TestSecDialUnknownPeerClosedFlagOnIsMismatch: a pin-source board the
// daemon knows nothing about, the flag ON, and a multi-slot board
// holding none of this host's keys — the Noise dial is closed after
// message 1 (the no-slot shape). A board that swallowed the framed
// 50-byte message 1 is no legacy board whatever the flag says, so the
// close is the mismatch verdict exactly as it is for a known board:
// class psk_mismatch, columns noise1/mismatch, and the plaintext leg
// NEVER runs — zero plaintext bytes leave the daemon (the pre-fix bug
// treated the bare TCP connect as plaintext success and recorded
// none/unknown; this fake still ANSWERS plaintext, so plain==0 proves
// the daemon never asked). The genuine legacy shape (the protocol-
// error frame answer) is the flag-gated route's own test.
func TestSecDialUnknownPeerClosedFlagOnIsMismatch(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoSlot, secKey(t), "") // plaintext hello without the sec key
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, true, log) // flag ON — the gate is open, the route still refuses

	rep := secLeaseEval(t, srv, 10, "aabbcc")
	er := secErrOf(t, rep)
	if er == nil {
		t.Fatalf("eval on a peer-closed board succeeded: %#v", rep)
	}
	if asStr(er["class"]) != "psk_mismatch" {
		t.Fatalf("error class = %q, want psk_mismatch (the close-after-message-1 shape is the mismatch verdict, flag or no flag) (%#v)", asStr(er["class"]), er)
	}
	if hint := asStr(er["hint"]); !strings.Contains(hint, "USB") {
		t.Fatalf("error hint = %q, want it to coach the USB reconcile", hint)
	}
	rep, _ = dialSock(t, srv.SockPath()).call(20, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm := secBoardMap(t, rep)
	if bm["sec"] != "noise1" {
		t.Errorf("board.sec = %#v, want noise1 (the noise leg's verdict)", bm["sec"])
	}
	if bm["psk"] != "mismatch" {
		t.Errorf("board.psk = %#v, want mismatch — never none/unknown for a Noise board", bm["psk"])
	}
	noiseN, plain := r.dials()
	if plain != 0 {
		t.Errorf("plaintext dials = %d, want 0 — a board that closes after message 1 never licenses the plaintext route (this fake WOULD have answered)", plain)
	}
	if noiseN < 1 {
		t.Errorf("noise dials = %d, want the dial attempts", noiseN)
	}
	if !strings.Contains(strings.Join(log.all(), "\n"), "noise psk mismatch — refusing, no plaintext fallback") {
		t.Errorf("the mismatch log line is missing; collected:\n%s", strings.Join(log.all(), "\n"))
	}
}

// TestSecDialUnknownPeerClosedPlaintextRefusedIsMismatch: a pin-source
// board the daemon knows nothing about, the flag OFF, and a multi-slot
// board holding none of this host's keys — the Noise dial is closed
// after message 1, and the plaintext leg is refused BY POLICY (the
// opt-in gate refuses before any wire contact): a board that swallowed
// the 50-byte framed message 1 but refuses plaintext is no legacy
// board — it holds another host's key. The verdict is the mismatch:
// ErrPSKMismatch, class psk_mismatch with the hint, columns
// noise1/mismatch, zero plaintext dials.
func TestSecDialUnknownPeerClosedPlaintextRefusedIsMismatch(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoSlot, secKey(t), "")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, false, log) // flag OFF — the plaintext refusal is policy

	rep := secLeaseEval(t, srv, 10, "aabbcc")
	er := secErrOf(t, rep)
	if er == nil {
		t.Fatalf("eval on a peer-closed board with the flag off succeeded: %#v", rep)
	}
	if asStr(er["class"]) != "psk_mismatch" {
		t.Fatalf("error class = %q, want psk_mismatch (peer-closed + plaintext refused = the mismatch verdict) (%#v)", asStr(er["class"]), er)
	}
	if hint := asStr(er["hint"]); !strings.Contains(hint, "psk-clear") || !strings.Contains(hint, "USB") {
		t.Fatalf("error hint = %q, want it to coach the USB reconcile and the clear command", hint)
	}
	rep, _ = dialSock(t, srv.SockPath()).call(20, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm := secBoardMap(t, rep)
	if bm["sec"] != "noise1" {
		t.Errorf("board.sec = %#v, want noise1 (the noise leg's verdict)", bm["sec"])
	}
	if bm["psk"] != "mismatch" {
		t.Errorf("board.psk = %#v, want mismatch", bm["psk"])
	}
	noiseN, plain := r.dials()
	if plain != 0 {
		t.Errorf("plaintext dials = %d, want 0 (the refusal was policy — before any wire contact)", plain)
	}
	if noiseN < 1 {
		t.Errorf("noise dials = %d, want the dial attempts", noiseN)
	}
}

// isConnectReset reports the RST racing the client's connect() itself:
// the dial fails with a bare reset errno and NO handshake sentinel (the
// handshake never ran — dialTCPLink's own wrap, not a handshake shape).
// The two handshake-carried reset outcomes — the send failure
// (ErrHandshakeSend) and the read-close (ErrPeerClosed) — are
// classified before this check, so an error reaching it with a reset
// errno is the connect-stage one. The errno pair mirrors production's
// isConnReset: ECONNRESET covers unix, WSAECONNRESET (10054) Windows —
// each spelling never matches on the other platform.
func isConnectReset(err error) bool {
	if err == nil || errors.Is(err, replclient.ErrNoiseHandshake) {
		return false
	}
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.Errno(10054))
}

// TestSecDialUnknownWriteFailIsTransient: the message-1 SEND failure
// (a full board's reset landing before the write completes) is the
// transient family in EITHER flag state: not the legacy refusal (the
// flag-off leg used to report "plaintext TCP only" — a board that
// never read a byte cannot testify plaintext), not a none/unknown
// record (the flag-on leg used to record the plaintext route on the
// bare TCP connect), not a key verdict.
//
// The send shape reaches dialBoardLink on two legs. The DETERMINISTIC
// leg rides the Server's noiseDial seam: where the responder's reset
// lands relative to the client — before its connect observation (a
// bare reset), before its message-1 write (the send shape), after it
// (the close shape) — is pure scheduling, and a peer that reads the
// request before closing pins the close shape (the write already
// completed), so no TCP fixture can hand dialBoardLink the send shape
// on demand. The seam can: it returns the exact chain newNoiseLink
// builds for a failed message-1 write, and the real classification
// runs on it. The LIVE leg keeps the real RST responder: every
// outcome the race yields must be one of the three shapes above, and
// the send shape, when the race grants it, re-runs the whole
// assertion block — the race is scheduling, never coverage.
func TestSecDialUnknownWriteFailIsTransient(t *testing.T) {
	for _, tc := range []struct {
		name string
		flag bool
	}{
		{"flag off", false},
		{"flag on", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := &secLog{}
			root := t.TempDir()
			vault := filepath.Join(root, "vault")
			secVault(t, vault, "aabbcc")
			r := startSecResponderRST(t) // resets every accepted connection: the full board's early close
			host, port := r.addr()
			reg := secPinRegistry(t, "aabbcc", host, port)
			srv := newSecEnv(t, reg, vault, tc.flag, log)

			// assertSendShape is the send-failure classification block —
			// both legs converge here.
			assertSendShape := func(err error) {
				t.Helper()
				if !errors.Is(err, replclient.ErrHandshakeSend) {
					t.Fatalf("dialBoardLink error = %v, want the send-failure shape (message 1 never left)", err)
				}
				if errors.Is(err, ErrLegacyRefused) {
					t.Fatalf("dialBoardLink error = %v — an undelivered message 1 is no plaintext testimony; no legacy refusal", err)
				}
				if errors.Is(err, replclient.ErrPSKMismatch) {
					t.Fatalf("dialBoardLink error = %v — an undelivered message 1 is no key verdict", err)
				}
				// Nothing was written: the dial memory stays empty (the
				// pre-fix flag-on leg recorded none/unknown on the bare
				// connect, the flag-off leg answered legacy_refused).
				srv.mu.Lock()
				var secSeen, pskVerdict string
				if db := srv.sups["aabbcc"]; db != nil {
					secSeen, pskVerdict = db.secSeen, db.pskVerdict
				}
				srv.mu.Unlock()
				if secSeen != "" || pskVerdict != "" {
					t.Errorf("dial memory = %q/%q, want nothing written (a transient refusal writes no verdict)", secSeen, pskVerdict)
				}
				if _, plain := r.dials(); plain != 0 {
					t.Errorf("plaintext dials = %d, want 0 (the send failure never licenses the plaintext leg)", plain)
				}
			}

			// Leg 1, deterministic: the noiseDial seam hands dialBoardLink
			// the exact ErrHandshakeSend chain newNoiseLink builds when the
			// message-1 write fails (the handshake wrap, a TCP reset errno
			// as the write failure), and the real classification runs on
			// it. The stub is a switch, installed before any dial this
			// test can trigger: un-flipped it answers the stub error,
			// flipped it passes through to the production dialer, and the
			// flip is atomic — the field is never written after a dial
			// began, so no reader of the seam can race the switch.
			var seamLive atomic.Bool
			srv.noiseDial = func(addr string, o replclient.DialOpts, psk [32]byte) (replclient.Link, error) {
				if !seamLive.Load() {
					return nil, fmt.Errorf("%w: %w: write message 1: %v", replclient.ErrNoiseHandshake, replclient.ErrHandshakeSend, syscall.ECONNRESET)
				}
				return replclient.DialTCPNoiseLink(addr, o, psk)
			}

			srv.supervisor(secBoard("aabbcc", host, port, nil)) // the dial memory exists to be (not) written

			_, _, err := srv.dialBoardLink(secBoard("aabbcc", host, port, nil), r.addrString())
			assertSendShape(err)
			seamLive.Store(true) // leg 2 dials the real responder

			// Leg 2, live: the real RST board. The RST can race the
			// client's connect() itself — the dial fails with a bare
			// reset, an outcome no handshake sentinel marks (the
			// handshake never ran). The injected prefix exists to
			// exercise this loop's own tolerance branch for that shape:
			// the test-local dial closure returns exactly that error for
			// the first dials (the errno is the carrier, the chain shape
			// dialTCPLink's); every attempt behind it is the real dial.
			injected := 2
			dial := func() error {
				if injected > 0 {
					injected--
					// The Windows reset spelling never matches on unix
					// and vice versa — the errno pair is what production's
					// own isConnReset carries.
					return fmt.Errorf("replclient: dial tcp %s: connect: %w", r.addrString(), syscall.ECONNRESET)
				}
				_, _, e := srv.dialBoardLink(secBoard("aabbcc", host, port, nil), r.addrString())
				return e
			}
			for i := 0; i < 12; i++ {
				// A read-close attempt (the reset landing late) writes the
				// mismatch verdict — clear it so a later send-shape
				// attempt reads clean.
				secSetDialMemory(srv, "aabbcc", "", "")
				err = dial()
				if errors.Is(err, replclient.ErrHandshakeSend) {
					// The race granted the real send shape: the full
					// assertion block, on the live path.
					assertSendShape(err)
					return
				}
				if errors.Is(err, replclient.ErrPeerClosed) {
					continue // the close shape (the reset landing late): the mismatch path's own test
				}
				if isConnectReset(err) {
					// The RST raced the client's connect() itself: the dial
					// failed with a bare reset before any handshake byte —
					// this attempt never reached the shape under test, so
					// the next one tries again. The two handshake-carried
					// reset shapes are classified above; an error reaching
					// here carries the reset errno and NO handshake
					// sentinel. The misclassification guards still fire on
					// every outcome: a refusal, a key verdict, or a plain
					// success fails the test on the spot.
					continue
				}
				t.Fatalf("attempt %d: dialBoardLink error = %v, want the send or the close shape", i, err)
			}
			// The race never granted the send shape this run — its
			// classification already ran deterministically on leg 1, and
			// every live attempt here landed one of the shapes the race
			// owns (each with its own guard above): the coin flip is
			// scheduling, not coverage this test loses.
			t.Logf("the send shape was not scheduled in 12 attempts (last error: %v) — classified deterministically on the seam leg", err)
		})
	}
}

// TestSecDialStaleNonePlaintextProbeRefusedWritesNothing: the flag-on
// hello-none route with a board that has since been keyed — the
// snapshot says "no PSK", the listener is a Noise board's. The
// plaintext leg's verdict is licensed by the board ANSWERING the
// plaintext hello (the probe), not by the TCP connect: a Noise board
// closes on plaintext bytes, so nothing is recorded (the pre-fix bug
// wrote none/unknown on the connect alone and handed up a link the
// board immediately closed).
func TestSecDialStaleNonePlaintextProbeRefusedWritesNothing(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, psk := secVault(t, vault, "aabbcc")
	r := startSecResponderRefusePlain(t, secBoardNoise, psk, "") // would answer Noise — the keyed-since-sighting board
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, true, log) // flag ON
	srv.reg.Enrich("aabbcc", &replclient.HelloInfo{Sec: "none"})

	rep := secLeaseEval(t, srv, 10, "aabbcc")
	er := secErrOf(t, rep)
	if er == nil {
		t.Fatalf("eval over the stale none route succeeded: %#v", rep)
	}
	if asStr(er["class"]) != "unreachable" {
		t.Fatalf("error class = %q, want unreachable (the probe refusal — not a key verdict, not a legacy refusal) (%#v)", asStr(er["class"]), er)
	}

	// Nothing was written: the dial memory stays empty — a Noise board
	// never records none.
	srv.mu.Lock()
	var secSeen, pskVerdict string
	if db := srv.sups["aabbcc"]; db != nil {
		secSeen, pskVerdict = db.secSeen, db.pskVerdict
	}
	srv.mu.Unlock()
	if secSeen != "" || pskVerdict != "" {
		t.Errorf("dial memory = %q/%q, want nothing written — a board that refuses the plaintext hello is no plaintext route", secSeen, pskVerdict)
	}

	noiseN, plain := r.dials()
	if noiseN != 0 {
		t.Errorf("noise dials = %d, want 0 (the hello-none route never tries Noise)", noiseN)
	}
	if plain == 0 {
		t.Errorf("plaintext dials = 0, want the probe to have crossed (the route's own evidence gathering)")
	}
}

// TestSecDialKnownNoisePeerClosedIsMismatch: a board KNOWN to speak
// Noise (TXT sec=noise1, a hello sighting) that reads the framed
// message 1 and closes — no slot matches this host's key, not a byte
// of message 2. The peer-closed handshake reads as the mismatch: the
// dial error wraps ErrPSKMismatch, the verdict records
// noise1/mismatch, the typed RPC class carries the hint, and the
// plaintext dial count stays zero: no fallback, ever.
func TestSecDialKnownNoisePeerClosedIsMismatch(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	master, _ := secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoSlot, secKey(t), "noise1")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, false, log) // flag OFF
	srv.reg.Enrich("aabbcc", &replclient.HelloInfo{Sec: "noise1"})

	// The routing rule at the dial face: the TXT-advertised noise1
	// board closing after message 1 refuses with the typed mismatch,
	// never a fallback.
	srv.supervisor(secBoard("aabbcc", host, port, map[string]string{"sec": "noise1"}))
	_, _, err := srv.dialBoardLink(secBoard("aabbcc", host, port, map[string]string{"sec": "noise1"}), r.addrString())
	if !errors.Is(err, replclient.ErrPSKMismatch) {
		t.Fatalf("dialBoardLink error = %v, want ErrPSKMismatch (a known Noise board closing after message 1)", err)
	}

	// Through the API: the eval that dials refuses with the class, the
	// hint, and the two columns recording the verdict.
	rep := secLeaseEval(t, srv, 10, "aabbcc")
	er := secErrOf(t, rep)
	if er == nil {
		t.Fatalf("eval on a peer-closed board succeeded: %#v", rep)
	}
	if asStr(er["class"]) != "psk_mismatch" {
		t.Fatalf("error class = %q, want psk_mismatch (%#v)", asStr(er["class"]), er)
	}
	if hint := asStr(er["hint"]); !strings.Contains(hint, "psk-clear") || !strings.Contains(hint, "USB") {
		t.Fatalf("error hint = %q, want it to coach the USB reconcile and the clear command", hint)
	}
	rep, _ = dialSock(t, srv.SockPath()).call(30, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm := secBoardMap(t, rep)
	if bm["sec"] != "noise1" {
		t.Errorf("board.sec = %#v, want noise1", bm["sec"])
	}
	if bm["psk"] != "mismatch" {
		t.Errorf("board.psk = %#v, want mismatch", bm["psk"])
	}

	noiseN, plain := r.dials()
	if plain != 0 {
		t.Errorf("plaintext dials = %d, want 0 (a known-Noise board never falls back)", plain)
	}
	if noiseN < 1 {
		t.Errorf("noise dials = %d, want at least the dial attempts", noiseN)
	}
	if !strings.Contains(strings.Join(log.all(), "\n"), "noise psk mismatch — refusing, no plaintext fallback") {
		t.Errorf("the mismatch log line is missing; collected:\n%s", strings.Join(log.all(), "\n"))
	}
	if strings.Contains(fmt.Sprint(rep), hex.EncodeToString(master)) {
		t.Errorf("the reply leaks the vault's master hex")
	}
}

// TestSecDialKnownNoisePeerClosedWithLiveNoiseConnKeepsOK: the full
// board's late close refusing an EXTRA dial while the
// board serves this daemon's live noise link. The live link is the
// guard: a board serving THIS host's key on another connection did not
// refuse the dial for key reasons, so the close is the transient
// refusal — no mismatch verdict written (the columns keep ok — the
// false mismatch stuck until the next successful dial), the error is
// unreachable (never psk_mismatch) with the close-the-relays hint, and
// the ordinary healing works once the table frees.
func TestSecDialKnownNoisePeerClosedWithLiveNoiseConnKeepsOK(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, psk := secVault(t, vault, "aabbcc")
	r := startSecResponderCap(t, psk, "noise1", 1) // one concurrent noise link
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, false, log)
	srv.reg.Enrich("aabbcc", &replclient.HelloInfo{Sec: "noise1"}) // known: Noise only
	srv.supervisor(secBoard("aabbcc", host, port, nil))            // the dial-memory entry exists for the verdicts

	// relay 1 takes the board's one connection: the live noise link.
	c1 := dialSock(t, srv.SockPath())
	rep := relayCall(c1, 1, "aabbcc", "")
	if asMap(rep["result"]) == nil {
		t.Fatalf("relay 1 failed — the live link never came up: %#v", rep)
	}

	// relay 2's dial meets the full board's close: the guard keeps the
	// verdict, refuses transiently, and coaches the remedy.
	c2 := dialSock(t, srv.SockPath())
	rep = relayCall(c2, 2, "aabbcc", "")
	er := secErrOf(t, rep)
	if er == nil {
		t.Fatalf("relay 2 succeeded — the board's table never filled (cap 1, relay 1 live): %#v", rep)
	}
	if asStr(er["class"]) != "unreachable" {
		t.Fatalf("error class = %q, want unreachable (the transient refusal — never psk_mismatch) (%#v)", asStr(er["class"]), er)
	}
	if hint := asStr(er["hint"]); !strings.Contains(hint, "relay") {
		t.Fatalf("error hint = %q, want it to coach closing the other relays", hint)
	}

	// The columns: the ok verdict stands — the false mismatch would
	// flip them and stick until the next successful dial.
	rep, _ = dialSock(t, srv.SockPath()).call(30, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm := secBoardMap(t, rep)
	if bm["psk"] != "ok" {
		t.Errorf("board.psk = %#v, want ok — the full-board close is not a key verdict", bm["psk"])
	}
	if bm["sec"] != "noise1" {
		t.Errorf("board.sec = %#v, want noise1", bm["sec"])
	}
	joined := strings.Join(log.all(), "\n")
	if strings.Contains(joined, "noise psk mismatch — refusing") {
		t.Errorf("the mismatch verdict was written despite the live noise link; collected:\n%s", joined)
	}

	// The sticky regression heals the ordinary way: relay 1 ends, the
	// table frees, the next dial succeeds and still records ok.
	c1.conn.Close()
	awaitSecLive(t, r, 0)
	c3 := dialSock(t, srv.SockPath())
	rep = relayCall(c3, 4, "aabbcc", "")
	if asMap(rep["result"]) == nil {
		t.Fatalf("relay 3 failed after the table freed: %#v", rep)
	}
	rep, _ = dialSock(t, srv.SockPath()).call(50, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm = secBoardMap(t, rep)
	if bm["psk"] != "ok" {
		t.Errorf("board.psk after the successful re-dial = %#v, want ok", bm["psk"])
	}
	if _, plain := r.dials(); plain != 0 {
		t.Errorf("plaintext dials = %d, want 0 (a known Noise board never falls back)", plain)
	}
}

// TestLiveNoiseConnSupFieldReadUnderLock: the guard's supervisor leg
// reads daemonBoard.sup — the very field the drift rebuild swaps under
// s.mu (server.go's rebuild branch) — so the read must happen under
// s.mu too (the in-repo discipline: db.sup is read under s.mu). One
// goroutine hammers liveNoiseConn while another swaps the field under
// s.mu, with no other synchronization between the two (the stop
// channel only ends the run — it never orders a read against a
// write): under -race the unsynchronized field read reports the
// read/write pair (the pre-fix shape), the pointer captured under
// s.mu stays clean.
func TestLiveNoiseConnSupFieldReadUnderLock(t *testing.T) {
	log := &secLog{}
	reg := secPinRegistry(t, "aabbcc", "127.0.0.1", 7777)
	srv := newSecEnv(t, reg, filepath.Join(t.TempDir(), "vault"), false, log)
	srv.supervisor(secBoard("aabbcc", "127.0.0.1", 7777, nil))
	secSetDialMemory(srv, "aabbcc", "noise1", "ok") // the guard reaches the supervisor leg every call

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // the reader: the guard's own supervisor-leg read
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			srv.liveNoiseConn("aabbcc")
		}
	}()
	go func() { // the writer: the drift rebuild's field swap, under s.mu
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			srv.mu.Lock()
			if db := srv.sups["aabbcc"]; db != nil {
				db.sup = board.NewSupervisor(board.BoardRef{MAC6: "aabbcc"}, board.SupOpts{Log: log.logf})
			}
			srv.mu.Unlock()
		}
	}()
	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()
}

// TestSecDialUnknownPeerClosedLiveConnTransient: the unknown board's
// variant of the full-board close — the live noise link guards it
// exactly as the known one (the relay's own successful dial is the
// live link): no mismatch verdict, no plaintext byte in either flag
// state, the transient refusal with its hint.
func TestSecDialUnknownPeerClosedLiveConnTransient(t *testing.T) {
	for _, tc := range []struct {
		name string
		flag bool
	}{
		{"flag off", false},
		{"flag on", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := &secLog{}
			root := t.TempDir()
			vault := filepath.Join(root, "vault")
			_, psk := secVault(t, vault, "aabbcc")
			r := startSecResponderCap(t, psk, "noise1", 1)
			host, port := r.addr()
			reg := secPinRegistry(t, "aabbcc", host, port)
			srv := newSecEnv(t, reg, vault, tc.flag, log)
			// unknown: no TXT, no hello word — but the dial-memory
			// entry exists, so relay 1's successful dial records it.
			srv.supervisor(secBoard("aabbcc", host, port, nil))

			c1 := dialSock(t, srv.SockPath())
			rep := relayCall(c1, 1, "aabbcc", "")
			if asMap(rep["result"]) == nil {
				t.Fatalf("relay 1 failed: %#v", rep)
			}
			c2 := dialSock(t, srv.SockPath())
			rep = relayCall(c2, 2, "aabbcc", "")
			er := secErrOf(t, rep)
			if er == nil {
				t.Fatalf("relay 2 succeeded — the table never filled: %#v", rep)
			}
			if asStr(er["class"]) != "unreachable" {
				t.Fatalf("error class = %q, want unreachable — the live link guards the unknown board too (%#v)", asStr(er["class"]), er)
			}
			if hint := asStr(er["hint"]); !strings.Contains(hint, "relay") {
				t.Fatalf("error hint = %q, want the close-the-relays coaching", hint)
			}
			// relay 1's successful dial wrote noise1/ok — the refusal
			// keeps exactly that (the pre-fix flag-off leg wrote
			// noise1/mismatch, the flag-on leg none/unknown).
			rep, _ = dialSock(t, srv.SockPath()).call(20, map[string]any{"type": "board_status", "board": "aabbcc"})
			bm := secBoardMap(t, rep)
			if bm["psk"] != "ok" {
				t.Errorf("board.psk = %#v, want ok (the guard kept the verdict)", bm["psk"])
			}
			if bm["sec"] != "noise1" {
				t.Errorf("board.sec = %#v, want noise1 (relay 1's dial verdict)", bm["sec"])
			}
			if _, plain := r.dials(); plain != 0 {
				t.Errorf("plaintext dials = %d, want 0 (the close shape never licenses plaintext, either flag state)", plain)
			}
		})
	}
}

// TestSecDialHandshakeTimeoutIsNotMismatch: a KNOWN Noise board (TXT
// sec=noise1) that reads message 1 and then stays silent with the
// connection open — only the dial's handshake deadline (injected here
// as ~1s through Opts.NoiseHandshakeTimeout) ends the wait. A timeout
// is not a key verdict: the dial error matches neither ErrPSKMismatch
// nor ErrPeerClosed, no mismatch verdict lands in the columns, and the
// test itself completes in about the injected timeout.
func TestSecDialHandshakeTimeoutIsNotMismatch(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardSilent, secKey(t), "noise1")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnvTO(t, reg, vault, false, time.Second, log) // flag OFF, handshake bound 1s

	srv.supervisor(secBoard("aabbcc", host, port, map[string]string{"sec": "noise1"}))
	started := time.Now()
	_, _, err := srv.dialBoardLink(secBoard("aabbcc", host, port, map[string]string{"sec": "noise1"}), r.addrString())
	took := time.Since(started)
	if err == nil {
		t.Fatal("dial to a silent board succeeded")
	}
	if !errors.Is(err, replclient.ErrNoiseHandshake) {
		t.Fatalf("dialBoardLink error = %v, want a plain ErrNoiseHandshake", err)
	}
	if errors.Is(err, replclient.ErrPSKMismatch) {
		t.Fatalf("dialBoardLink error = %v — a timeout must NOT become a key verdict", err)
	}
	if errors.Is(err, replclient.ErrPeerClosed) {
		t.Fatalf("dialBoardLink error = %v — the board never closed; this is a timeout, not the no-slot shape", err)
	}
	if text := err.Error(); !strings.Contains(text, "timed out") {
		t.Fatalf("error text = %q, want it to name the timeout", text)
	}
	if took > 2*time.Second {
		t.Fatalf("dial took %s — the injected 1s handshake timeout must bound it", took)
	}

	// The verdict: a refusal writes nothing — the psk column must not
	// carry a mismatch (it stays unknown).
	rep, _ := dialSock(t, srv.SockPath()).call(20, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm := secBoardMap(t, rep)
	if bm["psk"] == "mismatch" {
		t.Errorf("board.psk = mismatch — a timeout never records a key verdict (board map: %#v)", bm)
	}
	if noiseN, _ := r.dials(); noiseN < 1 {
		t.Errorf("noise dials = %d, want the dial attempt", noiseN)
	}
}

// TestSecDialUnknownHandshakeTimeoutIsHandshakeError: the UNKNOWN
// board's timeout row — a pin-source board the daemon knows nothing
// about, silent after swallowing message 1 (alive-but-silent; only the
// dial's handshake deadline ends the wait). A timeout is NO answer at
// all: the dial error stays the general ErrNoiseHandshake
// (identifiable as the expiry), never a key verdict, never the legacy
// refusal — and the plaintext leg never runs in EITHER flag state.
// The flag's plaintext route is licensed by the board ANSWERING (a
// legacy board's protocol-error frame, the no-slot close), never by
// its silence: a silent board may be a stuck Noise board or a network
// drop, and misreporting it as "plaintext TCP only" coaches the wrong
// remedy.
func TestSecDialUnknownHandshakeTimeoutIsHandshakeError(t *testing.T) {
	cases := []struct {
		name string
		flag bool
	}{
		{"flag off", false},
		{"flag on", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			log := &secLog{}
			root := t.TempDir()
			vault := filepath.Join(root, "vault")
			secVault(t, vault, "aa0001")
			r := startSecResponder(t, secBoardSilent, secKey(t), "") // unknown sec: no TXT, no hello word
			host, port := r.addr()
			reg := secPinRegistry(t, "aa0001", host, port)
			srv := newSecEnvTO(t, reg, vault, tc.flag, 200*time.Millisecond, log)

			started := time.Now()
			link, _, err := srv.dialBoardLink(secBoard("aa0001", host, port, nil), r.addrString())
			if err == nil {
				link.Close()
				t.Fatal("dial to a silent unknown board succeeded")
			}
			took := time.Since(started)
			if !errors.Is(err, replclient.ErrNoiseHandshake) {
				t.Fatalf("dialBoardLink error = %v, want the general ErrNoiseHandshake", err)
			}
			if !errors.Is(err, replclient.ErrHandshakeTimeout) {
				t.Fatalf("dialBoardLink error = %v, want the expiry identifiable as the handshake timeout", err)
			}
			if errors.Is(err, replclient.ErrPSKMismatch) {
				t.Fatalf("dialBoardLink error = %v — a timeout must NOT become a key verdict", err)
			}
			if errors.Is(err, replclient.ErrPeerClosed) {
				t.Fatalf("dialBoardLink error = %v — the board never closed; silence, not the no-slot shape", err)
			}
			if errors.Is(err, ErrLegacyRefused) {
				t.Fatalf("dialBoardLink error = %v — silence is not a board testifying plaintext; no legacy refusal", err)
			}
			if text := err.Error(); !strings.Contains(text, "timed out") {
				t.Fatalf("error text = %q, want it to name the timeout", text)
			}
			if took > time.Second {
				t.Fatalf("dial took %s — the injected 200ms handshake timeout must bound it", took)
			}
			noiseN, plain := r.dials()
			if noiseN != 1 {
				t.Errorf("noise dials = %d, want exactly the one timed-out probe", noiseN)
			}
			if plain != 0 {
				t.Errorf("plaintext dials = %d, want 0 — silence never licenses the plaintext route (%s)", plain, tc.name)
			}
		})
	}
}

// TestSecDialNoiseHandshakeTimeoutDefault: an unset OR negative
// Opts.NoiseHandshakeTimeout resolves to the production default in
// New — the bound has no disable path (in-package read of the
// resolved value; no extra seam).
func TestSecDialNoiseHandshakeTimeoutDefault(t *testing.T) {
	log := &secLog{}
	reg := secPinRegistry(t, "aabbcc", "127.0.0.1", 7777)
	srv := newSecEnv(t, reg, filepath.Join(t.TempDir(), "vault"), false, log)
	if srv.opts.NoiseHandshakeTimeout != DefaultNoiseHandshakeTimeout {
		t.Fatalf("resolved NoiseHandshakeTimeout = %v, want the default %v", srv.opts.NoiseHandshakeTimeout, DefaultNoiseHandshakeTimeout)
	}
	// A negative value is no escape hatch: like every other
	// non-positive opt it resolves to the default.
	srvNeg := newSecEnvTO(t, reg, filepath.Join(t.TempDir(), "vault"), false, -time.Second, log)
	if srvNeg.opts.NoiseHandshakeTimeout != DefaultNoiseHandshakeTimeout {
		t.Fatalf("negative NoiseHandshakeTimeout resolved to %v, want the default %v (no disable path exists)", srvNeg.opts.NoiseHandshakeTimeout, DefaultNoiseHandshakeTimeout)
	}
}

// TestSecDialKnownNoiseOK: the responder accepts (the daemon's own
// key): the dial rides Noise, psk records ok, and the hello's own sec
// word crosses to the view — the responder's hello face carries
// sec=noise1 and the status column shows it straight through.
func TestSecDialKnownNoiseOK(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, psk := secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoise, psk, "noise1")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, false, log)
	srv.reg.Enrich("aabbcc", &replclient.HelloInfo{Sec: "noise1"}) // known: Noise only

	rep := secLeaseEval(t, srv, 10, "aabbcc")
	if er := secErrOf(t, rep); er != nil {
		t.Fatalf("eval on a healthy Noise board failed: %v", er)
	}
	rep, _ = dialSock(t, srv.SockPath()).call(20, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm := secBoardMap(t, rep)
	if bm["sec"] != "noise1" {
		t.Errorf("board.sec = %#v, want noise1 (the hello sighting's own word, straight through)", bm["sec"])
	}
	if bm["psk"] != "ok" {
		t.Errorf("board.psk = %#v, want ok", bm["psk"])
	}
	noiseN, plain := r.dials()
	if plain != 0 {
		t.Errorf("plaintext dials = %d, want 0", plain)
	}
	if noiseN < 1 {
		t.Errorf("noise dials = %d, want the dial", noiseN)
	}

	// The TXT-known route dials Noise and hands the link back: the
	// direct dial face on the same board.
	srv.supervisor(secBoard("aabbcc", host, port, map[string]string{"sec": "noise1"}))
	link, sec, err := srv.dialBoardLink(secBoard("aabbcc", host, port, map[string]string{"sec": "noise1"}), r.addrString())
	if err != nil {
		t.Fatalf("dialBoardLink on the healthy Noise board: %v", err)
	}
	if sec != "noise1" {
		t.Errorf("dialBoardLink sec = %q, want noise1", sec)
	}
	if link == nil {
		t.Fatal("dialBoardLink returned no link")
	}
	link.Close()
}

// TestSecDialUnknownTriesNoiseFirst: a pin-source board the daemon
// knows nothing about — the dial tries Noise FIRST (the responder's
// hello face deliberately carries no sec key, so the noise1 in the
// view can only come from the dial's own verdict), succeeds, and never
// touches plaintext.
func TestSecDialUnknownTriesNoiseFirst(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, psk := secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoise, psk, "") // hello WITHOUT the sec key
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, false, log)

	rep := secLeaseEval(t, srv, 10, "aabbcc")
	if er := secErrOf(t, rep); er != nil {
		t.Fatalf("eval over the Noise-first route failed: %v", er)
	}
	rep, _ = dialSock(t, srv.SockPath()).call(20, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm := secBoardMap(t, rep)
	if bm["sec"] != "noise1" {
		t.Errorf("board.sec = %#v, want noise1 — the dial's verdict (no hello sec, no TXT)", bm["sec"])
	}
	if bm["psk"] != "ok" {
		t.Errorf("board.psk = %#v, want ok", bm["psk"])
	}
	noiseN, plain := r.dials()
	if plain != 0 {
		t.Errorf("plaintext dials = %d, want 0 (the Noise-first dial succeeded)", plain)
	}
	if noiseN != 1 {
		t.Errorf("noise dials = %d, want exactly the one successful dial", noiseN)
	}
}

// TestSecDialLegacyFlagOff: a plaintext-only mock board (no TXT sec):
// the flag OFF refuses the legacy plaintext route — class
// legacy_refused with the coaching hint, both columns unknown (the
// board was never crossed).
func TestSecDialLegacyFlagOff(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardLegacy, secKey(t), "")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, false, log)

	rep := secLeaseEval(t, srv, 10, "aabbcc")
	er := secErrOf(t, rep)
	if er == nil {
		t.Fatalf("eval on a plaintext board with the flag off succeeded: %#v", rep)
	}
	if asStr(er["class"]) != "legacy_refused" {
		t.Fatalf("error class = %q, want legacy_refused (%#v)", asStr(er["class"]), er)
	}
	if asStr(er["hint"]) == "" {
		t.Errorf("error hint empty — the refusal must coach the way out")
	}
	rep, _ = dialSock(t, srv.SockPath()).call(20, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm := secBoardMap(t, rep)
	if bm["sec"] != "unknown" {
		t.Errorf("board.sec = %#v, want unknown (never crossed)", bm["sec"])
	}
	if bm["psk"] != "unknown" {
		t.Errorf("board.psk = %#v, want unknown", bm["psk"])
	}
	if _, plain := r.dials(); plain != 0 {
		t.Errorf("plaintext dials = %d, want 0 (refused before the plaintext leg)", plain)
	}
}

// TestSecDialLegacyFlagOn: the same plaintext board with the flag ON:
// the dial falls back to plaintext (one Noise probe, one plaintext
// dial), the eval completes, sec records none, psk stays unknown — old
// firmware cannot testify about a key — and the log line names the
// legacy plaintext route.
func TestSecDialLegacyFlagOn(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardLegacy, secKey(t), "")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, true, log) // flag ON

	rep := secLeaseEval(t, srv, 10, "aabbcc")
	if er := secErrOf(t, rep); er != nil {
		t.Fatalf("eval over the allowed plaintext route failed: %v", er)
	}
	rep, _ = dialSock(t, srv.SockPath()).call(20, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm := secBoardMap(t, rep)
	if bm["sec"] != "none" {
		t.Errorf("board.sec = %#v, want none (the plaintext dial's verdict)", bm["sec"])
	}
	if bm["psk"] != "unknown" {
		t.Errorf("board.psk = %#v, want unknown (a plaintext success knows nothing about the key)", bm["psk"])
	}
	noiseN, plain := r.dials()
	if noiseN != 1 || plain != 1 {
		t.Errorf("dials = noise %d, plain %d — want exactly one probe of each (the flag-gated fallback)", noiseN, plain)
	}
	joined := strings.Join(log.all(), "\n")
	if !strings.Contains(joined, "legacy plaintext") {
		t.Errorf("the log never names the legacy plaintext route; collected:\n%s", joined)
	}
}

// TestSecDialNoPSKBoardCoachesUSB: a board whose OWN hello sighting
// says it carries no PSK (sec "none" — the USB-sighted shape): the
// daemon never even tries Noise (zero dials of either kind), and with
// the flag off the refusal coaches the USB reconcile; the sec column
// shows the hello's own word.
func TestSecDialNoPSKBoardCoachesUSB(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, psk := secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoise, psk, "noise1") // would answer Noise — must never be asked
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, false, log)
	srv.reg.Enrich("aabbcc", &replclient.HelloInfo{Sec: "none"})

	rep := secLeaseEval(t, srv, 10, "aabbcc")
	er := secErrOf(t, rep)
	if er == nil {
		t.Fatalf("eval on a no-PSK board with the flag off succeeded: %#v", rep)
	}
	if asStr(er["class"]) != "legacy_refused" {
		t.Fatalf("error class = %q, want legacy_refused (%#v)", asStr(er["class"]), er)
	}
	if hint := asStr(er["hint"]); !strings.Contains(hint, "USB") {
		t.Fatalf("error hint = %q, want it to coach the USB reconcile", hint)
	}
	rep, _ = dialSock(t, srv.SockPath()).call(20, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm := secBoardMap(t, rep)
	if bm["sec"] != "none" {
		t.Errorf("board.sec = %#v, want none (the hello's own word)", bm["sec"])
	}
	noiseN, plain := r.dials()
	if noiseN != 0 || plain != 0 {
		t.Errorf("dials = noise %d, plain %d — a no-PSK board is never dialed before the gate decides", noiseN, plain)
	}
}

// TestSecDialLegacyBoardNotMismatch: a plaintext board answering the
// Noise message 1 with its protocol error frame (the old board's
// reaction) is a LEGACY refusal, not a key mismatch — the psk column
// stays unknown (the AEAD check was never reached).
func TestSecDialLegacyBoardNotMismatch(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardLegacy, secKey(t), "")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, false, log)

	// The dial face: the protocol-error frame surfaces as the legacy
	// refusal, not ErrPSKMismatch.
	srv.supervisor(secBoard("aabbcc", host, port, nil))
	_, _, err := srv.dialBoardLink(secBoard("aabbcc", host, port, nil), r.addrString())
	if !errors.Is(err, ErrLegacyRefused) {
		t.Fatalf("dialBoardLink error = %v, want ErrLegacyRefused", err)
	}
	if errors.Is(err, replclient.ErrPSKMismatch) {
		t.Fatalf("dialBoardLink error = %v — a legacy board's protocol error frame must NOT classify as a mismatch", err)
	}

	rep := secLeaseEval(t, srv, 10, "aabbcc")
	er := secErrOf(t, rep)
	if er == nil {
		t.Fatalf("eval on a legacy board with the flag off succeeded: %#v", rep)
	}
	if asStr(er["class"]) != "legacy_refused" {
		t.Fatalf("error class = %q, want legacy_refused (%#v)", asStr(er["class"]), er)
	}
	rep, _ = dialSock(t, srv.SockPath()).call(20, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm := secBoardMap(t, rep)
	if bm["psk"] != "unknown" {
		t.Errorf("board.psk = %#v, want unknown (the AEAD check never ran)", bm["psk"])
	}
}

// TestBoardViewSecColumn: the sec column's four-source precedence —
// the hello sighting's own word, else the daemon's dial memory
// (secSeen), else the TXT advertisement, else unknown — and the psk
// column's unknown default (including the never-supervised board).
func TestBoardViewSecColumn(t *testing.T) {
	log := &secLog{}
	reg := secPinRegistry(t, "aabbcc", "127.0.0.1", 7777)
	srv := newSecEnv(t, reg, filepath.Join(t.TempDir(), "vault"), false, log)
	srv.supervisor(secBoard("aabbcc", "127.0.0.1", 7777, nil))

	txt := map[string]string{"sec": "noise1"}
	cases := []struct {
		name    string
		hello   *replclient.HelloInfo
		secSeen string
		txt     map[string]string
		want    string
	}{
		{"hello wins", &replclient.HelloInfo{Sec: "none"}, "noise1", txt, "none"},
		{"dial memory beats TXT", nil, "none", txt, "none"},
		{"TXT when nothing newer", nil, "", txt, "noise1"},
		{"unknown when nothing at all", &replclient.HelloInfo{}, "", nil, "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := secBoard("aabbcc", "127.0.0.1", 7777, tc.txt)
			b.Hello = tc.hello
			secSetDialMemory(srv, "aabbcc", tc.secSeen, "ok")
			v := srv.boardView(b)
			if v["sec"] != tc.want {
				t.Fatalf("boardView sec = %#v, want %q", v["sec"], tc.want)
			}
		})
	}

	// psk: the dial memory's verdict, unknown by default — including a
	// board no supervisor ever wrapped.
	secSetDialMemory(srv, "aabbcc", "noise1", "mismatch")
	if v := srv.boardView(secBoard("aabbcc", "127.0.0.1", 7777, nil)); v["psk"] != "mismatch" {
		t.Errorf("boardView psk = %#v, want the recorded mismatch", v["psk"])
	}
	secSetDialMemory(srv, "aabbcc", "noise1", "")
	if v := srv.boardView(secBoard("aabbcc", "127.0.0.1", 7777, nil)); v["psk"] != "unknown" {
		t.Errorf("boardView psk = %#v, want unknown (no verdict recorded)", v["psk"])
	}
	if v := srv.boardView(secBoard("bb77cc", "127.0.0.1", 7777, nil)); v["psk"] != "unknown" {
		t.Errorf("boardView psk = %#v for a never-supervised board, want unknown", v["psk"])
	}

	// the reconcile-verdict case: a stale pre-write hello ("none"
	// cached inside the board's zero-slot window) beside the reconcile
	// verdict that re-keyed the board (the dial memory the verdict
	// wrote) — the hello word wins UNTIL the verdict's correction lands
	// (the precedence chain above is unchanged), then the corrected
	// snapshot carries the verdict's truth.
	srv.reg.Enrich("aabbcc", &replclient.HelloInfo{Sec: "none"})
	secSetDialMemory(srv, "aabbcc", "noise1", "ok")
	b, ok := srv.lookupExact("aabbcc")
	if !ok {
		t.Fatal("board missing from the registry")
	}
	if v := srv.boardView(b); v["sec"] != "none" {
		t.Fatalf("boardView sec = %#v, want none (the stale hello wins until corrected)", v["sec"])
	}
	if !srv.reg.CorrectHelloSec("aabbcc", "noise1") {
		t.Fatal("the stale none snapshot was not corrected")
	}
	b, _ = srv.lookupExact("aabbcc")
	if v := srv.boardView(b); v["sec"] != "noise1" {
		t.Fatalf("boardView sec = %#v, want noise1 (the corrected snapshot carries the verdict's truth)", v["sec"])
	}
}

// TestDialBoardLinkStaleNoneAfterReconcileDialsNoise: the stale word's
// routing harm — a pinned board (the no-mDNS fleet shape, no TXT
// guard) whose hello snapshot says "none" walks dialBoardLink into the
// plaintext leg: with the flag closed that is the WRONG refusal (the
// board holds this host's key and answers Noise). The reconcile's
// verdict seam is what flips the route: after a crossing that
// re-stores the key over USB, the SAME dial rides Noise — never the
// plaintext leg, never its refusal.
func TestDialBoardLinkStaleNoneAfterReconcileDialsNoise(t *testing.T) {
	vdir := t.TempDir()
	masterHex, err := creds.EnsureBoardPSK(vdir, "d75884")
	if err != nil {
		t.Fatal(err)
	}
	master, err := hex.DecodeString(masterHex)
	if err != nil {
		t.Fatal(err)
	}
	psk, err := replclient.DerivePSK(master)
	if err != nil {
		t.Fatal(err)
	}
	r := startSecResponder(t, secBoardNoise, psk, "") // holds THIS host's exact key
	host, port := r.addr()
	e := newProvEnv(t, vdir, false, func(_ discover.Board, _, usb *fakeCtl) {
		armSecReconcileOpsMirror(usb) // the observer hello answers the zero-slot word
	}, usbBoard("d75884"))
	// the pin source: the fleet shape whose TXT guard is absent (the
	// board's hello word is the only routing evidence).
	if err := e.srv.reg.Pin("d75884", host, port); err != nil {
		t.Fatalf("pin: %v", err)
	}
	// the stale sighting: the board's own hello said "none" (it was
	// cleared to zero slots), and the registry cached that word.
	e.srv.reg.Enrich("d75884", &replclient.HelloInfo{Sec: "none"})

	// the defect's dial: no TXT, hello "none" — the plaintext leg, and
	// with the flag closed, the wrong refusal.
	b, ok := e.srv.lookupExact("d75884")
	if !ok {
		t.Fatal("board missing from the registry")
	}
	if _, _, derr := e.srv.dialBoardLink(b, r.addrString()); !errors.Is(derr, ErrLegacyRefused) {
		t.Fatalf("pre-reconcile dial error = %v, want the legacy refusal (the stale none walked the plaintext leg)", derr)
	}
	if noiseN, plain := r.dials(); noiseN != 0 || plain != 0 {
		t.Fatalf("dials = noise %d, plain %d — the refusal is policy-side, zero wire contact", noiseN, plain)
	}

	// the reconcile crossing: the observer hello lands inside the
	// zero-slot window (the stale word stays cached through the
	// crossing), the write re-stores this host's key, and the verdict
	// seam corrects the snapshot. A Skip is only the transient busy
	// lock (the startup sweep's tail Consider) — bounded re-issue, the
	// sweep helper's own discipline.
	var out creds.Outcome
	deadline := time.Now().Add(5 * time.Second)
	for {
		out, _ = e.srv.prov.ReconcileNow(e.ctx, "d75884", e.srv.sightOf(b))
		if out == creds.OutcomeSkip && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		break
	}
	if out != creds.OutcomePSKStored {
		t.Fatalf("ReconcileNow outcome = %s, want stored (log: %s)", out, e.logText())
	}

	// the SAME dial after the verdict: the corrected snapshot routes
	// Noise.
	b2, ok := e.srv.lookupExact("d75884")
	if !ok {
		t.Fatal("board missing from the registry")
	}
	link, sec, derr := e.srv.dialBoardLink(b2, r.addrString())
	if derr != nil {
		t.Fatalf("post-reconcile dial error = %v, want the Noise route (no plaintext leg, no legacy refusal)", derr)
	}
	if sec != "noise1" {
		t.Fatalf("post-reconcile dial route = %q, want noise1", sec)
	}
	link.Close()
	if noiseN, plain := r.dials(); noiseN != 1 || plain != 0 {
		t.Fatalf("dials = noise %d, plain %d — want exactly the one Noise dial after the correction", noiseN, plain)
	}
}

// TestSupervisorDefaultFactoryUsesSecDial: a server built with NO
// injected NewSupervisor routes its TCP seam through secDialTCP —
// pinned behaviourally: a pin-source board at a Noise responder with a
// mismatched key refuses the eval with the psk_mismatch class (the
// plain-DialTCP default of the pre-Noise world would have completed
// the plaintext hello and answered ok). The injected-factory half: the
// same registry shape with a test factory bypasses secDialTCP whole
// (the existing suite's world — every test injects and stays green).
func TestSupervisorDefaultFactoryUsesSecDial(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, daemonPSK := secVault(t, vault, "aabbcc")
	r := startSecResponderForgedID(t, daemonPSK, secKey(t), "noise1") // holds a DIFFERENT key
	host, port := r.addr()

	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, false, log) // NO NewSupervisor injection
	rep := secLeaseEval(t, srv, 10, "aabbcc")
	er := secErrOf(t, rep)
	if er == nil {
		t.Fatalf("the default factory dialed plaintext: eval succeeded where secDialTCP's Noise-first route must refuse (%#v)", rep)
	}
	if asStr(er["class"]) != "psk_mismatch" {
		t.Fatalf("error class = %q, want psk_mismatch (the default factory's seam went Noise-first)", asStr(er["class"]))
	}
	rep, _ = dialSock(t, srv.SockPath()).call(20, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm := secBoardMap(t, rep)
	if bm["psk"] != "mismatch" {
		t.Errorf("board.psk = %#v, want mismatch (secDialTCP's verdict write)", bm["psk"])
	}

	// An INJECTED factory keeps full authority: its own DialTCP answers
	// the same board, plaintext fake and all.
	reg2 := secPinRegistry(t, "aabbcc", host, port)
	fake := newFakeCtl()
	sock := filepath.Join(testutil.ShortSockDir(t), "d.sock")
	srv2, err := New(Opts{
		SockPath:         sock,
		Registry:         reg2,
		RefreshInterval:  -1,
		GraceTTL:         10 * time.Second,
		DisableProvision: true,
		VaultDir:         vault,
		Log:              log.logf,
		NewSupervisor: func(ref board.BoardRef) *board.Supervisor {
			return board.NewSupervisor(ref, board.SupOpts{
				DialTCP: func() (board.Controller, error) { return fake, nil },
			})
		},
	})
	if err != nil {
		t.Fatalf("New (injected): %v", err)
	}
	if err := srv2.Start(); err != nil {
		t.Fatalf("Start (injected): %v", err)
	}
	t.Cleanup(func() { srv2.Close() })
	awaitSweep(t, srv2.reg, 1)
	rep = secLeaseEval(t, srv2, 10, "aabbcc")
	if er := secErrOf(t, rep); er != nil {
		t.Fatalf("the injected factory's eval failed (the injection must bypass secDialTCP): %v", er)
	}
}

// TestSecDialNoSecretLeak: the mismatch's error text and every log
// line the dial produced stay status-only — neither the vault's master
// hex nor the derived PSK hex ever appears.
func TestSecDialNoSecretLeak(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	master, psk := secVault(t, vault, "aabbcc")
	r := startSecResponderForgedID(t, psk, secKey(t), "noise1") // forges the daemon's id, holds another key
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, false, log)

	srv.supervisor(secBoard("aabbcc", host, port, nil))
	_, _, err := srv.dialBoardLink(secBoard("aabbcc", host, port, nil), r.addrString())
	if !errors.Is(err, replclient.ErrPSKMismatch) {
		t.Fatalf("dialBoardLink error = %v, want ErrPSKMismatch", err)
	}

	rep := secLeaseEval(t, srv, 10, "aabbcc")
	er := secErrOf(t, rep)
	if er == nil {
		t.Fatalf("eval on a mismatched board succeeded: %#v", rep)
	}
	masterHex, pskHex := hex.EncodeToString(master), hex.EncodeToString(psk[:])
	dropSecret := func(where, text string) {
		t.Helper()
		if strings.Contains(text, masterHex) || strings.Contains(text, pskHex) {
			t.Errorf("%s leaks key material hex: %s", where, text)
		}
	}
	dropSecret("the dial error", err.Error())
	dropSecret("the reply msg", asStr(er["msg"]))
	dropSecret("the reply hint", asStr(er["hint"]))
	for _, line := range log.all() {
		dropSecret("the log", line)
	}
}

// ---------------------------------------------------------------------------
// the mismatch verdict's reconcile re-arm wiring
// ---------------------------------------------------------------------------

// A COMPLETED Noise dial that ends in the mismatch verdict re-arms the
// reconcile memo (noteSecDial → the provisioner): the crossing that
// memoized the sighting is stale evidence once the board answers a key
// check with another host's key. The board is USB-sighted (the
// reconcile's habitat — the sweep crosses it once and the memo holds),
// the dial rides TCP against the forged-id responder (it speaks this
// host's psk_id while holding a different key — the AEAD mismatch
// shape), and the next sweep re-crosses.
func TestSecDialMismatchDropsReconcileMemo(t *testing.T) {
	vdir := t.TempDir()
	_, daemonPSK := secVault(t, vdir, "d75884")
	e := newProvEnv(t, vdir, false, nil, reconcileBoard("d75884"))
	e.sweep("", "psk stored") // the memoizing crossing
	if n := e.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials = %d, want 1 (the memoizing crossing)", n)
	}
	e.sweep("", "") // the memo holds: no new lane
	if n := e.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials after the memo = %d, want 1", n)
	}

	r := startSecResponderForgedID(t, daemonPSK, secKey(t), "noise1")
	host, port := r.addr()
	if _, _, err := e.srv.dialBoardLink(secBoard("d75884", host, port, map[string]string{"sec": "noise1"}), r.addrString()); !errors.Is(err, replclient.ErrPSKMismatch) {
		t.Fatalf("dialBoardLink error = %v, want ErrPSKMismatch", err)
	}
	// the mismatch verdict dropped the memo: the next sweep re-crosses.
	e.sweepUntil(func() bool { return e.observerDials("d75884") >= 2 },
		"the reconcile lane to re-open after the mismatch verdict")
	if n := e.observerDials("d75884"); n != 2 {
		t.Fatalf("reconcile lane dials = %d, want 2 (the mismatch verdict re-armed the memo)", n)
	}
}

// the live-conn guard's half of the re-arm story: a full-board close
// refused while a live noise link is held never reaches the mismatch
// verdict, so NoteMismatchDial never fires — the memo holds and the
// next sweep stays silent (the contrast with the test above, whose
// mismatch verdict drops the memo and re-crosses).
func TestSecDialLiveGuardDoesNotRearm(t *testing.T) {
	vdir := t.TempDir()
	_, daemonPSK := secVault(t, vdir, "d75884")
	e := newProvEnv(t, vdir, false, nil, reconcileBoard("d75884"))
	e.sweep("", "psk stored") // the memoizing crossing
	if n := e.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials = %d, want 1 (the memoizing crossing)", n)
	}

	// the board's TCP endpoint: one concurrent noise link (the
	// full-board fixture), this host's exact key.
	r := startSecResponderCap(t, daemonPSK, "noise1", 1)
	host, port := r.addr()
	if err := e.srv.reg.Pin("d75884", host, port); err != nil {
		t.Fatalf("pin: %v", err)
	}

	// relay 1 takes the board's one connection (the live noise link);
	// relay 2's dial meets the full board's close — the guard's
	// transient refusal, no verdict written.
	c1 := dialSock(t, e.srv.SockPath())
	rep := relayCall(c1, 1, "d75884", "")
	if asMap(rep["result"]) == nil {
		t.Fatalf("relay 1 failed — the live link never came up: %#v", rep)
	}
	c2 := dialSock(t, e.srv.SockPath())
	rep = relayCall(c2, 2, "d75884", "")
	if secErrOf(t, rep) == nil {
		t.Fatalf("relay 2 succeeded — the board's table never filled: %#v", rep)
	}

	// the memo holds: the next sweep opens no new lane (a mismatch
	// verdict would have dropped it — the contrast test above).
	e.sweep("", "")
	if n := e.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials after the guarded refusal = %d, want 1 — the live guard must not re-arm the memo", n)
	}
}

// an ok verdict never re-arms: a successful Noise dial testifies the
// board holds this host's key — nothing about the memo is stale, and
// the next sweep stays silent.
func TestSecDialOKVerdictDoesNotRearm(t *testing.T) {
	vdir := t.TempDir()
	_, daemonPSK := secVault(t, vdir, "d75884")
	e := newProvEnv(t, vdir, false, nil, reconcileBoard("d75884"))
	e.sweep("", "psk stored") // the memoizing crossing
	if n := e.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials = %d, want 1 (the memoizing crossing)", n)
	}
	// the dial succeeds: the responder holds this host's exact key.
	r := startSecResponder(t, secBoardNoise, daemonPSK, "noise1")
	host, port := r.addr()
	link, _, err := e.srv.dialBoardLink(secBoard("d75884", host, port, map[string]string{"sec": "noise1"}), r.addrString())
	if err != nil {
		t.Fatalf("dialBoardLink: %v (want the ok dial to succeed)", err)
	}
	link.Close()
	// the memo holds: the next sweep opens no new lane.
	e.sweep("", "")
	if n := e.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials after an ok dial = %d, want 1 (an ok verdict never re-arms)", n)
	}
}
