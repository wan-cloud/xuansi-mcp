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
	"testing"
	"time"

	noise "github.com/flynn/noise"
	msgpack "github.com/vmihailenco/msgpack/v5"

	"xuansi/internal/board"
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
// over r (message 1 in) and w (message 2 out): the product prologue,
// strict [u16 48][48 bytes] message 1. Returns the transport cipher
// states, tx toward the initiator and rx from it.
func secHandshake(r io.Reader, w io.Writer, psk [32]byte) (tx, rx *noise.CipherState, err error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:           noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256),
		Pattern:               noise.HandshakeNN, // v1.1.0 has no NNpsk2 constant
		Initiator:             false,
		Prologue:              []byte(replclient.NoisePrologue),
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
	helloSec string   // the hello face's sec word ("" = key absent)

	mu    sync.Mutex
	noise int
	plain int
	conns sync.WaitGroup
}

func startSecResponder(t *testing.T, kind secBoardKind, psk [32]byte, helloSec string) *secResponder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &secResponder{t: t, ln: ln, kind: kind, psk: psk, helloSec: helloSec}
	t.Cleanup(func() { ln.Close(); r.conns.Wait() })
	go r.accept()
	return r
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
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return
	}
	if head[0] == 0x00 && head[1] == 0x30 { // the Noise initiator's message-1 header
		r.count(&r.noise)
		if r.kind == secBoardLegacy {
			conn.Write(secProtocolErrorFrame()) // the old board's fatal notice, then silence
			return
		}
		tx, rx, err := secHandshake(io.MultiReader(bytes.NewReader(head[:]), conn), conn, r.psk)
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
	t.Helper()
	root := t.TempDir()
	sock := filepath.Join(testutil.ShortSockDir(t), "d.sock")
	srv, err := New(Opts{
		SockPath:             sock,
		Registry:             reg,
		RefreshInterval:      -1, // no background loop; the initial sweep still runs
		GraceTTL:             10 * time.Second,
		DisableProvision:     true,
		VaultDir:             vault,
		AllowLegacyPlaintext: allowLegacy,
		Log:                  log.logf,
		BootRecordsDir:       filepath.Join(root, "bootrec"),
		BoardLogsDir:         filepath.Join(root, "boardlogs"),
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
// Noise only. The responder holds a different key: the failure is
// ErrPSKMismatch, classed psk_mismatch with the USB-coaching hint,
// the two columns record the verdict — and the plaintext dial count
// stays zero: no fallback, ever.
func TestSecDialKnownNoiseNoFallback(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	master, _ := secVault(t, vault, "aabbcc")
	other := secKey(t) // the board holds a DIFFERENT key
	r := startSecResponder(t, secBoardNoise, other, "noise1")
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

// TestSecDialUnknownWrongPSKIsMismatchNoFallback: a pin-source board
// the daemon knows nothing about, the flag ON, and a Noise-capable
// responder holding a different key — the AEAD failure is still a
// mismatch verdict (the board IS a Noise board), never a downgrade
// into plaintext the flag would allow: class psk_mismatch, zero
// plaintext dials, the columns recording noise1/mismatch.
func TestSecDialUnknownWrongPSKIsMismatchNoFallback(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	secVault(t, vault, "aabbcc")
	other := secKey(t)
	r := startSecResponder(t, secBoardNoise, other, "noise1")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newSecEnv(t, reg, vault, true, log) // flag ON — must NOT downgrade a mismatch

	rep := secLeaseEval(t, srv, 10, "aabbcc")
	er := secErrOf(t, rep)
	if er == nil {
		t.Fatalf("eval with a mismatched key succeeded: %#v", rep)
	}
	if asStr(er["class"]) != "psk_mismatch" {
		t.Fatalf("error class = %q, want psk_mismatch even with the flag on (%#v)", asStr(er["class"]), er)
	}
	rep, _ = dialSock(t, srv.SockPath()).call(20, map[string]any{"type": "board_status", "board": "aabbcc"})
	bm := secBoardMap(t, rep)
	if bm["sec"] != "noise1" {
		t.Errorf("board.sec = %#v, want noise1", bm["sec"])
	}
	if bm["psk"] != "mismatch" {
		t.Errorf("board.psk = %#v, want mismatch", bm["psk"])
	}
	noiseN, plain := r.dials()
	if plain != 0 {
		t.Errorf("plaintext dials = %d, want 0 (a mismatch never falls back, flag or not)", plain)
	}
	if noiseN < 1 {
		t.Errorf("noise dials = %d, want the dial attempts", noiseN)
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
	secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoise, secKey(t), "noise1")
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
	r := startSecResponder(t, secBoardNoise, secKey(t), "noise1")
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
