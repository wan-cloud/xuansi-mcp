package server

// relay_test.go — the stream_relay face (relay.go): the raw byte relay
// over the daemon's board link (one framed JSON reply, then board wire
// bytes both ways), the seat window's relay_token exception
// (memory-only, never persisted, never in the read-only faces), and
// the raw-IP gate re-check. Boards are in-process loopback responders
// — secdial_test.go's Noise farm plus this file's live-counting
// plaintext board; every vault is a temp dir with a freshly generated
// key, no real board is ever dialed, and no test starts a real serve
// (the Server here is the in-process one over a temp unix socket).

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	noise "github.com/flynn/noise"
	msgpack "github.com/vmihailenco/msgpack/v5"

	"xuansi/internal/discover"
	"xuansi/internal/replclient"
	"xuansi/internal/testutil"
)

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

// newRelayEnv is newSecEnv plus a seat-window state path: the token
// tests persist windows across a Server restart (the token itself is
// memory-only and must NOT survive it).
func newRelayEnv(t *testing.T, reg *discover.Registry, vault string, allowLegacy bool, log *secLog, seatWinPath string) *Server {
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
		SeatWindowPath:       seatWinPath,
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

// relayBoard is a plaintext mock board with live/total connection
// counting — the link-count assertions' fixture. It speaks the same
// minimal board protocol as the secdial farm (hello answered with the
// scripted face, every other op a canned ok whose reply echoes the
// request id), so a relay over it is a full round trip. Serve errors
// are swallowed by design: teardown closes (client EOF, Server.Close,
// a window's yield) are the norm here, and the client-side assertions
// carry the contract.
type relayBoard struct {
	ln    net.Listener
	hello map[string]any

	mu    sync.Mutex
	live  int
	total int
	conns sync.WaitGroup
}

func startRelayBoard(t *testing.T, helloSec string) *relayBoard {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &relayBoard{ln: ln, hello: secHelloFace(helloSec)}
	t.Cleanup(func() { ln.Close(); b.conns.Wait() })
	go b.accept()
	return b
}

// addr is the board's dial endpoint (host:port).
func (b *relayBoard) addr() (host string, port int) {
	tcp := b.ln.Addr().(*net.TCPAddr)
	return tcp.IP.String(), tcp.Port
}

// counts reports the live and total accepted connections.
func (b *relayBoard) counts() (live, total int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.live, b.total
}

func (b *relayBoard) accept() {
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}
		b.conns.Add(1)
		b.mu.Lock()
		b.live++
		b.total++
		b.mu.Unlock()
		go func() {
			defer b.conns.Done()
			defer func() { b.mu.Lock(); b.live--; b.mu.Unlock() }()
			_ = secServeBoard(conn, conn, b.hello)
		}()
	}
}

// awaitRelayLive waits for the board's live connection count to reach
// want — the relay teardown runs on daemon-side goroutines.
func awaitRelayLive(t *testing.T, b liveCounter, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if live, _ := b.counts(); live == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	live, total := b.counts()
	t.Fatalf("board live connections = %d (total %d), want %d", live, total, want)
}

// liveCounter is the fixture interface the live-count assertions use
// (both the plaintext relayBoard and the gated Noise board implement
// it).
type liveCounter interface {
	counts() (live, total int)
}

// gatedBoard is a Noise board whose handshake WITHHOLDS message 2
// until released: the daemon's dial parks mid-handshake, so a test can
// arm a seat window while the relay is still mid-dial — the
// admission-TOCTOU fixture. After the release it is the ordinary
// secdial-farm Noise board (hello answered with the scripted face,
// every other op ok); the daemon closing the board link is observed
// as the live-conn count dropping. Serve errors are swallowed by
// design (teardown closes are the norm; the client-side assertions
// carry the contract).
type gatedBoard struct {
	ln   net.Listener
	psk  [32]byte
	gate chan struct{}

	mu    sync.Mutex
	live  int
	total int
	gated int // connections parked at the withheld message 2
	conns sync.WaitGroup
}

func startGatedBoard(t *testing.T, psk [32]byte) *gatedBoard {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &gatedBoard{ln: ln, psk: psk, gate: make(chan struct{})}
	t.Cleanup(func() { ln.Close(); b.conns.Wait() })
	go b.accept()
	return b
}

// addr is the board's dial endpoint (host:port).
func (b *gatedBoard) addr() (host string, port int) {
	tcp := b.ln.Addr().(*net.TCPAddr)
	return tcp.IP.String(), tcp.Port
}

// counts reports the live and total accepted connections.
func (b *gatedBoard) counts() (live, total int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.live, b.total
}

// gatedCount reports how many dials are parked at the withheld
// handshake message.
func (b *gatedBoard) gatedCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.gated
}

// release lets the parked handshake(s) proceed.
func (b *gatedBoard) release() { close(b.gate) }

func (b *gatedBoard) accept() {
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}
		b.conns.Add(1)
		b.mu.Lock()
		b.live++
		b.total++
		b.mu.Unlock()
		go func() {
			defer b.conns.Done()
			defer func() { b.mu.Lock(); b.live--; b.mu.Unlock() }()
			// the responder side of the frozen NNpsk2 handshake (the
			// secdial farm's shape), with message 2 withheld at the
			// gate: the daemon's dial parks mid-handshake.
			var head [2]byte
			if _, err := io.ReadFull(conn, head[:]); err != nil {
				return
			}
			if head[0] != 0x00 || head[1] != 0x30 {
				return // not a Noise dial — this fixture has no plaintext leg
			}
			hs, err := noise.NewHandshakeState(noise.Config{
				CipherSuite:           noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256),
				Pattern:               noise.HandshakeNN,
				Initiator:             false,
				Prologue:              replclient.NoisePrologueFor(replclient.PSKID(b.psk)),
				PresharedKey:          b.psk[:],
				PresharedKeyPlacement: 2,
			})
			if err != nil {
				return
			}
			var m1 [48]byte
			if _, err := io.ReadFull(conn, m1[:]); err != nil {
				return
			}
			if _, _, _, err := hs.ReadMessage(nil, m1[:]); err != nil {
				return
			}
			b.mu.Lock()
			b.gated++
			b.mu.Unlock()
			<-b.gate // message 2 withholds until the test releases the dial
			m2, csIR, csRI, err := hs.WriteMessage(nil, nil)
			if err != nil {
				return
			}
			wire := make([]byte, 2+len(m2))
			binary.BigEndian.PutUint16(wire, uint16(len(m2)))
			copy(wire[2:], m2)
			if _, err := conn.Write(wire); err != nil {
				return // the daemon already refused mid-dial: the close lands here
			}
			st := &secNoiseStream{conn: conn, rx: csIR, tx: csRI}
			_ = secServeBoard(st, st, secHelloFace("noise1"))
		}()
	}
}

// relayCall sends one stream_relay request (token optional) and
// returns the reply.
func relayCall(c *sockClient, id int64, board, token string) map[string]any {
	req := map[string]any{"type": "stream_relay", "board": board, "transport": "tcp"}
	if token != "" {
		req["relay_token"] = token
	}
	rep, _ := c.call(id, req)
	return rep
}

// openRelayWindow opens a per-board window and returns the reply's
// relay_token.
func openRelayWindow(t *testing.T, srv *Server, id int64, board string) string {
	t.Helper()
	rep, _ := dialSock(t, srv.SockPath()).call(id, map[string]any{
		"type": "window_open", "board": board, "ttl_ms": int64(600000), "reason": "relay window"})
	res := asMap(rep["result"])
	if res == nil {
		t.Fatalf("window_open failed: %#v", rep)
	}
	return asStr(res["relay_token"])
}

// relayHelloFrame builds one board-protocol hello op frame.
func relayHelloFrame(id int64) []byte {
	payload, err := msgpack.Marshal(map[string]any{"op": "hello", "id": id})
	if err != nil {
		panic(err)
	}
	return secFrame(payload)
}

// relayOpFrame builds one board-protocol op frame (the fake board's
// reply echoes the id — the independence pin).
func relayOpFrame(op string, id int64) []byte {
	payload, err := msgpack.Marshal(map[string]any{"op": op, "id": id})
	if err != nil {
		panic(err)
	}
	return secFrame(payload)
}

// relayReadReplyFrame reads one board-protocol reply frame off the
// relay socket (raw board bytes) and decodes it.
func relayReadReplyFrame(t *testing.T, c *sockClient) map[string]any {
	t.Helper()
	c.conn.SetDeadline(time.Now().Add(recvDeadline))
	payload, err := ReadFrame(c.conn)
	if err != nil {
		t.Fatalf("board reply frame over the relay: %v", err)
	}
	if len(payload) < 1 || payload[0] != 0x01 {
		t.Fatalf("relay payload is not a board frame (type byte %#x): % x", payload[0], payload)
	}
	var m map[string]any
	if err := msgpack.Unmarshal(payload[1:], &m); err != nil {
		t.Fatalf("board reply decode: %v", err)
	}
	return m
}

// ---------------------------------------------------------------------------
// the table
// ---------------------------------------------------------------------------

// TestStreamRelayRoundTrip: the plaintext route end to end — the
// framed JSON reply (board/transport/sec), then RAW board wire bytes
// both ways (a hello op and its reply), exactly ONE board-side
// connection for one relay, and the client's close ending the board
// link.
func TestStreamRelayRoundTrip(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	secVault(t, vault, "aabbcc")
	b := startRelayBoard(t, "")
	host, port := b.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newRelayEnv(t, reg, vault, true, log, "")
	// the no-PSK sighting: the plaintext dial is direct (no Noise
	// probe) — the board sees exactly one connection for the relay.
	srv.reg.Enrich("aabbcc", &replclient.HelloInfo{Sec: "none"})

	c := dialSock(t, srv.SockPath())
	rep := relayCall(c, 1, "aabbcc", "")
	res := asMap(rep["result"])
	if res == nil {
		t.Fatalf("stream_relay failed: %#v", rep)
	}
	if asStr(res["board"]) != "aabbcc" || asStr(res["transport"]) != "tcp" || asStr(res["sec"]) != "none" {
		t.Fatalf("relay result = %#v, want board aabbcc / transport tcp / sec none", res)
	}

	// the socket is the board's raw byte pipe now: a hello op crosses
	// and its reply comes back.
	if _, err := c.conn.Write(relayHelloFrame(7)); err != nil {
		t.Fatalf("hello frame over the relay: %v", err)
	}
	hm := relayReadReplyFrame(t, c)
	if asStr(hm["op"]) != "reply" {
		t.Fatalf("board reply op = %#v, want reply", hm["op"])
	}
	if id, _ := hm["id"].(int64); id != 7 {
		t.Fatalf("hello reply id = %#v, want the echoed 7", hm["id"])
	}
	if _, ok := asMap(hm["result"])["fw"]; !ok {
		t.Fatalf("hello reply carries no face: %#v", hm)
	}

	if live, total := b.counts(); live != 1 || total != 1 {
		t.Fatalf("board connections = live %d / total %d, want exactly one board-side link", live, total)
	}

	// the client's close ends the board link (the daemon closes it).
	c.conn.Close()
	awaitRelayLive(t, b, 0)
}

// TestStreamRelayNoise: the full flynn Noise responder (secdial_test's
// farm) carries the relay — sec noise1 in the reply, the board
// protocol round trip rides INSIDE the Noise channel (raw bytes on the
// client socket, encrypted on the wire), exactly one board-side link.
func TestStreamRelayNoise(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, psk := secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoise, psk, "noise1")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newRelayEnv(t, reg, vault, false, log, "")

	c := dialSock(t, srv.SockPath())
	rep := relayCall(c, 1, "aabbcc", "")
	res := asMap(rep["result"])
	if res == nil {
		t.Fatalf("stream_relay failed: %#v", rep)
	}
	if asStr(res["sec"]) != "noise1" {
		t.Fatalf("relay sec = %q, want noise1 (the Noise channel's own word)", asStr(res["sec"]))
	}

	// board bytes both ways through the Noise channel: the hello's
	// reply carries the responder's own sec word.
	if _, err := c.conn.Write(relayHelloFrame(7)); err != nil {
		t.Fatalf("hello frame over the relay: %v", err)
	}
	hm := relayReadReplyFrame(t, c)
	if asStr(asMap(hm["result"])["sec"]) != "noise1" {
		t.Fatalf("hello reply face = %#v, want the noise1 word (the bytes crossed inside the channel)", hm["result"])
	}

	c.conn.Close()
	noiseN, plain := r.dials()
	if plain != 0 {
		t.Errorf("plaintext dials = %d, want 0", plain)
	}
	if noiseN != 1 {
		t.Errorf("noise dials = %d, want exactly the relay's one board-side link", noiseN)
	}
}

// TestStreamRelayKLinks: K=3 simultaneous relays — three separate
// board-side links, each client's op answered with its OWN echoed id
// (a crossed link would deliver a foreign id).
func TestStreamRelayKLinks(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	secVault(t, vault, "aabbcc")
	b := startRelayBoard(t, "")
	host, port := b.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newRelayEnv(t, reg, vault, true, log, "")
	srv.reg.Enrich("aabbcc", &replclient.HelloInfo{Sec: "none"})

	const k = 3
	cs := make([]*sockClient, k)
	for i := range cs {
		cs[i] = dialSock(t, srv.SockPath())
		rep := relayCall(cs[i], 1, "aabbcc", "")
		if asMap(rep["result"]) == nil {
			t.Fatalf("relay %d failed: %#v", i, rep)
		}
	}
	if live, total := b.counts(); live != k || total != k {
		t.Fatalf("board connections = live %d / total %d, want %d independent links", live, total, k)
	}
	for i := range cs {
		if _, err := cs[i].conn.Write(relayOpFrame("diag.pins", int64(100+i))); err != nil {
			t.Fatalf("relay %d op frame: %v", i, err)
		}
		hm := relayReadReplyFrame(t, cs[i])
		if id, _ := hm["id"].(int64); id != int64(100+i) {
			t.Fatalf("relay %d got reply id %#v, want %d — the links must stay independent", i, hm["id"], 100+i)
		}
	}
	for i := range cs {
		cs[i].conn.Close()
	}
	awaitRelayLive(t, b, 0)
}

// TestStreamRelayNoBoard: an unknown host refuses no_board with the
// pin coaching hint and ZERO dials; the SAME connection stays in
// request mode (list_boards answers after the refusal).
func TestStreamRelayNoBoard(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, psk := secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoise, psk, "noise1")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newRelayEnv(t, reg, vault, false, log, "")

	c := dialSock(t, srv.SockPath())
	rep := relayCall(c, 1, "nosuchhost", "")
	er := secErrOf(t, rep)
	if asStr(er["class"]) != "no_board" {
		t.Fatalf("error class = %q, want no_board (%#v)", asStr(er["class"]), er)
	}
	// the hint, by equality — the refusal's coaching is a pinned line,
	// not a substring.
	const wantHint = "the daemon does not know this host — wait for discovery (mDNS) or pin it: `xuansi boards pin <mac6> <ip:port>`"
	if hint := asStr(er["hint"]); hint != wantHint {
		t.Fatalf("no_board hint = %q, want the exact coaching line", hint)
	}
	noiseN, plain := r.dials()
	if noiseN != 0 || plain != 0 {
		t.Fatalf("dials = noise %d / plain %d, want zero (resolution failed before any dial)", noiseN, plain)
	}
	// request mode kept: the same conn answers a normal request.
	rep, _ = c.call(2, map[string]any{"type": "list_boards"})
	if asMap(rep["result"]) == nil {
		t.Fatalf("list_boards after the relay refusal failed: %#v", rep)
	}
}

// TestStreamRelayByIP: the board's address as the selector — the
// registry has no hit, the exact-IP fallback resolves the one board
// and the relay rides its endpoint; two boards sharing the address are
// ambiguous.
func TestStreamRelayByIP(t *testing.T) {
	t.Run("unique", func(t *testing.T) {
		log := &secLog{}
		root := t.TempDir()
		vault := filepath.Join(root, "vault")
		_, psk := secVault(t, vault, "aabbcc")
		r := startSecResponder(t, secBoardNoise, psk, "noise1")
		host, port := r.addr()
		reg := secPinRegistry(t, "aabbcc", host, port)
		srv := newRelayEnv(t, reg, vault, false, log, "")

		c := dialSock(t, srv.SockPath())
		rep := relayCall(c, 1, host, "") // host == the board's IP
		res := asMap(rep["result"])
		if res == nil {
			t.Fatalf("relay by IP failed: %#v", rep)
		}
		if asStr(res["board"]) != "aabbcc" {
			t.Fatalf("relay board = %q, want aabbcc (the exact-IP resolution's hit)", asStr(res["board"]))
		}
		if asStr(res["sec"]) != "noise1" {
			t.Fatalf("relay sec = %q, want noise1", asStr(res["sec"]))
		}
		if noiseN, _ := r.dials(); noiseN != 1 {
			t.Errorf("noise dials = %d, want the one resolved dial", noiseN)
		}
		c.conn.Close()
	})
	t.Run("ambiguous", func(t *testing.T) {
		log := &secLog{}
		root := t.TempDir()
		vault := filepath.Join(root, "vault")
		_, psk := secVault(t, vault, "aabbcc")
		r := startSecResponder(t, secBoardNoise, psk, "noise1")
		host, port := r.addr()
		reg := discover.NewRegistry(nil, nil,
			discover.WithUSB(func(ctx context.Context) ([]discover.Board, error) { return nil, nil }),
			discover.WithMDNS(func(ctx context.Context) ([]discover.Board, error) { return nil, nil }))
		for _, mac := range []string{"aabbcc", "bb77cc"} {
			if err := reg.Pin(mac, host, port); err != nil {
				t.Fatalf("pin %s: %v", mac, err)
			}
		}
		srv := newRelayEnv(t, reg, vault, false, log, "")

		c := dialSock(t, srv.SockPath())
		rep := relayCall(c, 1, host, "")
		er := secErrOf(t, rep)
		if asStr(er["class"]) != "ambiguous" {
			t.Fatalf("error class = %q, want ambiguous (%#v)", asStr(er["class"]), er)
		}
		if noiseN, plain := r.dials(); noiseN != 0 || plain != 0 {
			t.Fatalf("dials = noise %d / plain %d, want zero (refused before the dial)", noiseN, plain)
		}
	})
}

// TestStreamRelayTransportUsbRefused: transport "usb" is an api
// refusal with ZERO board-side connections; the conn stays in request
// mode.
func TestStreamRelayTransportUsbRefused(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, psk := secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoise, psk, "noise1")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newRelayEnv(t, reg, vault, false, log, "")

	c := dialSock(t, srv.SockPath())
	rep, _ := c.call(1, map[string]any{"type": "stream_relay", "board": "aabbcc", "transport": "usb"})
	er := secErrOf(t, rep)
	if asStr(er["class"]) != "api" {
		t.Fatalf("error class = %q, want api (%#v)", asStr(er["class"]), er)
	}
	if !strings.Contains(asStr(er["msg"]), "usb relay is not supported") {
		t.Fatalf("error msg = %q, want the usb refusal text", asStr(er["msg"]))
	}
	noiseN, plain := r.dials()
	if noiseN != 0 || plain != 0 {
		t.Fatalf("dials = noise %d / plain %d, want zero (refused before the dial)", noiseN, plain)
	}
	rep, _ = c.call(2, map[string]any{"type": "list_boards"})
	if asMap(rep["result"]) == nil {
		t.Fatalf("list_boards after the usb refusal failed: %#v", rep)
	}
}

// TestStreamRelayWindowBusyNamesToken: inside an open window the relay
// refuses busy with the token coaching (XUANSI_RELAY_TOKEN named) and
// ZERO board contact. The ≤50ms bound is enforced as a read deadline
// armed before the send — the gate refuses from memory (no dial, no
// op), so the only way to breach it is a hang, which fails as the read
// timeout instead of a flaky wall-clock measurement.
func TestStreamRelayWindowBusyNamesToken(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, psk := secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoise, psk, "noise1")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newRelayEnv(t, reg, vault, false, log, "")
	openRelayWindow(t, srv, 1, "aabbcc")

	c := dialSock(t, srv.SockPath())
	c.conn.SetDeadline(time.Now().Add(50 * time.Millisecond))
	c.send(map[string]any{"type": "stream_relay", "id": int64(2), "board": "aabbcc", "transport": "tcp"})
	var m map[string]any
	if err := ReadMsg(c.conn, &m); err != nil {
		t.Fatalf("the busy reply did not arrive within the 50ms bound: %v", err)
	}
	if asInt(m["id"]) != 2 {
		t.Fatalf("reply id = %v, want 2 (%#v)", m["id"], m)
	}
	er := secErrOf(t, m)
	if asStr(er["class"]) != "busy" {
		t.Fatalf("error class = %q, want busy (%#v)", asStr(er["class"]), er)
	}
	if hint := asStr(er["hint"]); !strings.Contains(hint, "XUANSI_RELAY_TOKEN") {
		t.Fatalf("busy hint = %q, want it to name XUANSI_RELAY_TOKEN", hint)
	}
	if noiseN, plain := r.dials(); noiseN != 0 || plain != 0 {
		t.Fatalf("dials = noise %d / plain %d, want zero — the gate refuses before any board contact", noiseN, plain)
	}
}

// TestStreamRelayWindowBusyByIP: a per-board window cannot be
// bypassed by asking for the board by its IP — the handler's re-check
// on the RESOLVED mac6 refuses busy with the same hint and zero dials;
// the right token passes.
func TestStreamRelayWindowBusyByIP(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, psk := secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoise, psk, "noise1")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newRelayEnv(t, reg, vault, false, log, "")
	tok := openRelayWindow(t, srv, 1, "aabbcc")

	// by IP, no token → busy + hint + zero board-side connections
	c := dialSock(t, srv.SockPath())
	rep := relayCall(c, 2, host, "")
	er := secErrOf(t, rep)
	if asStr(er["class"]) != "busy" {
		t.Fatalf("error class = %q, want busy (%#v)", asStr(er["class"]), er)
	}
	if hint := asStr(er["hint"]); !strings.Contains(hint, "XUANSI_RELAY_TOKEN") {
		t.Fatalf("busy hint = %q, want the token coaching", hint)
	}
	noiseN, plain := r.dials()
	if noiseN != 0 || plain != 0 {
		t.Fatalf("dials = noise %d / plain %d, want zero — the re-check refuses before the dial", noiseN, plain)
	}

	// with the window's token → passes
	c2 := dialSock(t, srv.SockPath())
	rep = relayCall(c2, 3, host, tok)
	res := asMap(rep["result"])
	if res == nil {
		t.Fatalf("relay by IP with the token failed: %#v", rep)
	}
	if asStr(res["board"]) != "aabbcc" {
		t.Fatalf("relay board = %q, want aabbcc", asStr(res["board"]))
	}
	noiseN, _ = r.dials()
	if noiseN != 1 {
		t.Fatalf("noise dials = %d, want the one admitted link", noiseN)
	}
	c2.conn.Close()
}

// TestStreamRelayWindowArmsDuringDial: the admission TOCTOU — a window
// armed while the relay's dial is still in flight. The gated board
// parks the dial inside the Noise handshake; a second API connection
// opens the window mid-dial; the dial is released. The registration
// re-check (atomic with the map insert under s.mu) must refuse: busy
// with the token hint, no relay registered, the board-side link
// closed (the board observes it), and no board byte on the client
// socket. The second leg — the request already carrying the window's
// token through the same parked dial — is the ordinary pass: the
// re-check admits, so the rule is unambiguous in both directions.
func TestStreamRelayWindowArmsDuringDial(t *testing.T) {
	t.Run("armed mid-dial refuses", func(t *testing.T) {
		log := &secLog{}
		root := t.TempDir()
		vault := filepath.Join(root, "vault")
		_, psk := secVault(t, vault, "aabbcc")
		b := startGatedBoard(t, psk)
		host, port := b.addr()
		reg := secPinRegistry(t, "aabbcc", host, port)
		srv := newRelayEnv(t, reg, vault, false, log, "")

		// the relay request: the dial parks at the withheld handshake
		// (send only — the reply cannot exist until the dial resolves)
		c := dialSock(t, srv.SockPath())
		c.send(map[string]any{"type": "stream_relay", "id": int64(1), "board": "aabbcc", "transport": "tcp"})
		awaitGatedDial(t, b)

		// a second API connection arms a window mid-dial (relayYield
		// finds nothing registered — the relay is still dialing)
		openRelayWindow(t, srv, 5, "aabbcc")

		// release the dial: the handshake completes, and the
		// registration re-check under s.mu must refuse the now-windowed
		// board instead of registering a relay that rides through the
		// window's whole life
		b.release()
		m := c.recv()
		if asInt(m["id"]) != 1 {
			t.Fatalf("reply id = %v, want 1 (%#v)", m["id"], m)
		}
		er := secErrOf(t, m)
		if asStr(er["class"]) != "busy" {
			t.Fatalf("error class = %q, want busy (%#v)", asStr(er["class"]), er)
		}
		if hint := asStr(er["hint"]); !strings.Contains(hint, "XUANSI_RELAY_TOKEN") {
			t.Fatalf("busy hint = %q, want the token coaching", hint)
		}
		srv.mu.Lock()
		n := len(srv.relays)
		srv.mu.Unlock()
		if n != 0 {
			t.Fatalf("relays registered = %d, want 0 — the mid-dial admission must be refused", n)
		}
		awaitRelayLive(t, b, 0) // the board observes its link closed
		// and no board byte reached the refused relay's socket
		c.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		var peek [1]byte
		if got, _ := c.conn.Read(peek[:]); got > 0 {
			t.Fatalf("board bytes reached the refused relay's socket: % x", peek[:got])
		}
		c.conn.SetReadDeadline(time.Time{})
	})
	t.Run("token admits through the re-check", func(t *testing.T) {
		log := &secLog{}
		root := t.TempDir()
		vault := filepath.Join(root, "vault")
		_, psk := secVault(t, vault, "aabbcc")
		b := startGatedBoard(t, psk)
		host, port := b.addr()
		reg := secPinRegistry(t, "aabbcc", host, port)
		srv := newRelayEnv(t, reg, vault, false, log, "")

		// the window is armed first, so the request carries its token;
		// the dial still parks at the withheld handshake
		tok := openRelayWindow(t, srv, 5, "aabbcc")
		c := dialSock(t, srv.SockPath())
		c.send(map[string]any{"type": "stream_relay", "id": int64(1), "board": "aabbcc", "transport": "tcp", "relay_token": tok})
		awaitGatedDial(t, b)
		b.release()

		m := c.recv()
		if asMap(m["result"]) == nil {
			t.Fatalf("the token-admitted relay failed at the registration re-check: %#v", m)
		}
		if live, total := b.counts(); live != 1 || total != 1 {
			t.Fatalf("board connections = live %d / total %d, want the one admitted link", live, total)
		}
		// the byte path works through the admitted relay
		if _, err := c.conn.Write(relayHelloFrame(7)); err != nil {
			t.Fatalf("hello frame over the relay: %v", err)
		}
		hm := relayReadReplyFrame(t, c)
		if _, ok := asMap(hm["result"])["fw"]; !ok {
			t.Fatalf("hello reply carries no face: %#v", hm)
		}
		c.conn.Close()
		awaitRelayLive(t, b, 0)
	})
}

// awaitGatedDial waits until one dial is parked at the gated board's
// withheld handshake message — the point where the request has passed
// the generic gate and the handler is mid-dial.
func awaitGatedDial(t *testing.T, b *gatedBoard) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b.gatedCount() == 1 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("the dial never parked at the withheld handshake (gated %d, total %d)", b.gatedCount(), func() int { _, total := b.counts(); return total }())
}

// TestStreamRelayWindowTokenPasses: the window's relay_token is the
// one exception — the right token admits the relay, a wrong one
// refuses busy with the hint, and the token never reaches
// window_status or daemon_info's seat_windows (memory-only state).
func TestStreamRelayWindowTokenPasses(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, psk := secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoise, psk, "noise1")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newRelayEnv(t, reg, vault, false, log, "")
	tok := openRelayWindow(t, srv, 1, "aabbcc")
	if len(tok) != 32 {
		t.Fatalf("relay_token = %q, want 16 hex bytes (32 chars)", tok)
	}

	// a wrong token → busy + the hint
	c := dialSock(t, srv.SockPath())
	rep := relayCall(c, 2, "aabbcc", strings.Repeat("0", 32))
	er := secErrOf(t, rep)
	if asStr(er["class"]) != "busy" {
		t.Fatalf("wrong-token error class = %q, want busy (%#v)", asStr(er["class"]), er)
	}
	if !strings.Contains(asStr(er["hint"]), "XUANSI_RELAY_TOKEN") {
		t.Fatalf("wrong-token hint = %q, want the token coaching", asStr(er["hint"]))
	}

	// the right token → the relay passes
	c2 := dialSock(t, srv.SockPath())
	rep = relayCall(c2, 3, "aabbcc", tok)
	res := asMap(rep["result"])
	if res == nil {
		t.Fatalf("relay with the window token failed: %#v", rep)
	}
	if asStr(res["sec"]) != "noise1" {
		t.Fatalf("relay sec = %q, want noise1", asStr(res["sec"]))
	}
	if noiseN, plain := r.dials(); noiseN != 1 || plain != 0 {
		t.Fatalf("dials = noise %d / plain %d, want the one admitted relay link", noiseN, plain)
	}
	c2.conn.Close()

	// the token never surfaces in the read-only faces
	for _, tc := range []struct {
		name string
		id   int64
		typ  string
	}{
		{"window_status", 10, "window_status"},
		{"daemon_info", 11, "daemon_info"},
	} {
		rep, _ := dialSock(t, srv.SockPath()).call(tc.id, map[string]any{"type": tc.typ})
		if strings.Contains(fmtReply(rep), tok) {
			t.Errorf("%s reply leaks the relay token", tc.name)
		}
	}
	// the window itself is still visible there (seat_windows present)
	rep, _ = dialSock(t, srv.SockPath()).call(12, map[string]any{"type": "daemon_info"})
	if asMap(asMap(rep["result"])["seat_windows"]) == nil {
		t.Fatalf("daemon_info carries no seat_windows column: %#v", rep)
	}
}

// fmtReply renders one reply map for the token-leak substring check
// (the value itself is never printed by the assertions).
func fmtReply(rep map[string]any) string {
	if b, err := json.Marshal(rep); err == nil {
		return string(b)
	}
	return fmt.Sprint(rep)
}

// TestStreamRelayNoFramesAfterReply: a connection that watched events
// first and then relays — after the success reply the socket carries
// ONLY board bytes: the conn leaves every watcher set, and a broadcast
// pushed at the board crosses nothing (100ms of silence), while the
// hello round trip still flows.
func TestStreamRelayNoFramesAfterReply(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, psk := secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoise, psk, "noise1")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newRelayEnv(t, reg, vault, false, log, "")

	c := dialSock(t, srv.SockPath())
	// watch first: the conn lands in the board's watcher set
	rep, _ := c.call(1, map[string]any{"type": "watch_events", "board": "aabbcc"})
	if er := secErrOf(t, rep); er != nil {
		t.Fatalf("watch_events failed: %v", er)
	}
	srv.mu.Lock()
	watched := len(srv.watchers["aabbcc"])
	srv.mu.Unlock()
	if watched != 1 {
		t.Fatalf("watchers = %d, want the conn subscribed", watched)
	}

	rep = relayCall(c, 2, "aabbcc", "")
	if asMap(rep["result"]) == nil {
		t.Fatalf("stream_relay failed: %#v", rep)
	}

	// the hand-off removes the conn from every watcher set
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		n := len(srv.watchers)
		srv.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	srv.mu.Lock()
	n := len(srv.watchers)
	srv.mu.Unlock()
	if n != 0 {
		t.Fatalf("watchers map still holds %d set(s) after the relay hand-off", n)
	}

	// a broadcast aimed at the board crosses nothing: 100ms of silence
	srv.broadcast("aabbcc", replclient.Event{Source: "stdout", Data: map[string]any{"line": "must-not-cross"}})
	c.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var peek [1]byte
	if got, _ := c.conn.Read(peek[:]); got > 0 {
		t.Fatalf("framed JSON reached the relay socket after the reply: % x", peek[:got])
	}
	c.conn.SetReadDeadline(time.Time{})

	// board bytes still flow: the hello round trip
	if _, err := c.conn.Write(relayHelloFrame(7)); err != nil {
		t.Fatalf("hello frame over the relay: %v", err)
	}
	hm := relayReadReplyFrame(t, c)
	if _, ok := asMap(hm["result"])["fw"]; !ok {
		t.Fatalf("hello reply carries no face: %#v", hm)
	}
}

// TestStreamRelayPipelinedBytesNotLost: the request frame and the
// first board bytes pipelined in ONE client write — ReadFrame reads
// the socket with no buffered residue, so the pipelined hello rides
// the relay (the board answers it) and the reply still crosses.
func TestStreamRelayPipelinedBytesNotLost(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, psk := secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoise, psk, "noise1")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	srv := newRelayEnv(t, reg, vault, false, log, "")

	c := dialSock(t, srv.SockPath())
	reqJSON, err := json.Marshal(map[string]any{"type": "stream_relay", "id": int64(1), "board": "aabbcc", "transport": "tcp"})
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4+len(reqJSON))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(reqJSON)))
	copy(buf[4:], reqJSON)
	buf = append(buf, relayHelloFrame(7)...)
	if _, err := c.conn.Write(buf); err != nil {
		t.Fatal(err)
	}

	// the success reply crosses first
	c.conn.SetDeadline(time.Now().Add(recvDeadline))
	var m map[string]any
	if err := ReadMsg(c.conn, &m); err != nil {
		t.Fatalf("relay reply: %v", err)
	}
	if asMap(m["result"]) == nil {
		t.Fatalf("stream_relay failed: %#v", m)
	}

	// and the pipelined hello was not lost: the board's reply follows
	hm := relayReadReplyFrame(t, c)
	if id, _ := hm["id"].(int64); id != 7 {
		t.Fatalf("pipelined hello reply id = %#v, want 7 — the bytes were lost", hm["id"])
	}
	if _, ok := asMap(hm["result"])["fw"]; !ok {
		t.Fatalf("the hello's reply carries no face: %#v", hm)
	}
}

// TestStreamRelayTokenNotPersisted: the token is memory-only — the
// window survives a daemon restart (the persisted file), the token
// does not: the old token's relay refuses busy with the renew
// coaching.
func TestStreamRelayTokenNotPersisted(t *testing.T) {
	log := &secLog{}
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	_, psk := secVault(t, vault, "aabbcc")
	r := startSecResponder(t, secBoardNoise, psk, "noise1")
	host, port := r.addr()
	reg := secPinRegistry(t, "aabbcc", host, port)
	seatWin := filepath.Join(root, "seat-window.json")
	srv := newRelayEnv(t, reg, vault, false, log, seatWin)
	tok := openRelayWindow(t, srv, 1, "aabbcc")
	if tok == "" {
		t.Fatal("window_open returned no relay_token")
	}

	srv.Close() // the restart: same state dir, same window file

	reg2 := secPinRegistry(t, "aabbcc", host, port)
	srv2 := newRelayEnv(t, reg2, vault, false, log, seatWin)

	// the window survived
	rep, _ := dialSock(t, srv2.SockPath()).call(2, map[string]any{"type": "window_status"})
	res := asMap(rep["result"])
	if res == nil || asInt(res["active"]) < 1 {
		t.Fatalf("window_status after the restart: %#v — the window must survive the restart", rep)
	}

	// the old token is dead: busy + the renew coaching
	c := dialSock(t, srv2.SockPath())
	rep = relayCall(c, 3, "aabbcc", tok)
	er := secErrOf(t, rep)
	if asStr(er["class"]) != "busy" {
		t.Fatalf("old-token error class = %q, want busy (%#v)", asStr(er["class"]), er)
	}
	if hint := asStr(er["hint"]); !strings.Contains(hint, "renew") {
		t.Fatalf("old-token hint = %q, want the renew coaching", hint)
	}
}

// TestStreamRelayErrorClasses: the dial verdicts cross as the
// channel-security classes with their hints (psk_mismatch for a
// mismatched key, legacy_refused for a plaintext board behind the
// closed flag) — and the connection stays in request mode either way.
func TestStreamRelayErrorClasses(t *testing.T) {
	t.Run("psk_mismatch", func(t *testing.T) {
		log := &secLog{}
		root := t.TempDir()
		vault := filepath.Join(root, "vault")
		_, daemonPSK := secVault(t, vault, "aabbcc")
		// the forged-id fake: speaks the daemon's psk_id, holds a
		// DIFFERENT key — the mismatch surfaces at the AEAD check
		r := startSecResponderForgedID(t, daemonPSK, secKey(t), "noise1")
		host, port := r.addr()
		reg := secPinRegistry(t, "aabbcc", host, port)
		srv := newRelayEnv(t, reg, vault, false, log, "")

		c := dialSock(t, srv.SockPath())
		rep := relayCall(c, 1, "aabbcc", "")
		er := secErrOf(t, rep)
		if asStr(er["class"]) != "psk_mismatch" {
			t.Fatalf("error class = %q, want psk_mismatch (%#v)", asStr(er["class"]), er)
		}
		if asStr(er["hint"]) == "" {
			t.Fatalf("psk_mismatch without the coaching hint: %#v", er)
		}
		if _, plain := r.dials(); plain != 0 {
			t.Errorf("plaintext dials = %d, want 0 (a mismatch never falls back)", plain)
		}
		rep, _ = c.call(2, map[string]any{"type": "list_boards"})
		if asMap(rep["result"]) == nil {
			t.Fatalf("list_boards after the mismatch refusal failed: %#v", rep)
		}
	})
	t.Run("legacy_refused", func(t *testing.T) {
		log := &secLog{}
		root := t.TempDir()
		vault := filepath.Join(root, "vault")
		secVault(t, vault, "aabbcc")
		r := startSecResponder(t, secBoardLegacy, secKey(t), "")
		host, port := r.addr()
		reg := secPinRegistry(t, "aabbcc", host, port)
		srv := newRelayEnv(t, reg, vault, false, log, "") // flag OFF

		c := dialSock(t, srv.SockPath())
		rep := relayCall(c, 1, "aabbcc", "")
		er := secErrOf(t, rep)
		if asStr(er["class"]) != "legacy_refused" {
			t.Fatalf("error class = %q, want legacy_refused (%#v)", asStr(er["class"]), er)
		}
		if asStr(er["hint"]) == "" {
			t.Fatalf("legacy_refused without the coaching hint: %#v", er)
		}
		if _, plain := r.dials(); plain != 0 {
			t.Errorf("plaintext dials = %d, want 0 (refused before the plaintext leg)", plain)
		}
		rep, _ = c.call(2, map[string]any{"type": "list_boards"})
		if asMap(rep["result"]) == nil {
			t.Fatalf("list_boards after the legacy refusal failed: %#v", rep)
		}
	})
}

// TestServerCloseClosesRelays: both endings close the relay's
// board-side link — Server.Close(), and a window_open whose target
// covers the relay's board (the reply's yielded counts it).
func TestServerCloseClosesRelays(t *testing.T) {
	t.Run("server_close", func(t *testing.T) {
		log := &secLog{}
		root := t.TempDir()
		vault := filepath.Join(root, "vault")
		secVault(t, vault, "aabbcc")
		b := startRelayBoard(t, "")
		host, port := b.addr()
		reg := secPinRegistry(t, "aabbcc", host, port)
		srv := newRelayEnv(t, reg, vault, true, log, "")
		srv.reg.Enrich("aabbcc", &replclient.HelloInfo{Sec: "none"})

		c := dialSock(t, srv.SockPath())
		rep := relayCall(c, 1, "aabbcc", "")
		if asMap(rep["result"]) == nil {
			t.Fatalf("stream_relay failed: %#v", rep)
		}
		awaitRelayLive(t, b, 1)
		srv.Close()
		awaitRelayLive(t, b, 0)
	})
	t.Run("window_open", func(t *testing.T) {
		log := &secLog{}
		root := t.TempDir()
		vault := filepath.Join(root, "vault")
		secVault(t, vault, "aabbcc")
		b := startRelayBoard(t, "")
		host, port := b.addr()
		reg := secPinRegistry(t, "aabbcc", host, port)
		srv := newRelayEnv(t, reg, vault, true, log, "")
		srv.reg.Enrich("aabbcc", &replclient.HelloInfo{Sec: "none"})

		c := dialSock(t, srv.SockPath())
		rep := relayCall(c, 1, "aabbcc", "")
		if asMap(rep["result"]) == nil {
			t.Fatalf("stream_relay failed: %#v", rep)
		}
		awaitRelayLive(t, b, 1)

		wrep, _ := dialSock(t, srv.SockPath()).call(2, map[string]any{
			"type": "window_open", "all": true, "ttl_ms": int64(600000), "reason": "take the board back"})
		wres := asMap(wrep["result"])
		if wres == nil {
			t.Fatalf("window_open failed: %#v", wrep)
		}
		found := false
		if arr, ok := wres["yielded"].([]any); ok {
			for _, e := range arr {
				if s, _ := e.(string); s == "aabbcc" {
					found = true
				}
			}
		}
		if !found {
			t.Fatalf("window_open yielded = %#v, want the relay's board counted", wres["yielded"])
		}
		awaitRelayLive(t, b, 0)
	})
}

// TestStreamRelayWriteFrameRoundTrip: the exported framing primitive —
// WriteFrame is ReadFrame's send half (raw payloads, no JSON
// assumption), and the oversize refusal matches ReadFrame's bound.
func TestStreamRelayWriteFrameRoundTrip(t *testing.T) {
	var wire bytes.Buffer
	payload := []byte("\x01not-json-just-bytes")
	if err := WriteFrame(&wire, payload); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	back, err := ReadFrame(&wire)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(back, payload) {
		t.Fatalf("round trip = % x, want % x", back, payload)
	}
	if err := WriteFrame(&wire, make([]byte, MaxMsgBytes+1)); err == nil ||
		!strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize WriteFrame err = %v, want the cap refusal", err)
	}
}
