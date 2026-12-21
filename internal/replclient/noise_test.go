package replclient

// Noise NNpsk2 channel tests. Three pinning layers: the dependency
// itself against the cacophony vector (public-domain test data,
// testdata/noise-nnpsk2-25519-aesgcm-sha256.json), the link's wire
// shape against the frozen firmware responder (message 1 exactly
// [00 30][48 bytes], transport frames 16 <= n <= 16400), and the
// client dials against flynn responder mocks — including one that
// serves the standard mock board INSIDE the Noise channel.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	noise "github.com/flynn/noise"
)

// noiseTestVector is the cacophony vector file's shape (only the
// fields these tests read).
type noiseTestVector struct {
	ProtocolName  string   `json:"protocol_name"`
	InitPrologue  string   `json:"init_prologue"`
	InitPSKs      []string `json:"init_psks"`
	InitEphemeral string   `json:"init_ephemeral"`
	RespEphemeral string   `json:"resp_ephemeral"`
	HandshakeHash string   `json:"handshake_hash"`
	Messages      []struct {
		Payload    string `json:"payload"`
		Ciphertext string `json:"ciphertext"`
	} `json:"messages"`
}

// loadNoiseVector reads the cacophony NNpsk2 vector (public-domain
// data; the file's _source block carries provenance and license).
func loadNoiseVector(t *testing.T) *noiseTestVector {
	t.Helper()
	raw, err := os.ReadFile("testdata/noise-nnpsk2-25519-aesgcm-sha256.json")
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v noiseTestVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	return &v
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// vectorPSK is the vector's PSK as the [32]byte the link takes. The
// only key material anywhere in these tests is the vector's (public
// domain).
func vectorPSK(t *testing.T, v *noiseTestVector) [32]byte {
	t.Helper()
	var psk [32]byte
	copy(psk[:], mustHex(t, v.InitPSKs[0]))
	return psk
}

// runNoiseResponder runs the responder side of the product handshake on
// conn (product prologue, empty payloads, strict [u16 48][48 bytes]
// framing on message 1) and returns the transport cipher states
// (tx = responder-to-initiator, rx = initiator-to-responder) plus the
// wire bytes of both handshake messages. priv (nil = crypto/rand) is
// the responder's ephemeral PRIVATE key.
func runNoiseResponder(conn net.Conn, psk [32]byte, priv []byte) (tx, rx *noise.CipherState, msg1, msg2 []byte, err error) {
	cfg := noise.Config{
		CipherSuite:           noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256),
		Pattern:               noise.HandshakeNN,
		Initiator:             false,
		Prologue:              []byte(NoisePrologue),
		PresharedKey:          psk[:],
		PresharedKeyPlacement: 2,
	}
	if priv != nil {
		cfg.Random = bytes.NewReader(priv)
	}
	hs, err := noise.NewHandshakeState(cfg)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	var hdr [2]byte
	if _, err = io.ReadFull(conn, hdr[:]); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("read msg1 header: %w", err)
	}
	if n := int(binary.BigEndian.Uint16(hdr[:])); n != noiseHandshakeMsgLen {
		return nil, nil, nil, nil, fmt.Errorf("msg1 length %d, want %d", n, noiseHandshakeMsgLen)
	}
	m1 := make([]byte, noiseHandshakeMsgLen)
	if _, err = io.ReadFull(conn, m1); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("read msg1 body: %w", err)
	}
	if _, _, _, err = hs.ReadMessage(nil, m1); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("process msg1: %w", err)
	}
	m2, csIR, csRI, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("write msg2: %w", err)
	}
	wire2 := make([]byte, 2+len(m2))
	binary.BigEndian.PutUint16(wire2, uint16(len(m2)))
	copy(wire2[2:], m2)
	if _, err = conn.Write(wire2); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("send msg2: %w", err)
	}
	return csRI, csIR, append(hdr[:], m1...), wire2, nil
}

// readNoiseFrame reads one [u16 n][n bytes] frame off conn and decrypts
// it with rx (the scripted peer's receive side).
func readNoiseFrame(conn net.Conn, rx *noise.CipherState) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < noiseTagLen || n > noiseFrameMax {
		return nil, fmt.Errorf("test frame length %d outside [%d, %d]", n, noiseTagLen, noiseFrameMax)
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(conn, ct); err != nil {
		return nil, err
	}
	return rx.Decrypt(nil, nil, ct)
}

// writeNoiseFrame encrypts pt with tx and writes it as one framed
// transport message (the scripted peer's send side).
func writeNoiseFrame(conn net.Conn, tx *noise.CipherState, pt []byte) error {
	ct, err := tx.Encrypt(nil, nil, pt)
	if err != nil {
		return err
	}
	wire := make([]byte, 2+len(ct))
	binary.BigEndian.PutUint16(wire, uint16(len(ct)))
	copy(wire[2:], ct)
	_, err = conn.Write(wire)
	return err
}

// noiseConn adapts a responder-side noiseLink to net.Conn so the mock
// board's frame protocol can serve inside the Noise channel
// (addresses and deadlines are inert — the mock board never consults
// them).
type noiseConn struct {
	lk *noiseLink
}

func (c noiseConn) Read(p []byte) (int, error)       { return c.lk.Read(p) }
func (c noiseConn) Write(p []byte) (int, error)      { return c.lk.Write(p) }
func (c noiseConn) Close() error                     { return c.lk.Close() }
func (c noiseConn) LocalAddr() net.Addr              { return noiseTestAddr{} }
func (c noiseConn) RemoteAddr() net.Addr             { return noiseTestAddr{} }
func (c noiseConn) SetDeadline(time.Time) error      { return nil }
func (c noiseConn) SetReadDeadline(time.Time) error  { return nil }
func (c noiseConn) SetWriteDeadline(time.Time) error { return nil }

type noiseTestAddr struct{}

func (noiseTestAddr) Network() string { return "noise" }
func (noiseTestAddr) String() string  { return "noise" }

// serveNoiseMockBoard accepts-side driver: run the responder handshake,
// then serve the standard mock board over the decrypted stream.
func serveNoiseMockBoard(t *testing.T, conn net.Conn, psk [32]byte) {
	tx, rx, _, _, err := runNoiseResponder(conn, psk, nil)
	if err != nil {
		t.Errorf("noise responder: %v", err)
		conn.Close()
		return
	}
	startMockBoard(t, noiseConn{lk: &noiseLink{conn: conn, tx: tx, rx: rx}})
}

// acceptOneNoiseResponder accepts one connection and runs the responder
// handshake with the given PSK, then parks until the client side
// closes (the initiator closes on handshake failure).
func acceptOneNoiseResponder(t *testing.T, ln net.Listener, psk [32]byte) {
	t.Helper()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, _, _, _, err = runNoiseResponder(conn, psk, nil)
		if err != nil {
			t.Errorf("noise responder: %v", err)
			conn.Close()
			return
		}
		io.Copy(io.Discard, conn) // park: EOF when the client closes
		conn.Close()
	}()
}

// TestNoiseFlynnVector pins the dependency itself: raw flynn
// HandshakeStates driven by the cacophony vector (its own prologue and
// payloads, both private ephemerals as Random sources) must reproduce
// all six ciphertexts and both ChannelBinding values. The link itself
// handshakes with empty payloads, so its bytes differ from the vector —
// this raw-API test is what ties the pinned library's crypto to the
// frozen vector.
func TestNoiseFlynnVector(t *testing.T) {
	v := loadNoiseVector(t)
	if v.ProtocolName != NoiseProtocolName {
		t.Fatalf("vector protocol = %q, want %q", v.ProtocolName, NoiseProtocolName)
	}
	psk := mustHex(t, v.InitPSKs[0])
	prologue := mustHex(t, v.InitPrologue)

	cfg := func(initiator bool, priv []byte) noise.Config {
		return noise.Config{
			CipherSuite:           noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256),
			Pattern:               noise.HandshakeNN, // v1.1.0 has no NNpsk2 constant
			Initiator:             initiator,
			Prologue:              prologue,
			PresharedKey:          psk,
			PresharedKeyPlacement: 2, // the psk token rides the second message
			Random:                bytes.NewReader(priv),
		}
	}
	i, err := noise.NewHandshakeState(cfg(true, mustHex(t, v.InitEphemeral)))
	if err != nil {
		t.Fatal(err)
	}
	r, err := noise.NewHandshakeState(cfg(false, mustHex(t, v.RespEphemeral)))
	if err != nil {
		t.Fatal(err)
	}

	expect := func(n int, got []byte) {
		t.Helper()
		if want := mustHex(t, v.Messages[n].Ciphertext); !bytes.Equal(got, want) {
			t.Fatalf("msg %d ciphertext mismatch\n got  %x\n want %x", n+1, got, want)
		}
	}

	// Message 1 (initiator -> responder).
	m1, _, _, err := i.WriteMessage(nil, mustHex(t, v.Messages[0].Payload))
	if err != nil {
		t.Fatal(err)
	}
	expect(0, m1)
	if _, _, _, err := r.ReadMessage(nil, m1); err != nil {
		t.Fatal(err)
	}

	// Message 2 (responder -> initiator): completes the handshake and
	// hands both sides their transport cipher states — same order on
	// both sides (first = initiator->responder, second = the reply
	// direction).
	m2, rRx, rTx, err := r.WriteMessage(nil, mustHex(t, v.Messages[1].Payload))
	if err != nil {
		t.Fatal(err)
	}
	expect(1, m2)
	_, iTx, iRx, err := i.ReadMessage(nil, m2)
	if err != nil {
		t.Fatal(err)
	}

	for _, side := range []struct {
		name string
		hs   *noise.HandshakeState
	}{{"initiator", i}, {"responder", r}} {
		if want := mustHex(t, v.HandshakeHash); !bytes.Equal(side.hs.ChannelBinding(), want) {
			t.Fatalf("%s ChannelBinding mismatch\n got  %x\n want %x", side.name, side.hs.ChannelBinding(), want)
		}
	}

	// Transport messages 3-6: alternating directions, each side's
	// nonces counting from 0.
	roundTrip := func(n int, tx, rx *noise.CipherState) {
		t.Helper()
		payload := mustHex(t, v.Messages[n].Payload)
		ct, err := tx.Encrypt(nil, nil, payload)
		if err != nil {
			t.Fatal(err)
		}
		expect(n, ct)
		pt, err := rx.Decrypt(nil, nil, ct)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pt, payload) {
			t.Fatalf("msg %d transport plaintext mismatch", n+1)
		}
	}
	roundTrip(2, iTx, rRx)
	roundTrip(3, rTx, iRx)
	roundTrip(4, iTx, rRx)
	roundTrip(5, rTx, iRx)
}

// TestNoiseLinkEphemeralFromVector pins the link's first write to the
// wire: [00 30] (u16 BE 48) followed by the vector's initiator
// ephemeral public key — three things at once: NoiseRandom's
// private-key semantics, the random-source seam, and the u16 outer
// framing. The tag over the empty payload differs from the vector by
// construction (the link's handshake payloads are empty), so only the
// first 34 bytes are pinned.
func TestNoiseLinkEphemeralFromVector(t *testing.T) {
	v := loadNoiseVector(t)
	psk := vectorPSK(t, v)

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	got := make(chan []byte, 1)
	go func() {
		// Responder with an arbitrary ephemeral: complete the
		// handshake, hand the message-1 wire bytes back for the
		// assertion.
		_, _, msg1, _, err := runNoiseResponder(b, psk, nil)
		if err != nil {
			t.Errorf("responder: %v", err)
			return
		}
		got <- msg1
	}()

	link, err := NewNoiseLink(a, psk, DialOpts{NoiseRandom: bytes.NewReader(mustHex(t, v.InitEphemeral))})
	if err != nil {
		t.Fatalf("NewNoiseLink: %v", err)
	}
	defer link.Close()

	wire := <-got
	want := append([]byte{0x00, 0x30}, mustHex(t, v.Messages[0].Ciphertext)[:32]...)
	if !bytes.Equal(wire[:len(want)], want) {
		t.Fatalf("first 34 wire bytes =\n got  %x\n want %x", wire[:len(want)], want)
	}
	if got := link.Kind(); got != "tcp" {
		t.Fatalf("link kind = %q, want tcp", got)
	}
}

// TestNoiseFakeResponderRoundTrip drives the link against a real flynn
// responder over net.Pipe: a hello frame's bytes round-trip exactly,
// the reply direction delivers two transport messages (the second
// carrying nonce 1), and a write past NoiseChunkPlainMax is chunked
// and reassembled byte-exact.
func TestNoiseFakeResponderRoundTrip(t *testing.T) {
	v := loadNoiseVector(t)
	psk := vectorPSK(t, v)

	// ctrlFrame wraps one msgpack control message in the frame layer.
	ctrlFrame := func(msg map[string]any) []byte {
		t.Helper()
		payload, err := encodeMessage(msg)
		if err != nil {
			t.Fatal(err)
		}
		f, err := frame(payload)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	helloFrame := ctrlFrame(map[string]any{
		"op": "hello", "id": int64(1), "args": map[string]any{"client": "noise-rt"},
	})
	replyFrame := ctrlFrame(map[string]any{
		"op": "reply", "id": int64(1), "result": map[string]any{"role": "controller"},
	})
	eventFrame := ctrlFrame(map[string]any{
		"op": "event", "id": int64(0),
		"event": map[string]any{"source": "job", "data": map[string]any{"tag": "j1"}},
	})
	// One full chunk plus a remainder: the link must split it into
	// 16384 + 3616 plaintext chunks, two frames.
	big := make([]byte, NoiseChunkPlainMax+3616)
	for i := range big {
		big[i] = byte(i*5+1) & 0xFF
	}

	logs := &logCollector{}
	a, b := net.Pipe()
	responderDone := make(chan error, 1)
	go func() {
		tx, rx, _, _, err := runNoiseResponder(b, psk, nil)
		if err != nil {
			responderDone <- err
			return
		}
		// The hello frame arrives as ONE transport message: decrypt and
		// compare byte-exact.
		pt, err := readNoiseFrame(b, rx)
		if err != nil {
			responderDone <- err
			return
		}
		if !bytes.Equal(pt, helloFrame) {
			t.Errorf("responder received %d bytes, want the %d-byte hello frame verbatim", len(pt), len(helloFrame))
		}
		// Reply direction: TWO transport messages, nonces 0 then 1 —
		// the second message must carry nonce 1, and the responder's
		// Encrypt increments per message.
		if err := writeNoiseFrame(b, tx, replyFrame); err != nil {
			responderDone <- err
			return
		}
		if got := tx.Nonce(); got != 1 {
			t.Errorf("reply-direction nonce before the second message = %d, want 1", got)
		}
		if err := writeNoiseFrame(b, tx, eventFrame); err != nil {
			responderDone <- err
			return
		}
		// The big write: two chunks, reassembled byte-exact.
		var got []byte
		for len(got) < len(big) {
			pt, err := readNoiseFrame(b, rx)
			if err != nil {
				responderDone <- err
				return
			}
			got = append(got, pt...)
		}
		if !bytes.Equal(got, big) {
			t.Errorf("chunked write: responder received %d bytes, not byte-equal (want %d)", len(got), len(big))
		}
		responderDone <- nil
	}()

	link, err := NewNoiseLink(a, psk, DialOpts{Log: logs.logf})
	if err != nil {
		t.Fatalf("NewNoiseLink: %v", err)
	}
	defer link.Close()

	if n, err := link.Write(helloFrame); err != nil || n != len(helloFrame) {
		t.Fatalf("write hello frame = (%d, %v)", n, err)
	}
	readBack := func(want []byte) {
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(link, buf); err != nil {
			t.Fatalf("read back: %v", err)
		}
		if !bytes.Equal(buf, want) {
			t.Fatalf("read back: %d bytes, not byte-equal to the %d-byte frame", len(buf), len(want))
		}
	}
	readBack(replyFrame)
	readBack(eventFrame)

	if n, err := link.Write(big); err != nil || n != len(big) {
		t.Fatalf("big write = (%d, %v), want (%d, nil)", n, err, len(big))
	}
	if err := <-responderDone; err != nil {
		t.Fatalf("responder: %v", err)
	}

	// Nonce accounting on the link under test: one hello frame plus
	// two chunks out (tx at 3); two reply messages in (rx at 2 — the
	// second carried nonce 1).
	nl, ok := link.(*noiseLink)
	if !ok {
		t.Fatalf("link is %T, want *noiseLink", link)
	}
	if got := nl.tx.Nonce(); got != 3 {
		t.Errorf("link tx nonce = %d, want 3 (hello frame + two chunks)", got)
	}
	if got := nl.rx.Nonce(); got != 2 {
		t.Errorf("link rx nonce = %d, want 2 (two reply messages, nonces 0 and 1)", got)
	}
	if !logs.has("noise: handshake ok (initiator, ") || !logs.has("ms)") {
		t.Errorf("handshake-ok log line missing or malformed; collected:\n%v", logs.lines)
	}
}

// TestNoiseWrongPSK: a provider answering with a PSK the board does not
// hold fails the handshake with ErrPSKMismatch (which also wraps
// ErrNoiseHandshake) — the second message's AEAD verification is the
// only place a wrong PSK can surface.
func TestNoiseWrongPSK(t *testing.T) {
	v := loadNoiseVector(t)
	boardPSK := vectorPSK(t, v) // what the responder holds
	var wrong [32]byte          // what the provider answers with
	copy(wrong[:], mustHex(t, v.InitEphemeral))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	acceptOneNoiseResponder(t, ln, boardPSK)

	_, err = DialTCPNoise(ln.Addr().String(), DialOpts{}, "aabbcc", func(string) ([32]byte, error) {
		return wrong, nil
	})
	if err == nil {
		t.Fatal("dial with a wrong PSK succeeded")
	}
	if !errors.Is(err, ErrPSKMismatch) {
		t.Fatalf("error = %v, want ErrPSKMismatch", err)
	}
	if !errors.Is(err, ErrNoiseHandshake) {
		t.Fatalf("error = %v, want it to also match ErrNoiseHandshake", err)
	}
}

// TestNoiseGarbage: a reply that is not a framed message 2 — 100 junk
// bytes whose length field is not 48 — fails the handshake with
// ErrNoiseHandshake, NOT a PSK mismatch (the AEAD verification is
// never reached).
func TestNoiseGarbage(t *testing.T) {
	v := loadNoiseVector(t)
	psk := vectorPSK(t, v)

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		// Drain the link's message 1, then answer with junk: the
		// length field decodes to 49 (anything but the frozen 48); the
		// remaining 98 bytes are filler the link must never read.
		io.CopyN(io.Discard, b, 2+noiseHandshakeMsgLen)
		junk := make([]byte, 100)
		for i := range junk {
			junk[i] = byte(0xA3 ^ i)
		}
		junk[0], junk[1] = 0x00, 0x31
		b.Write(junk)
		b.Close()
	}()

	_, err := NewNoiseLink(a, psk, DialOpts{})
	if !errors.Is(err, ErrNoiseHandshake) {
		t.Fatalf("error = %v, want ErrNoiseHandshake", err)
	}
	if errors.Is(err, ErrPSKMismatch) {
		t.Fatalf("error = %v, must NOT classify as a PSK mismatch", err)
	}
}

// TestNoiseTruncated: a message-2 header promising 48 bytes followed by
// only 10 and a close fails with ErrNoiseHandshake wrapping
// io.ErrUnexpectedEOF.
func TestNoiseTruncated(t *testing.T) {
	v := loadNoiseVector(t)
	psk := vectorPSK(t, v)

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		io.CopyN(io.Discard, b, 2+noiseHandshakeMsgLen)
		trunc := make([]byte, 2+10)
		binary.BigEndian.PutUint16(trunc, noiseHandshakeMsgLen)
		b.Write(trunc)
		b.Close()
	}()

	_, err := NewNoiseLink(a, psk, DialOpts{})
	if !errors.Is(err, ErrNoiseHandshake) {
		t.Fatalf("error = %v, want ErrNoiseHandshake", err)
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("error = %v, want it to wrap io.ErrUnexpectedEOF", err)
	}
}

// TestNoiseReplayHandshake: a recorded message 2 from a previous
// session fails on a fresh link with a new ephemeral — the replayed
// blob is keyed to the old session's DH output, so the failure has
// exactly the wrong-PSK shape (the second-message AEAD verification).
func TestNoiseReplayHandshake(t *testing.T) {
	v := loadNoiseVector(t)
	psk := vectorPSK(t, v)

	// Session 1: complete a handshake with pinned keys and record the
	// responder's message 2 from the wire.
	a1, b1 := net.Pipe()
	rec := make(chan []byte, 1)
	go func() {
		_, _, _, msg2, err := runNoiseResponder(b1, psk, mustHex(t, v.RespEphemeral))
		if err != nil {
			t.Errorf("session 1 responder: %v", err)
			return
		}
		rec <- msg2
	}()
	l1, err := NewNoiseLink(a1, psk, DialOpts{NoiseRandom: bytes.NewReader(mustHex(t, v.InitEphemeral))})
	if err != nil {
		t.Fatalf("session 1 handshake: %v", err)
	}
	msg2 := <-rec
	l1.Close()

	// Session 2: a fresh link with a DIFFERENT ephemeral (byte 15 —
	// X25519 clamping leaves it untouched); feed it the recorded
	// message 2.
	init2 := bytes.Clone(mustHex(t, v.InitEphemeral))
	init2[15] ^= 0xFF
	a2, b2 := net.Pipe()
	go func() {
		io.CopyN(io.Discard, b2, 2+noiseHandshakeMsgLen)
		if _, err := b2.Write(msg2); err != nil {
			t.Errorf("replay msg2: %v", err)
			return
		}
		io.Copy(io.Discard, b2)
	}()

	_, err = NewNoiseLink(a2, psk, DialOpts{NoiseRandom: bytes.NewReader(init2)})
	if !errors.Is(err, ErrPSKMismatch) {
		t.Fatalf("replayed msg2: error = %v, want ErrPSKMismatch", err)
	}
}

// TestNoiseOversized: a length field of 16401 (one past the wire
// maximum) is fatal — at the handshake it fails with ErrNoiseHandshake
// (rejected before any body byte is read), and on the live transport
// the same length fails Read with ErrNoiseTransport and kills the link.
func TestNoiseOversized(t *testing.T) {
	v := loadNoiseVector(t)
	psk := vectorPSK(t, v)

	// Handshake phase: the peer answers message 1 with a header
	// promising 16401 bytes.
	a, b := net.Pipe()
	go func() {
		io.CopyN(io.Discard, b, 2+noiseHandshakeMsgLen)
		b.Write([]byte{0x40, 0x31}) // 16401 = 0x4031
		io.Copy(io.Discard, b)
	}()
	_, err := NewNoiseLink(a, psk, DialOpts{})
	if !errors.Is(err, ErrNoiseHandshake) {
		t.Fatalf("handshake with n=16401: error = %v, want ErrNoiseHandshake", err)
	}
	if errors.Is(err, ErrPSKMismatch) {
		t.Fatalf("handshake with n=16401: error = %v, must not classify as a mismatch", err)
	}

	// Transport phase: a healthy link, then the same oversized header
	// on the read path.
	a2, b2 := net.Pipe()
	go func() {
		_, _, _, _, err := runNoiseResponder(b2, psk, nil)
		if err != nil {
			t.Errorf("responder: %v", err)
			return
		}
		b2.Write([]byte{0x40, 0x31})
		io.Copy(io.Discard, b2)
	}()
	link, err := NewNoiseLink(a2, psk, DialOpts{})
	if err != nil {
		t.Fatalf("healthy link: %v", err)
	}
	defer link.Close()
	if _, err := link.Read(make([]byte, 16)); !errors.Is(err, ErrNoiseTransport) {
		t.Fatalf("transport read with n=16401: error = %v, want ErrNoiseTransport", err)
	}
	if _, err := link.Read(make([]byte, 16)); !errors.Is(err, ErrNoiseTransport) {
		t.Fatalf("read after the length failure: error = %v, want the sticky transport failure", err)
	}
}

// TestNoiseTamperTransport: one flipped ciphertext bit on the live
// transport fails decryption with ErrNoiseTransport and kills the
// link — every later Read keeps failing (the stream cannot resync).
func TestNoiseTamperTransport(t *testing.T) {
	v := loadNoiseVector(t)
	psk := vectorPSK(t, v)

	a, b := net.Pipe()
	go func() {
		tx, _, _, _, err := runNoiseResponder(b, psk, nil)
		if err != nil {
			t.Errorf("responder: %v", err)
			return
		}
		ct, err := tx.Encrypt(nil, nil, []byte("board says hi"))
		if err != nil {
			t.Errorf("encrypt: %v", err)
			return
		}
		ct[0] ^= 0x01 // flip one ciphertext bit
		wire := make([]byte, 2+len(ct))
		binary.BigEndian.PutUint16(wire, uint16(len(ct)))
		copy(wire[2:], ct)
		if _, err := b.Write(wire); err != nil {
			t.Errorf("send tampered frame: %v", err)
			return
		}
		io.Copy(io.Discard, b)
	}()

	link, err := NewNoiseLink(a, psk, DialOpts{})
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer link.Close()
	if _, err := link.Read(make([]byte, 64)); !errors.Is(err, ErrNoiseTransport) {
		t.Fatalf("tampered read: error = %v, want ErrNoiseTransport", err)
	}
	if _, err := link.Read(make([]byte, 64)); !errors.Is(err, ErrNoiseTransport) {
		t.Fatalf("read after tamper: error = %v, want the sticky transport failure", err)
	}
}

// TestDerivePSK: the HKDF helper DerivePSK uses is RFC 5869 HKDF with
// HMAC-SHA256 (test cases 1 and 3, PRK and OKM), and DerivePSK itself
// is the 32-byte expand with the frozen info and nil salt; a mis-sized
// master is rejected.
func TestDerivePSK(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}
	info := []byte{0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9}

	// RFC 5869 test case 1 (SHA-256, salt and info present).
	if prk := hkdfExtractSHA256(salt, ikm); hex.EncodeToString(prk[:]) != "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5" {
		t.Errorf("TC1 PRK = %x", prk)
	}
	okm, err := hkdfSHA256(ikm, salt, info, 42)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(okm); got != "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" {
		t.Errorf("TC1 OKM = %x", okm)
	}

	// RFC 5869 test case 3 (SHA-256, zero-length salt and info).
	if prk := hkdfExtractSHA256(nil, ikm); hex.EncodeToString(prk[:]) != "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04" {
		t.Errorf("TC3 PRK = %x", prk)
	}
	okm, err = hkdfSHA256(ikm, nil, nil, 42)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(okm); got != "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8" {
		t.Errorf("TC3 OKM = %x", okm)
	}

	// DerivePSK: 32 bytes, HKDF(master, nil salt, frozen info).
	master := bytes.Repeat([]byte{0x77}, 32)
	psk, err := DerivePSK(master)
	if err != nil {
		t.Fatalf("DerivePSK: %v", err)
	}
	if len(psk) != 32 {
		t.Fatalf("psk len = %d, want 32", len(psk))
	}
	want, err := hkdfSHA256(master, nil, []byte(NoisePSKInfo), 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(psk[:], want) {
		t.Fatalf("DerivePSK = %x, want %x", psk[:], want)
	}
	// Deterministic; a different master derives a different subkey.
	if again, _ := DerivePSK(master); again != psk {
		t.Fatal("DerivePSK is not deterministic")
	}
	if other, _ := DerivePSK(bytes.Repeat([]byte{0x78}, 32)); other == psk {
		t.Fatal("different masters derived the same PSK")
	}
	// A 31-byte master is rejected.
	if _, err := DerivePSK(master[:31]); err == nil {
		t.Fatal("31-byte master accepted")
	}
}

// TestDialTCPNoiseRedial: over a real loopback listener serving the
// mock board inside the Noise channel, Reconnect dials again — the
// provider is consulted a second time (key rotation reaches the next
// connection) and the fresh link completes the handshake and hello.
func TestDialTCPNoiseRedial(t *testing.T) {
	v := loadNoiseVector(t)
	psk := vectorPSK(t, v)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveNoiseMockBoard(t, conn, psk)
		}
	}()

	var calls atomic.Int32
	provider := func(board string) ([32]byte, error) {
		calls.Add(1)
		if board != "aabbcc" {
			t.Errorf("provider board = %q, want the dial's board", board)
		}
		return psk, nil
	}

	c, err := DialTCPNoise(ln.Addr().String(), DialOpts{}, "aabbcc", provider)
	if err != nil {
		t.Fatalf("DialTCPNoise: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("provider calls = %d, want 1", calls.Load())
	}
	h, err := c.Hello(false, "noise-redial")
	if err != nil {
		t.Fatalf("hello: %v", err)
	}
	if h.Role != "controller" {
		t.Fatalf("role = %q, want controller", h.Role)
	}

	nc, h2, err := c.Reconnect(context.Background())
	if err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	defer nc.Close()
	if calls.Load() != 2 {
		t.Fatalf("provider calls after reconnect = %d, want 2 (a redial re-consults the provider)", calls.Load())
	}
	if h2 == nil || h2.Role != "controller" {
		t.Fatalf("reconnect hello = %#v, want a controller hello on the fresh link", h2)
	}
	if _, err := nc.Op(context.Background(), "ping", nil); err != nil {
		t.Fatalf("ping on the redialed link: %v", err)
	}
}

// TestDialLinkRedialsThroughDial: DialLink builds the client through
// the caller's dial function and Reconnect re-runs the SAME function —
// each redial re-selects the route. A failing initial dial yields a
// born-dead client (never nil, redial still armed) that Reconnect can
// heal.
func TestDialLinkRedialsThroughDial(t *testing.T) {
	var dials atomic.Int32
	dial := func() (Link, error) {
		dials.Add(1)
		mb := newMockBoard(t)
		return mb.Link, nil
	}
	c := DialLink(dial, DialOpts{})
	if dials.Load() != 1 {
		t.Fatalf("dials = %d, want 1", dials.Load())
	}
	h, err := c.Hello(false, "diallink")
	if err != nil {
		t.Fatalf("hello: %v", err)
	}
	if h.Role != "controller" {
		t.Fatalf("role = %q, want controller", h.Role)
	}

	nc, h2, err := c.Reconnect(context.Background())
	if err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	defer nc.Close()
	if dials.Load() != 2 {
		t.Fatalf("dials after reconnect = %d, want 2 (the redial goes through the same dial function)", dials.Load())
	}
	if h2 == nil || h2.Role != "controller" {
		t.Fatalf("reconnect hello = %#v, want a controller hello on the second link", h2)
	}
	if _, err := nc.Op(context.Background(), "ping", nil); err != nil {
		t.Fatalf("ping on the redialed link: %v", err)
	}

	// Failure semantics: an initial dial error surfaces as a
	// born-dead client — not a panic, not nil — whose redial route
	// still heals through the same function.
	fail := true
	flaky := func() (Link, error) {
		if fail {
			return nil, errors.New("route unavailable: no link for this board")
		}
		mb := newMockBoard(t)
		return mb.Link, nil
	}
	dc := DialLink(flaky, DialOpts{})
	if dc == nil {
		t.Fatal("DialLink returned nil on a failed dial")
	}
	if !dc.Dead() {
		t.Fatal("failed initial dial must leave the client dead")
	}
	if reason := dc.DeadReason(); !strings.Contains(reason, "route unavailable") {
		t.Fatalf("dead reason = %q, want it to carry the dial error", reason)
	}
	fail = false
	hc, h3, err := dc.Reconnect(context.Background())
	if err != nil {
		t.Fatalf("Reconnect after a failed initial dial: %v", err)
	}
	defer hc.Close()
	if h3 == nil || h3.Role != "controller" {
		t.Fatalf("healed hello = %#v, want a controller hello", h3)
	}
}

// TestNoiseNoSecretLeak: the wrong-PSK failure surface carries status
// words only — neither the returned error nor the DialOpts log output
// contains the PSK's or the master's hex.
func TestNoiseNoSecretLeak(t *testing.T) {
	v := loadNoiseVector(t)
	master := mustHex(t, v.InitPSKs[0]) // the secret material the daemon holds
	psk, err := DerivePSK(master)
	if err != nil {
		t.Fatal(err)
	}
	otherMaster := mustHex(t, v.InitEphemeral) // the board's side holds a different subkey
	boardPSK, err := DerivePSK(otherMaster)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	acceptOneNoiseResponder(t, ln, boardPSK)

	logs := &logCollector{}
	_, err = DialTCPNoise(ln.Addr().String(), DialOpts{Log: logs.logf}, "aabbcc", func(string) ([32]byte, error) {
		return psk, nil
	})
	if !errors.Is(err, ErrPSKMismatch) {
		t.Fatalf("error = %v, want ErrPSKMismatch", err)
	}
	for name, secret := range map[string]string{
		"psk":    hex.EncodeToString(psk[:]),
		"master": hex.EncodeToString(master),
	} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("%s hex leaked into the returned error: %v", name, err)
		}
		if logs.has(secret) {
			t.Fatalf("%s hex leaked into the dial log output:\n%v", name, logs.lines)
		}
	}
}
