package replclient

// The Noise NNpsk2 channel — the TCP transport's security layer. The
// daemon is always the initiator: DialTCPNoise dials, fetches the
// board's PSK from the provider, and runs the
// Noise_NNpsk2_25519_AESGCM_SHA256 handshake (empty payloads,
// prologue NoisePrologueFor(PSKID(psk)) — the 18-byte per-key
// prologue) over the fresh connection; the frame stream then rides
// inside AEAD-encrypted [u16 BE n][n bytes] frames. The wire shape
// mirrors the frozen firmware responder: message 1 is exactly 48 wire
// bytes (32-byte ephemeral + 16-byte tag over the empty payload),
// transport frames carry 16 <= n <= 16400 (a NoiseChunkPlainMax
// plaintext chunk plus tag), and any other length is fatal for the
// connection.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	noise "github.com/flynn/noise"
)

const (
	// NoiseProtocolName is the Noise protocol of the secure TCP
	// channel (NNpsk2: the PSK rides the second handshake message).
	NoiseProtocolName = "Noise_NNpsk2_25519_AESGCM_SHA256"
	// NoisePrologue is the channel prologue's 14-byte prefix — the
	// versioned domain separator. The full 18-byte prologue both sides
	// mix in before any handshake byte is NoisePrologueFor(psk_id) —
	// the prefix plus the 4-byte key fingerprint — so a peer keyed for
	// anything else fails the handshake, never interoperates silently.
	NoisePrologue = "xuansi-noise/1"
	// NoisePSKInfo is the HKDF info string that derives a board's PSK
	// from the 32-byte master secret (DerivePSK).
	NoisePSKInfo = "xuansi/noise/tcp/v1"
	// NoiseChunkPlainMax is the largest plaintext chunk one transport
	// frame carries — the fw responder's own chunk size, so both
	// endpoints see the same frame budget; the ciphertext adds the
	// 16-byte tag, so the wire maximum n is 16400.
	NoiseChunkPlainMax = 16384
)

// Noise channel errors. A returned ErrPSKMismatch, ErrPeerClosed or
// ErrHandshakeSend always ALSO wraps ErrNoiseHandshake, so errors.Is(err,
// ErrNoiseHandshake) stays the "any handshake failure" check;
// ErrHandshakeTimeout carries ErrNoiseHandshake by construction, for
// the same rule.
var (
	// ErrNoiseHandshake is the outer class of every handshake failure:
	// bad framing, invalid length, short read, EOF, timeout, a
	// mismatched PSK, or the peer closing mid-handshake.
	ErrNoiseHandshake = errors.New("replclient: noise handshake failed")
	// ErrPSKMismatch is the second-message AEAD verification failure —
	// one of the two places a wrong PSK (or a replayed/forged second
	// message, which carries no proof of which) can surface; the other
	// is ErrPeerClosed's no-slot shape.
	ErrPSKMismatch = errors.New("replclient: psk mismatch")
	// ErrPeerClosed is the peer closing the connection after message
	// 1, before any message-2 byte — the no-slot shape: a responder
	// whose slots all fail message 1's prologue check answers nothing
	// and closes (the multi-slot board contract). Also wraps
	// ErrNoiseHandshake.
	ErrPeerClosed = errors.New("replclient: peer closed during handshake")
	// ErrHandshakeSend is message 1 never leaving the initiator — the
	// write of the handshake's first frame failed, so the peer closed
	// before (or while) the bytes arrived and nothing it did testifies
	// about its slots: a full connection table refusing an extra dial
	// looks exactly like this, and so does a board that just rebooted.
	// It wraps ErrNoiseHandshake and deliberately NOT ErrPeerClosed (a
	// no-slot board reads the whole 48 bytes before closing, so its
	// close surfaces as a WRITE success followed by the message-2 read
	// failure — the two shapes are the classification's inputs) and
	// never ErrPSKMismatch.
	ErrHandshakeSend = errors.New("replclient: handshake message 1 could not be sent")
	// ErrHandshakeTimeout is the bounded message-2 wait expiring: the
	// peer stayed silent for the whole DialOpts.HandshakeTimeout
	// (alive-but-silent — its kernel answers keepalive, so only the
	// deadline ends that wait). It wraps ErrNoiseHandshake (the
	// any-handshake-failure check keeps matching) and is no key verdict
	// — neither ErrPSKMismatch nor ErrPeerClosed: silence testifies
	// neither about the board's slots nor about its channel, and the
	// dial's routing face must not read a legacy board into it.
	ErrHandshakeTimeout = fmt.Errorf("replclient: noise handshake timed out: %w", ErrNoiseHandshake)
	// ErrNoiseTransport is a failure of the established channel: a
	// decrypt failure or broken framing. It kills the link — every
	// later Read returns an error (Noise has no resync; the recovery
	// is a fresh connection).
	ErrNoiseTransport = errors.New("replclient: noise transport failed")
)

// Wire shape shared by both endpoints (frozen with the fw responder).
const (
	noiseTagLen          = 16
	noiseHandshakeMsgLen = 48 // 32-byte ephemeral + tag over the empty payload
	noiseFrameMin        = noiseTagLen
	noiseFrameMax        = NoiseChunkPlainMax + noiseTagLen
)

// PSKProvider returns the derived per-board PSK. board is the board's
// mac6 identity (pairwise derivation is the reserved forward path);
// replclient does not import creds — the daemon wires the provider in.
type PSKProvider func(board string) ([32]byte, error)

// DerivePSK derives a board's Noise PSK from the 32-byte master
// secret: HKDF-SHA256(ikm=master, salt=nil, info=NoisePSKInfo, 32).
// The master never travels and never enters the handshake; only the
// derived subkey does. Stdlib-only HKDF (hkdfSHA256) — importing
// golang.org/x/crypto/hkdf here would promote x/crypto to a direct
// dependency against the dependency policy.
func DerivePSK(master []byte) ([32]byte, error) {
	if len(master) != 32 {
		return [32]byte{}, fmt.Errorf("replclient: DerivePSK: master must be 32 bytes, got %d", len(master))
	}
	okm, err := hkdfSHA256(master, nil, []byte(NoisePSKInfo), 32)
	if err != nil {
		return [32]byte{}, fmt.Errorf("replclient: DerivePSK: %w", err) // unreachable at n=32
	}
	defer clear(okm)
	var psk [32]byte
	copy(psk[:], okm)
	return psk, nil
}

// PSKID is the 4-byte fingerprint the prologue carries:
// SHA-256(psk)[0:4]. It lets the responder pick its slot before
// writing anything back; it is not key material — a 32-bit slice of a
// hash of a 256-bit key can neither be reversed nor used to pass the
// handshake.
func PSKID(psk [32]byte) [4]byte {
	sum := sha256.Sum256(psk[:])
	var id [4]byte
	copy(id[:], sum[:4])
	return id
}

// NoisePrologueFor builds the 18-byte prologue for one key: the
// "xuansi-noise/1" prefix followed by the key's 4-byte psk_id. The id
// never travels in any message — only here, mixed into the handshake
// before the first byte (it rides the AEAD associated data), which is
// how the responder's slot table rejects a foreign key before
// message 2 exists.
func NoisePrologueFor(id [4]byte) []byte {
	p := make([]byte, len(NoisePrologue)+len(id))
	copy(p, NoisePrologue)
	copy(p[len(NoisePrologue):], id[:])
	return p
}

// hkdfSHA256 is RFC 5869 HKDF with HMAC-SHA256: extract-then-expand to
// n bytes (n <= 255*HashLen). This is the ONE HKDF code path — DerivePSK
// and the RFC 5869 test vectors run through the same helper.
func hkdfSHA256(ikm, salt, info []byte, n int) ([]byte, error) {
	if n < 0 || n > 255*sha256.Size {
		return nil, fmt.Errorf("hkdf: output length %d out of range", n)
	}
	return hkdfExpandSHA256(hkdfExtractSHA256(salt, ikm), info, n), nil
}

// hkdfExtractSHA256 is RFC 5869 §2.2: PRK = HMAC-SHA256(salt, IKM); a
// nil/empty salt is the HashLen zero string.
func hkdfExtractSHA256(salt, ikm []byte) (prk [sha256.Size]byte) {
	if len(salt) == 0 {
		salt = hkdfZeroSalt[:]
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	copy(prk[:], mac.Sum(nil))
	return prk
}

// hkdfZeroSalt backs the nil-salt case without a per-call allocation.
var hkdfZeroSalt [sha256.Size]byte

// hkdfExpandSHA256 is RFC 5869 §2.3: T(i) = HMAC(PRK, T(i-1) | info |
// i), OKM = the first n bytes of the T chain.
func hkdfExpandSHA256(prk [sha256.Size]byte, info []byte, n int) []byte {
	out := make([]byte, 0, n)
	var t []byte
	for i := byte(1); len(out) < n; i++ {
		mac := hmac.New(sha256.New, prk[:])
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{i})
		t = mac.Sum(t[:0])
		out = append(out, t...)
	}
	return out[:n]
}

// NewNoiseLink runs the initiator side of the Noise NNpsk2 handshake
// over an established connection and returns the secured Link (Kind
// "tcp"). Both handshake payloads are empty (frozen with the
// responder): message 1 goes out as [u16 BE 48][48 bytes], message 2
// must come back in exactly that shape, and its AEAD verification is
// where a wrong PSK fails. The prologue is the 18-byte per-key one
// (NoisePrologueFor(PSKID(psk))): a responder holding no slot for
// this key closes right after message 1 — that close classifies under
// ErrPeerClosed. DialOpts.NoiseRandom (nil = crypto/rand) sources the
// ephemeral key. The connection is closed on any failure; every
// failure classifies under ErrNoiseHandshake (a second-message AEAD
// failure additionally under ErrPSKMismatch, a close-after-message-1
// additionally under ErrPeerClosed, a DialOpts.HandshakeTimeout expiry
// additionally under ErrHandshakeTimeout — the expiry under neither of
// the first two: a timeout is not a key verdict). The link
// retains no PSK: the handshake state (the library's only copy) is
// dropped here, and the two transport cipher states hold only the
// derived traffic keys. A silent board is bounded by
// DialOpts.HandshakeTimeout when armed; otherwise only the dialer's
// keepalive verdict bounds a VANISHED one (an alive-but-silent peer's
// kernel answers keepalive, so nothing ends the wait). A message-1
// write failure classifies under ErrHandshakeSend — the send shape —
// which is neither of the two verdict shapes (the peer never read the
// bytes, so its slots were never consulted).
func NewNoiseLink(conn net.Conn, psk [32]byte, o DialOpts) (Link, error) {
	start := time.Now()
	l, err := newNoiseLink(conn, psk, o)
	if err != nil {
		o.logf("noise: handshake failed: %v", err)
		return nil, err
	}
	o.logf("noise: handshake ok (initiator, %dms)", time.Since(start).Milliseconds())
	return l, nil
}

// isPeerClosedErr reports whether a failed handshake read means the
// peer hung up instead of answering: a clean EOF (a FIN with nothing
// behind it), io.ReadFull's truncated-stream ErrUnexpectedEOF, or a
// hard reset. On the message-2 HEADER read this is the board shape —
// no slot authenticated message 1, so the board closed without a byte
// of message 2 (a board that had matched a slot would at least start
// writing it).
func isPeerClosedErr(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || isConnReset(err)
}

// wsaeconnreset is the real Winsock connection-reset errno. Go's
// syscall.ECONNRESET on Windows is an invented APPLICATION_ERROR
// constant that real socket errors never match — the same trap as
// EADDRINUSE on that platform — so the reset check carries both
// spellings and stays portable across the build matrix.
const wsaeconnreset = syscall.Errno(10054)

// isConnReset reports whether err is a TCP reset: the peer hung up
// hard rather than FIN. ECONNRESET covers unix; Windows surfaces
// resets as WSAECONNRESET.
func isConnReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, wsaeconnreset)
}

// isHandshakeTimeoutErr reports whether a handshake read ended by
// deadline: the read-deadline expiry (os.ErrDeadlineExceeded — the
// only shape a conn we armed can produce) or any net error that calls
// itself a timeout. A timeout is never a close and never a key
// verdict — only the deadline says the peer stayed silent.
func isHandshakeTimeoutErr(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// handshakeTimeoutErr names the expiry — a timeout, how long was
// waited — status words only: no key material, no psk_id. It wraps
// ErrHandshakeTimeout, which carries ErrNoiseHandshake with it: the
// expiry is identifiable as a timeout AND stays an any-handshake-
// failure — the caller must not read a key verdict into either.
func handshakeTimeoutErr(d time.Duration) error {
	return fmt.Errorf("%w: waiting for message 2 after %s", ErrHandshakeTimeout, d)
}

// newNoiseLink is NewNoiseLink's body: every error path closes the
// connection so a failed handshake cannot leak it.
func newNoiseLink(conn net.Conn, psk [32]byte, o DialOpts) (*noiseLink, error) {
	// Zero the PSK copy on both exit paths; the library's own copy
	// lives only in the handshake state, which goes out of scope here.
	defer clear(psk[:])

	rnd := io.Reader(o.NoiseRandom)
	if rnd == nil {
		rnd = rand.Reader
	}
	// The prologue carries this key's 4-byte psk_id after the protocol
	// prefix: the responder picks the slot whose id matches before it
	// writes anything back, so a board holding none of this host's
	// keys closes right after message 1 instead of answering.
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:           noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256),
		Pattern:               noise.HandshakeNN, // v1.1.0 has no NNpsk2 constant
		Initiator:             true,
		Prologue:              NoisePrologueFor(PSKID(psk)),
		PresharedKey:          psk[:],
		PresharedKeyPlacement: 2, // the psk token rides the second message -> Noise_NNpsk2
		Random:                rnd,
	})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: init: %v", ErrNoiseHandshake, err)
	}

	// A positive HandshakeTimeout arms the read deadline for the whole
	// message-2 wait (both reads below), starting before message 1 is
	// written; a successful handshake clears it so transport reads run
	// unbounded exactly as before. Without it a silent-but-alive peer
	// blocks forever — its kernel answers the dialer's keepalive
	// probes, so only a deadline ends the wait.
	if o.HandshakeTimeout > 0 {
		if derr := conn.SetReadDeadline(time.Now().Add(o.HandshakeTimeout)); derr != nil {
			conn.Close()
			return nil, fmt.Errorf("%w: set handshake deadline: %v", ErrNoiseHandshake, derr)
		}
	}

	// Message 1: the ephemeral and the empty-payload ciphertext —
	// exactly 48 bytes, framed [u16 BE 48]; the responder accepts only
	// this shape.
	m1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: write message 1: %v", ErrNoiseHandshake, err)
	}
	if len(m1) != noiseHandshakeMsgLen {
		conn.Close()
		return nil, fmt.Errorf("%w: message 1 is %d bytes, want %d", ErrNoiseHandshake, len(m1), noiseHandshakeMsgLen)
	}
	wire := make([]byte, 2+len(m1))
	binary.BigEndian.PutUint16(wire, uint16(len(m1)))
	copy(wire[2:], m1)
	if _, err := conn.Write(wire); err != nil {
		conn.Close()
		// Message 1 never left: the peer closed before (or while) the
		// bytes arrived — no slot was consulted, so nothing here
		// testifies about keys. Deliberately NOT wrapped ErrPeerClosed:
		// the no-slot board reads all 48 bytes before closing, so its
		// close surfaces on the message-2 read, and the send/close
		// distinction is the dial face's classification input.
		return nil, fmt.Errorf("%w: %w: write message 1: %v", ErrNoiseHandshake, ErrHandshakeSend, err)
	}

	// Message 2: same frozen shape. The length is validated BEFORE the
	// body is read — an oversized n never allocates or reads.
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		conn.Close()
		if o.HandshakeTimeout > 0 && isHandshakeTimeoutErr(err) {
			return nil, handshakeTimeoutErr(o.HandshakeTimeout)
		}
		// The header never arrived: EOF, a truncated header, or a
		// reset — the peer closed instead of answering. That is the
		// no-slot board shape, distinct from a timeout (the peer
		// acted; it did not stall) and from anything the AEAD check
		// could say.
		if isPeerClosedErr(err) {
			return nil, fmt.Errorf("%w: %w: %w", ErrNoiseHandshake, ErrPeerClosed, err)
		}
		return nil, fmt.Errorf("%w: read message 2: %w", ErrNoiseHandshake, err)
	}
	if m2len := int(binary.BigEndian.Uint16(hdr[:])); m2len != noiseHandshakeMsgLen {
		conn.Close()
		return nil, fmt.Errorf("%w: message 2 length %d, want %d", ErrNoiseHandshake, m2len, noiseHandshakeMsgLen)
	}
	m2 := make([]byte, noiseHandshakeMsgLen)
	if _, err := io.ReadFull(conn, m2); err != nil {
		conn.Close()
		if o.HandshakeTimeout > 0 && isHandshakeTimeoutErr(err) {
			return nil, handshakeTimeoutErr(o.HandshakeTimeout)
		}
		// A complete header followed by a truncated body stays a plain
		// handshake failure — this peer had selected a slot and
		// STARTED writing message 2; not the no-slot shape.
		return nil, fmt.Errorf("%w: read message 2: %w", ErrNoiseHandshake, err)
	}

	// The final ReadMessage hands back the transport cipher states
	// (first = initiator-to-responder, second = the reply direction).
	_, tx, rx, err := hs.ReadMessage(nil, m2)
	if err != nil {
		conn.Close()
		if errors.Is(err, noise.ErrShortMessage) {
			return nil, fmt.Errorf("%w: %v", ErrNoiseHandshake, err)
		}
		// At exactly 48 bytes the only possible failure is the AEAD
		// verification of message 2: a wrong PSK, or a replayed/forged
		// message indistinguishable from one. The error text stays
		// status-only — no key material ever appears in it.
		return nil, fmt.Errorf("%w: %w: %v", ErrNoiseHandshake, ErrPSKMismatch, err)
	}
	// The handshake consumed the deadline's window: clear it so the
	// transport stream reads unbounded (a slow reply is data, not a
	// handshake stall). Best-effort — a TCP conn cannot fail this in
	// practice, and every failure path above closed the conn whole.
	if o.HandshakeTimeout > 0 {
		conn.SetReadDeadline(time.Time{})
	}
	return &noiseLink{conn: conn, tx: tx, rx: rx}, nil
}

// noiseLink is the Noise NNpsk2 endpoint of the Link contract. Read
// and Write are each single-goroutine (the router's read loop and the
// client's serialized op writes) and share no mutable state: net.Conn
// is safe for concurrent use, tx belongs to Write, everything else
// belongs to Read — so no lock guards anything.
type noiseLink struct {
	conn net.Conn
	tx   *noise.CipherState // initiator -> responder (one Encrypt per written chunk)
	rx   *noise.CipherState // responder -> initiator (one Decrypt per received frame)

	// Read-path state (router goroutine only).
	rxBuf  []byte // decrypted, not yet delivered bytes
	rxPart []byte // scratch for the frame being received (reused)
	dead   bool   // set by the first transport failure; sticky
	rerr   error  // the failure that marked the link dead
}

func (l *noiseLink) Kind() string { return "tcp" }

// Read delivers decrypted bytes. An empty transport message (an empty
// plaintext plus tag) delivers nothing and is skipped — the same
// tolerance the frame layer gives len==0 frames. After a transport
// failure the link is dead: every Read returns the recorded error.
func (l *noiseLink) Read(p []byte) (int, error) {
	if l.dead {
		return 0, l.rerr
	}
	if len(p) == 0 {
		return 0, nil
	}
	for len(l.rxBuf) == 0 {
		var hdr [2]byte
		if _, err := io.ReadFull(l.conn, hdr[:]); err != nil {
			return 0, l.fail(fmt.Errorf("%w: read header: %w", ErrNoiseTransport, err))
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n < noiseFrameMin || n > noiseFrameMax {
			return 0, l.fail(fmt.Errorf("%w: frame length %d outside [%d, %d]", ErrNoiseTransport, n, noiseFrameMin, noiseFrameMax))
		}
		if cap(l.rxPart) < n {
			l.rxPart = make([]byte, n) // grows once to the 16400 wire maximum, then is reused
		}
		ct := l.rxPart[:n]
		if _, err := io.ReadFull(l.conn, ct); err != nil {
			return 0, l.fail(fmt.Errorf("%w: read frame: %w", ErrNoiseTransport, err))
		}
		pt, err := l.rx.Decrypt(nil, nil, ct)
		if err != nil {
			// flynn's ErrMaxNonce (2^64-2 messages) is unreachable at
			// this framing; it arrives wrapped, never swallowed.
			return 0, l.fail(fmt.Errorf("%w: decrypt: %w", ErrNoiseTransport, err))
		}
		l.rxBuf = pt
	}
	n := copy(p, l.rxBuf)
	l.rxBuf = l.rxBuf[n:]
	return n, nil
}

// Write AEAD-seals p as one or more transport frames, chunking
// plaintext at NoiseChunkPlainMax. It returns the plaintext bytes
// accepted; a mid-stream failure keeps the count honest (the
// io.Writer contract).
func (l *noiseLink) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > NoiseChunkPlainMax {
			chunk = chunk[:NoiseChunkPlainMax]
		}
		ct, err := l.tx.Encrypt(nil, nil, chunk)
		if err != nil {
			return total, fmt.Errorf("%w: encrypt: %w", ErrNoiseTransport, err)
		}
		wire := make([]byte, 2+len(ct))
		binary.BigEndian.PutUint16(wire, uint16(len(ct)))
		copy(wire[2:], ct)
		if _, err := l.conn.Write(wire); err != nil {
			return total, fmt.Errorf("%w: write frame: %w", ErrNoiseTransport, err)
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (l *noiseLink) Close() error { return l.conn.Close() }

// fail marks the link dead — the stream's nonces and framing are
// unrecoverable — and returns the wrapped error; every later Read
// returns it unchanged.
func (l *noiseLink) fail(err error) error {
	l.dead = true
	l.rerr = err
	return err
}

// DialTCPNoiseLink connects to the board's TCP endpoint and secures it
// in one step with a caller-held PSK (DialTCPNoise fetches it from the
// provider instead). The TCP leg is the plain DialTCP dialer — same
// connect timeout, same keepalive verdict for a VANISHED board (~6s,
// including during the handshake read) — with the initiator handshake
// run over the fresh connection, its message-2 wait bounded by
// o.HandshakeTimeout when armed (a silent-but-alive peer's kernel
// answers keepalive; only the deadline ends that wait).
func DialTCPNoiseLink(addr string, o DialOpts, psk [32]byte) (Link, error) {
	conn, err := noiseDialConn(addr, o)
	if err != nil {
		return nil, err
	}
	return NewNoiseLink(conn, psk, o)
}

// noiseDialConn dials through dialTCPLink — the frozen dialer (timeout
// + keepalive) stays in one place — and unwraps the raw connection for
// the handshake to run over.
func noiseDialConn(addr string, o DialOpts) (net.Conn, error) {
	l, err := dialTCPLink(addr, o)
	if err != nil {
		return nil, err
	}
	tl, ok := l.(*tcpLink)
	if !ok {
		l.Close() // unreachable: dialTCPLink's only success shape
		return nil, fmt.Errorf("%w: dial returned %T", ErrNoiseHandshake, l)
	}
	return tl.conn, nil
}

// DialTCPNoise is DialTCP secured with the Noise NNpsk2 channel: the
// same frame stream, encrypted end to end. The PSK is fetched from the
// provider on EVERY dial — the initial one and every redial — so key
// rotation reaches the next connection without rebuilding the client.
// board is the board's mac6, handed to the provider for the pairwise
// derivation (the reserved forward path). Handshake failures return
// the typed error directly (ErrPSKMismatch et al.).
func DialTCPNoise(addr string, o DialOpts, board string, psk PSKProvider) (*Client, error) {
	link, err := dialTCPNoiseLink(addr, o, board, psk)
	if err != nil {
		return nil, err
	}
	c := NewClient(link)
	c.redial = redialRoute{opts: o, dial: func(o DialOpts) (Link, error) {
		return dialTCPNoiseLink(addr, o, board, psk)
	}}
	return c, nil
}

// dialTCPNoiseLink dials, consults the provider, and handshakes. The
// provider sees every (re)dial; the fetched key is zeroed once the
// handshake has consumed it (the link retains only the derived
// transport states).
func dialTCPNoiseLink(addr string, o DialOpts, board string, psk PSKProvider) (Link, error) {
	conn, err := noiseDialConn(addr, o)
	if err != nil {
		return nil, err
	}
	key, err := psk(board)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("replclient: psk provider: %w", err)
	}
	defer clear(key[:])
	return NewNoiseLink(conn, key, o)
}

// DialLink builds a Client through a caller-owned dial function: the
// function runs once here, and Reconnect re-runs the SAME function on
// every redial — the route-selection seam for the routing layer (each
// redial re-selects the route instead of replaying a fixed one). The
// dial opts carry into every redial verbatim.
//
// A failing initial dial does not panic or return nil: the client
// comes back already dead, the dial error as its dead reason, with the
// redial route still armed — Reconnect retries through the same
// function. Callers that need the typed dial error directly should
// dial themselves first (DialTCPNoise does exactly that).
func DialLink(dial func() (Link, error), o DialOpts) *Client {
	route := redialRoute{opts: o, dial: func(DialOpts) (Link, error) { return dial() }}
	link, err := dial()
	if err != nil {
		c := NewClient(failedLink{err: err})
		c.markDead("dial failed: " + err.Error())
		c.redial = route
		return c
	}
	c := NewClient(link)
	c.redial = route
	return c
}

// failedLink is the placeholder endpoint of a client whose initial
// dial failed: every operation fails with the dial error (the router
// reaches the same verdict through Read), and the armed redial route
// is the way out.
type failedLink struct {
	err error
}

func (l failedLink) Read(p []byte) (int, error)  { return 0, l.err }
func (l failedLink) Write(p []byte) (int, error) { return 0, l.err }
func (l failedLink) Close() error                { return nil }
func (l failedLink) Kind() string                { return "dial" }
