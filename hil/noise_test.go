package main

// noise_test.go — host-side tests for the noise scenario's pure
// helpers: pskfile reading (the vault's format, fake material only —
// never a real key), the frame encodings the raw single-threaded legs
// speak, the verdict/JSON shaping, and the parsers the legs read board
// evidence with. Zero board contact: temp files, byte slices and
// net.Pipe only.

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	msgpack "github.com/vmihailenco/msgpack/v5"

	"xuansi/internal/replclient"
)

// fakeMaster is the unit tests' own fake key material — never a real
// one (the same literal the wrong-psk leg dials with).
var fakeMaster = bytes.Repeat([]byte{0x42}, 32)

func mustPayload(t *testing.T, op string, id int64, args map[string]any) []byte {
	t.Helper()
	p, err := requestPayload(op, id, args)
	if err != nil {
		t.Fatalf("requestPayload(%q): %v", op, err)
	}
	return p
}

func TestReadPSKMasterAcceptsVaultFormat(t *testing.T) {
	cases := []struct {
		name, body string
	}{
		{"lowercase hex plus newline", strings.Repeat("42", 32) + "\n"},
		{"uppercase hex", strings.ToUpper(strings.Repeat("42", 32))},
		{"surrounding whitespace and CRLF", "  " + strings.Repeat("42", 32) + "\r\n"},
		{"no trailing newline", strings.Repeat("42", 32)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "psk.hex")
			if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			master, err := readPSKMaster(p)
			if err != nil {
				t.Fatalf("readPSKMaster: %v", err)
			}
			if !bytes.Equal(master[:], fakeMaster) {
				t.Fatalf("master = %x, want the 32x0x42 fake", master)
			}
			// the same derivation the scenario runs
			psk, err := replclient.DerivePSK(master[:])
			if err != nil {
				t.Fatalf("DerivePSK: %v", err)
			}
			want, _ := replclient.DerivePSK(fakeMaster)
			if psk != want {
				t.Fatal("the read master derives a different PSK than the raw bytes")
			}
		})
	}
}

func TestReadPSKMasterRejectsBadFiles(t *testing.T) {
	cases := []struct {
		name, body string
	}{
		{"one hex short", strings.Repeat("42", 31)},
		{"one hex long", strings.Repeat("42", 33)},
		{"non-hex", strings.Repeat("zz", 32)},
		{"empty", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "psk.hex")
			if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := readPSKMaster(p); err == nil {
				t.Fatalf("readPSKMaster accepted %q", tc.body)
			} else if !strings.Contains(err.Error(), p) {
				t.Fatalf("the error names the path: %v", err)
			}
		})
	}
	t.Run("absent file", func(t *testing.T) {
		if _, err := readPSKMaster(filepath.Join(t.TempDir(), "gone.hex")); err == nil {
			t.Fatal("readPSKMaster accepted an absent file")
		}
	})
	// The redaction rule: an error never echoes the file's CONTENT.
	t.Run("error carries no material", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "psk.hex")
		body := strings.Repeat("ab", 32) // well-formed hex, but not ours
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readPSKMaster(p); err != nil {
			t.Fatalf("a well-formed file must read, not error: %v", err)
		}
		bad := filepath.Join(t.TempDir(), "bad.hex")
		if err := os.WriteFile(bad, []byte("not-hex-material"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := readPSKMaster(bad)
		if err == nil || strings.Contains(err.Error(), "not-hex-material") {
			t.Fatalf("the error must not echo the file content: %v", err)
		}
	})
}

func TestCtrlFrame(t *testing.T) {
	payload := []byte("hello-msgpack-body")
	f, err := ctrlFrame(payload)
	if err != nil {
		t.Fatalf("ctrlFrame: %v", err)
	}
	if len(f) != 5+len(payload) {
		t.Fatalf("frame length = %d, want %d", len(f), 5+len(payload))
	}
	if got := binary.BigEndian.Uint32(f[:4]); got != uint32(1+len(payload)) {
		t.Fatalf("length prefix = %d, want %d (type byte counts)", got, 1+len(payload))
	}
	if f[4] != 0x01 {
		t.Fatalf("type byte = %#x, want 0x01 (ctrl)", f[4])
	}
	if !bytes.Equal(f[5:], payload) {
		t.Fatal("the payload rides verbatim after the header")
	}
	// the refusal: a payload the board's frame layer would treat as fatal
	if _, err := ctrlFrame(bytes.Repeat([]byte{1}, 65536)); err == nil {
		t.Fatal("ctrlFrame accepted a 65536-byte payload (over the 65535 limit)")
	}
}

func TestRequestPayloadShape(t *testing.T) {
	// round-trip: the same request map replclient would send, decoded
	// through the legs' own normalized decoder
	p := mustPayload(t, "hello", 1, map[string]any{"client": "noise-hil-plain"})
	m, err := decodeBoardMsg(p)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m["op"] != "hello" || m["id"] != int64(1) {
		t.Fatalf("decoded = %#v", m)
	}
	args, ok := m["args"].(map[string]any)
	if !ok || args["client"] != "noise-hil-plain" {
		t.Fatalf("args = %#v", m["args"])
	}

	// nil args: the args key is absent (replclient's own contract)
	p2 := mustPayload(t, "ping", 7, nil)
	m2, err := decodeBoardMsg(p2)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if _, has := m2["args"]; has {
		t.Fatalf("args key present for nil args: %#v", m2)
	}
	if m2["op"] != "ping" || m2["id"] != int64(7) {
		t.Fatalf("decoded = %#v", m2)
	}

	// the replay recorder's op: the 27-byte ping request seals to a
	// 32-byte ctrl frame — a 48-byte ciphertext, message-1-shaped, so
	// the replayed bytes walk the responder's slot-AEAD path (the size
	// is pinned here; a codec change that shifts it fails this test).
	p3 := mustPayload(t, "ping", 1, map[string]any{"pad": "012"})
	if len(p3) != 27 {
		t.Fatalf("ping payload = %d bytes, want 27 (the msg1-shaped replay pin)", len(p3))
	}
	f3, err := ctrlFrame(p3)
	if err != nil {
		t.Fatalf("ctrlFrame: %v", err)
	}
	if len(f3) != 32 {
		t.Fatalf("ping ctrl frame = %d bytes, want 32 (48-byte ciphertext with the tag)", len(f3))
	}

	// negative ids are refused up front
	if _, err := requestPayload("ping", -1, nil); err == nil {
		t.Fatal("requestPayload accepted a negative id")
	}
}

func TestUplinkFrame(t *testing.T) {
	payload := []byte("0123456789abcdef")
	f := uplinkFrame(0x01020304, payload)
	if len(f) != 10+len(payload) {
		t.Fatalf("frame length = %d, want %d", len(f), 10+len(payload))
	}
	if got := binary.BigEndian.Uint32(f[0:4]); got != uint32(6+len(payload)) {
		t.Fatalf("length prefix = %d, want %d (type byte + 6-byte sub-header)", got, 6+len(payload))
	}
	if f[4] != 0x02 {
		t.Fatalf("type byte = %#x, want 0x02 (data)", f[4])
	}
	if f[5] != 253 {
		t.Fatalf("channel = %d, want 253 (the uplink cargo channel)", f[5])
	}
	if got := binary.BigEndian.Uint32(f[6:10]); got != 0x01020304 {
		t.Fatalf("sequence = %#x, want 0x01020304 (big-endian)", got)
	}
	if !bytes.Equal(f[10:], payload) {
		t.Fatal("the payload rides verbatim after the sub-header")
	}
}

// oneByteReader delivers one byte per Read — nextFrame must reassemble
// frames split across arbitrary read granularities.
type oneByteReader struct{ r io.Reader }

func (o oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

func TestNextFrame(t *testing.T) {
	one, _ := ctrlFrame([]byte("first"))
	two, _ := ctrlFrame([]byte("second-"))
	stream := append(append([]byte{}, one...), two...)

	t.Run("whole stream", func(t *testing.T) {
		typ, body, err := nextFrame(bytes.NewReader(stream))
		if err != nil || typ != 0x01 || string(body) != "first" {
			t.Fatalf("frame1 = (%#x, %q, %v)", typ, body, err)
		}
		typ, body, err = nextFrame(bytes.NewReader(stream[len(one):]))
		if err != nil || typ != 0x01 || string(body) != "second-" {
			t.Fatalf("frame2 = (%#x, %q, %v)", typ, body, err)
		}
	})
	t.Run("byte-at-a-time reads", func(t *testing.T) {
		r := oneByteReader{bytes.NewReader(stream)}
		typ, body, err := nextFrame(r)
		if err != nil || typ != 0x01 || string(body) != "first" {
			t.Fatalf("frame1 = (%#x, %q, %v)", typ, body, err)
		}
		typ, body, err = nextFrame(r)
		if err != nil || typ != 0x01 || string(body) != "second-" {
			t.Fatalf("frame2 = (%#x, %q, %v)", typ, body, err)
		}
	})
	t.Run("bad length is a protocol error", func(t *testing.T) {
		bad := make([]byte, 4)
		binary.BigEndian.PutUint32(bad, 65537)
		if _, _, err := nextFrame(bytes.NewReader(bad)); err == nil {
			t.Fatal("a length over 65536 must be refused")
		}
		binary.BigEndian.PutUint32(bad, 0)
		if _, _, err := nextFrame(bytes.NewReader(bad)); err == nil {
			t.Fatal("a zero length must be refused")
		}
	})
	t.Run("truncated body", func(t *testing.T) {
		whole, _ := ctrlFrame([]byte("0123456789"))
		if _, _, err := nextFrame(bytes.NewReader(whole[:8])); err == nil {
			t.Fatal("a truncated body must error, not succeed partially")
		}
	})
}

func TestParseLATLine(t *testing.T) {
	good, ok := parseLATLine("LAT: n=2000 med=123us p99=456us max=789us gc=gen")
	if !ok || good.N != 2000 || good.Med != 123 || good.P99 != 456 || good.MaxUS != 789 {
		t.Fatalf("good line = %+v ok=%v", good, ok)
	}
	// multiline out: the FIRST LAT line wins
	multi, ok := parseLATLine("junk before\nLAT: n=2000 med=1us p99=2us max=3us gc=gen\nnoise after")
	if !ok || multi.P99 != 2 || multi.MaxUS != 3 {
		t.Fatalf("multi-line = %+v ok=%v", multi, ok)
	}
	// the hard lines the thresholds read
	over, _ := parseLATLine("LAT: n=2000 med=123us p99=1500us max=789us gc=gen")
	if over.P99 <= 1000 {
		t.Fatalf("p99=%d must read over the 1000us line", over.P99)
	}
	maxover, _ := parseLATLine("LAT: n=2000 med=123us p99=456us max=6000us gc=gen")
	if maxover.MaxUS <= 5000 {
		t.Fatalf("max=%d must read over the 5000us line", maxover.MaxUS)
	}
	if _, ok := parseLATLine("no LAT line here"); ok {
		t.Fatal("an out without a LAT line must not parse")
	}
}

func TestCountTCPConnTasks(t *testing.T) {
	tasks := []any{
		map[string]any{"name": "xs_tcp"},   // the supervisor — not a connection
		map[string]any{"name": "xs_tcp1"},  // live conn task
		map[string]any{"name": "xs_tcp2"},  // live conn task
		map[string]any{"name": "xs_tcp12"}, // live conn task
		map[string]any{"name": "xs_vm"},    // unrelated
		map[string]any{"name": "xs_upw3"},  // unrelated
		map[string]any{"name": "idf0"},     // unrelated
		"not-a-map",                        // malformed entry — skipped
	}
	if got := countTCPConnTasks(tasks); got != 3 {
		t.Fatalf("count = %d, want 3", got)
	}
	if got := countTCPConnTasks(nil); got != 0 {
		t.Fatalf("nil tasks count = %d, want 0", got)
	}
	if got := countTCPConnTasks("nope"); got != 0 {
		t.Fatalf("non-array tasks count = %d, want 0", got)
	}
}

func TestTransportReplayBytes(t *testing.T) {
	rec := append([]byte{0x00, 0x30}, bytes.Repeat([]byte{9}, 48)...) // message 1's 50 wire bytes
	rec = append(rec, 0x00, 0x35)                                     // a transport frame follows
	rec = append(rec, bytes.Repeat([]byte{7}, 53)...)
	transport, ok := transportReplayBytes(rec)
	if !ok || len(transport) != 55 || transport[1] != 0x35 {
		t.Fatalf("transport = %x ok=%v (want the 55 bytes after msg1)", transport, ok)
	}
	// a recording without the frozen msg1 prefix is refused, never replayed
	if _, ok := transportReplayBytes([]byte{0x01, 0x02, 0x03}); ok {
		t.Fatal("a non-msg1 recording must be refused")
	}
	if _, ok := transportReplayBytes(rec[:49]); ok {
		t.Fatal("a short recording must be refused")
	}
}

func TestVerdictLine(t *testing.T) {
	if got := verdictLine(true, "handshake-time", "10 dials min=84ms med=95ms max=210ms"); got != "PASS handshake-time: 10 dials min=84ms med=95ms max=210ms" {
		t.Fatalf("pass line = %q", got)
	}
	if got := verdictLine(false, "garbage-rejected", "no close within 6s"); !strings.HasPrefix(got, "FAIL garbage-rejected: ") {
		t.Fatalf("fail line = %q", got)
	}
	// the em-dash of a borrowed detail sanitizes to plain ASCII
	if got := verdictLine(true, "x", "a"+string(rune(0x2014))+"b"); strings.ContainsRune(got, 0x2014) {
		t.Fatalf("non-ASCII leaked into the verdict line: %q", got)
	}
}

func TestRelayBoardSelector(t *testing.T) {
	if got := relayBoardSelector("", "10.1.2.3:7777"); got != "10.1.2.3" {
		t.Fatalf("host fallback = %q", got)
	}
	if got := relayBoardSelector("aabbcc", "10.1.2.3:7777"); got != "aabbcc" {
		t.Fatalf("explicit selector = %q", got)
	}
	if got := relayBoardSelector("", "no-colon-here"); got != "" {
		t.Fatalf("unparseable address = %q, want empty", got)
	}
}

func TestNoiseReportJSON(t *testing.T) {
	rep := noiseReport{
		Scenario:  "noise",
		Started:   "2026-12-23T12:00:00+08:00",
		Board:     "192.0.2.10:7777",
		PskID:     "deadbeef",
		FwBuild:   "89e88e9",
		Handshake: &msTriple{Min: 84, Med: 95, Max: 210},
		DiagLat:   &latStats{N: 2000, Med: 123, P99: 456, MaxUS: 789},
		OTA:       &otaReceipt{Seconds: 18.2, ImageBytes: 1600000, Confirmed: true},
		RelayLoad: &relayLoad{K: 3, BoardTasks: 3},
		Legs: []legRecord{
			{Name: "handshake-time", Pass: true, Detail: "10 dials max=210ms"},
			{Name: "garbage-rejected", Pass: false, Detail: "no close within 6s"},
		},
		Verdict: "FAIL",
	}
	b, err := json.Marshal(&rep)
	if err != nil {
		t.Fatal(err)
	}
	var back noiseReport
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Legs) != 2 || back.Legs[1].Name != "garbage-rejected" || back.Legs[1].Pass {
		t.Fatalf("legs round-trip = %#v", back.Legs)
	}
	if back.OTA == nil || !back.OTA.Confirmed || back.Handshake.Max != 210 || back.RelayLoad.BoardTasks != 3 {
		t.Fatalf("nested measurements lost: %#v", back)
	}
	// the redaction rule: the report carries the public psk_id
	// fingerprint, never key material
	if strings.Contains(string(b), strings.Repeat("42", 32)) {
		t.Fatal("the JSON must never carry master key material")
	}
}

func TestWriteJSONReport(t *testing.T) {
	dir := t.TempDir()
	path := writeJSONReport(dir, "test-noise", &noiseReport{Scenario: "noise", Verdict: "PASS"})
	if path == "" {
		t.Fatal("no path returned")
	}
	if filepath.Base(path) == "test-noise" || !strings.HasPrefix(filepath.Base(path), "test-noise-") || !strings.HasSuffix(path, ".json") {
		t.Fatalf("path = %q, want test-noise-<ts>.json", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var back noiseReport
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.Scenario != "noise" || back.Verdict != "PASS" {
		t.Fatalf("round-trip = %#v", back)
	}
}

func TestTeeConnRecordsWrites(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	tee := &teeConn{Conn: a}
	go io.Copy(io.Discard, b) // drain the far end so writes complete
	if _, err := tee.Write([]byte("handshake-")); err != nil {
		t.Fatal(err)
	}
	if _, err := tee.Write([]byte("bytes")); err != nil {
		t.Fatal(err)
	}
	if got := tee.w.String(); got != "handshake-bytes" {
		t.Fatalf("recorded = %q", got)
	}
}

// ————————————————————————————— the return detection ———————————————

func TestReturnedAfterReboot(t *testing.T) {
	const before = uint32(41)
	// the case the board evidence pinned: the PRE-REBOOT instance
	// completed the handshake after the activate ack — its hello
	// reports the OLD epoch, and that is NOT a return.
	if returnedAfterReboot(before, &replclient.HelloInfo{BootEpoch: before}) {
		t.Fatal("a hello reporting the pre-activate epoch is not a return (the old instance still answers in the reset window)")
	}
	// the epoch is the board's NVS-persistent boot counter: a lower or
	// equal figure is never a fresh boot
	if returnedAfterReboot(before, &replclient.HelloInfo{BootEpoch: before - 1}) {
		t.Fatal("a lower epoch is not a return")
	}
	if returnedAfterReboot(before, &replclient.HelloInfo{BootEpoch: 0}) {
		t.Fatal("a hello with no epoch figure is not a return")
	}
	if returnedAfterReboot(before, nil) {
		t.Fatal("a nil hello is not a return")
	}
	if !returnedAfterReboot(before, &replclient.HelloInfo{BootEpoch: before + 1}) {
		t.Fatal("a strictly greater boot_epoch IS the return")
	}
	// an epoch-less staged-phase hello (before=0) still yields to the
	// first epoch-bearing fresh boot — but an epoch-less answer never
	// satisfies a nonzero baseline
	if !returnedAfterReboot(0, &replclient.HelloInfo{BootEpoch: 1}) {
		t.Fatal("epoch 1 after an epoch-less baseline is a return")
	}
	if returnedAfterReboot(0, &replclient.HelloInfo{BootEpoch: 0}) {
		t.Fatal("an epoch-less answer never proves a return")
	}
}

func TestPollBoardReturnEndToEnd(t *testing.T) {
	// One poll wait, three dial outcomes, replaying the board evidence
	// in order: a handshake timeout (the reset racing the dial), the
	// PRE-REBOOT instance answering (old epoch — the poll must close
	// that connection and keep waiting), then the fresh boot. The
	// clients are real replclient Clients over parked pipes; the
	// scripted responder from detachleak_test.go cannot serve here (its
	// hello reply carries no boot_epoch), so the dial seam answers with
	// scripted hellos over live connections instead.
	mkClient := func() (*replclient.Client, net.Conn) {
		a, b := net.Pipe()
		go io.Copy(io.Discard, b) // park the far end until the client closes
		return replclient.NewClient(relayLink{conn: a}), a
	}
	var ends []net.Conn
	seq := 0
	dial := func() (*replclient.Client, *replclient.HelloInfo, error) {
		seq++
		switch seq {
		case 1:
			// the observed reset race: the dial connects, message 2 never comes
			return nil, nil, fmt.Errorf("replclient: noise handshake timed out: waiting for message 2 after 6s")
		case 2:
			c, a := mkClient()
			ends = append(ends, a)
			// the old instance: handshake ok, epoch unchanged
			return c, &replclient.HelloInfo{BootEpoch: 41, Role: "controller"}, nil
		default:
			c, a := mkClient()
			ends = append(ends, a)
			// the fresh boot
			return c, &replclient.HelloInfo{BootEpoch: 42, Role: "controller"}, nil
		}
	}

	c, hi, attempts, last, ok := pollBoardReturn(dial, 41, 5*time.Second, time.Millisecond)
	if !ok || c == nil || hi == nil {
		t.Fatalf("poll = (ok=%v, hi=%v) — the fresh boot must end the wait", ok, hi)
	}
	if hi.BootEpoch != 42 {
		t.Fatalf("returned hello epoch = %d, want 42", hi.BootEpoch)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3 (timeout, old instance, fresh boot)", attempts)
	}
	if !strings.Contains(last, "42") {
		t.Fatalf("last note = %q, want the fresh epoch in it", last)
	}
	// the old instance's connection was CLOSED by the poll (a close
	// error, not a deadline); the returned connection stays open for
	// the caller, and the caller's close is its own.
	if len(ends) != 2 {
		t.Fatalf("pipe ends = %d, want 2", len(ends))
	}
	ends[0].SetReadDeadline(time.Now().Add(time.Second))
	if _, err := ends[0].Read(make([]byte, 8)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the old-instance connection must be closed by the poll, read err = %v", err)
	}
	ends[1].SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := ends[1].Read(make([]byte, 8)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the returned connection must still be open, read err = %v", err)
	}
	c.Close()

	// the ceiling expiry: every dial answered by the old instance
	// forever — the wait exhausts the window and fails with the attempt
	// count and the stale-instance note.
	seq = 0
	dialOld := func() (*replclient.Client, *replclient.HelloInfo, error) {
		c2, _ := mkClient()
		return c2, &replclient.HelloInfo{BootEpoch: 41, Role: "controller"}, nil
	}
	_, _, attempts2, last2, ok2 := pollBoardReturn(dialOld, 41, 30*time.Millisecond, time.Millisecond)
	if ok2 {
		t.Fatal("the old instance answering forever is NOT a return — the ceiling must expire")
	}
	if attempts2 < 1 {
		t.Fatalf("attempts = %d, want the retry account", attempts2)
	}
	if !strings.Contains(last2, "pre-activate instance still answering") {
		t.Fatalf("last note = %q — the expiry detail must name the stale instance", last2)
	}

	// a dial that keeps erroring is retried, never mistaken for a
	// return, and the error rides the last note.
	seq = 0
	dialErr := func() (*replclient.Client, *replclient.HelloInfo, error) {
		return nil, nil, fmt.Errorf("dial tcp: connection refused")
	}
	_, _, attempts3, last3, ok3 := pollBoardReturn(dialErr, 41, 20*time.Millisecond, time.Millisecond)
	if ok3 {
		t.Fatal("a refused dial is not a return")
	}
	if attempts3 < 1 || !strings.Contains(last3, "connection refused") {
		t.Fatalf("attempts=%d last=%q — the error must ride the note", attempts3, last3)
	}
}

// TestPollBoardReturnRealHandshake reuses the existing scripted
// responder (detachleak_test.go — same package, reused unmodified) to
// drive poll iterations end-to-end over a REAL Noise handshake: its
// hello reply carries no boot_epoch, so every dial reports the
// old-instance figure — exactly the board-evidence failure mode (the
// pre-reboot instance completing handshakes after the activate ack).
// The poll must treat each as not-a-return, close the connection (the
// responder's own EOF teardown), keep retrying, and fail at the
// ceiling naming the stale instance. The fresh-boot positive path
// needs a responder that answers boot_epoch, which scriptedBoard
// cannot (its hello reply is fixed) — that half is covered by the
// pure-function test and the poll-loop test above.
func TestPollBoardReturnRealHandshake(t *testing.T) {
	psk, err := replclient.DerivePSK(fakeMaster)
	if err != nil {
		t.Fatal(err)
	}
	dials := 0
	dial := func() (*replclient.Client, *replclient.HelloInfo, error) {
		dials++
		a, b := net.Pipe()
		scriptedBoard(t, b, psk, 0, "controller", nil)
		// the same shape as noiseRun.dialClient, minus the TCP hop:
		// NewNoiseLink handshake, NewClient, hello
		link, nerr := replclient.NewNoiseLink(a, psk, replclient.DialOpts{HandshakeTimeout: 3 * time.Second})
		if nerr != nil {
			return nil, nil, nerr
		}
		c := replclient.NewClient(link)
		hi, herr := c.Hello(false, "noise-hil-poll-e2e")
		if herr != nil {
			c.Close()
			return nil, nil, herr
		}
		return c, hi, nil
	}
	c, hi, attempts, last, ok := pollBoardReturn(dial, 7, 50*time.Millisecond, time.Millisecond)
	if ok || c != nil || hi != nil {
		t.Fatalf("an epoch-less old-instance hello is NOT a return (ok=%v)", ok)
	}
	if attempts < 2 || dials != attempts {
		t.Fatalf("attempts=%d dials=%d — the poll must retry the stale instance, not settle on it", attempts, dials)
	}
	if !strings.Contains(last, "pre-activate instance still answering") {
		t.Fatalf("last = %q — the expiry note must name the stale instance", last)
	}
}

// ————————————————————— the observer instrumentation ———————————————

// newObsLane hands the observer loop a lane over a scripted responder:
// it answers fs.read reads times (a negative count = forever), then
// closes the connection mid-protocol — the scripted single-lane death.
// Every successful reply offers a signal on replied (non-nil); the
// offer never blocks — a full buffer drops it (the consumer drains
// only the replies it asserts on, and a dropped signal is bookkeeping,
// not a verdict). The death itself is signaled on killed (non-nil)
// just before the close.
func newObsLane(t *testing.T, reads int64, replied, killed chan<- struct{}) *relayLane {
	t.Helper()
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		served := int64(0)
		for {
			var hdr [5]byte
			if _, err := io.ReadFull(b, hdr[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint32(hdr[:4]))
			if n < 1 || n > 1<<20 {
				t.Errorf("obs responder: frame length %d", n)
				return
			}
			body := make([]byte, n-1)
			if _, err := io.ReadFull(b, body); err != nil {
				return
			}
			msg, derr := decodeBoardMsg(body)
			if derr != nil {
				t.Errorf("obs responder: decode: %v", derr)
				return
			}
			id, _ := msg["id"].(int64)
			op, _ := msg["op"].(string)
			if op != "fs.read" {
				t.Errorf("obs responder: unexpected op %q", op)
				return
			}
			if reads >= 0 && served >= reads {
				if killed != nil {
					killed <- struct{}{}
				}
				return // the scripted lane death: close mid-protocol
			}
			served++
			pl, merr := msgpack.Marshal(map[string]any{"op": "reply", "id": id, "result": map[string]any{"data": make([]byte, 8)}})
			if merr != nil {
				t.Errorf("obs responder: marshal: %v", merr)
				return
			}
			f, ferr := ctrlFrame(pl)
			if ferr != nil {
				t.Errorf("obs responder: frame: %v", ferr)
				return
			}
			if _, werr := b.Write(f); werr != nil {
				return
			}
			if replied != nil {
				// The offer must never block: the consumer drains only
				// the replies it asserts on and then stops, and a
				// responder parked on this send stops reading —
				// net.Pipe's rendezvous write then wedges the client's
				// next write, whose op timer arms only after the write
				// (client.go: write before timer). A dropped signal is
				// bookkeeping, never a verdict.
				select {
				case replied <- struct{}{}:
				default:
				}
			}
		}
	}()
	return &relayLane{conn: a, c: replclient.NewClient(relayLink{conn: a}), tag: "obs-test"}
}

func TestObserverLoopRecordsErrorAndRedials(t *testing.T) {
	old := observerBackoff
	observerBackoff = time.Millisecond
	defer func() { observerBackoff = old }()

	const k = 3 // reads before the scripted lane death
	replied := make(chan struct{}, 64)
	lane := newObsLane(t, k, replied, nil)

	var start atomic.Int64
	start.Store(time.Now().UnixNano())

	redials := 0
	redial := func(<-chan struct{}) (*relayLane, error) {
		if redials > 0 {
			return nil, errors.New("only one scripted re-dial")
		}
		redials++
		return newObsLane(t, -1, replied, nil), nil // the second life reads forever
	}

	stop := make(chan struct{})
	st := &observerStat{Tag: "obs-test"}
	done := make(chan struct{})
	go func() {
		defer close(done)
		observerLoop(lane, stop, st, &start, redial)
	}()

	// the k pre-death reads plus two post-redial reads prove the loop
	// kept reading after the lane death
	want := k + 2
	seen := 0
	deadline := time.After(5 * time.Second)
	for seen < want {
		select {
		case <-replied:
			seen++
		case <-deadline:
			t.Fatalf("only %d replies observed, want %d", seen, want)
		}
	}
	close(stop)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the observer loop did not stop after stop")
	}

	if st.Errors != 1 || len(st.Records) != 1 {
		t.Fatalf("errors=%d records=%d — the lane death must be exactly one record", st.Errors, len(st.Records))
	}
	rec := st.Records[0]
	if rec.Read != k+1 {
		t.Fatalf("the failed attempt's index = %d, want %d", rec.Read, k+1)
	}
	if rec.Error == "" {
		t.Fatal("the record must carry the full error text")
	}
	if !rec.RedialOK || rec.RedialMS < 0 {
		t.Fatalf("the re-dial outcome must be recorded: ok=%v ms=%d", rec.RedialOK, rec.RedialMS)
	}
	if st.Redials != 1 || redials != 1 {
		t.Fatalf("re-dials = %d (loop account) / %d (closure calls)", st.Redials, redials)
	}
	if st.Stopped != "" {
		t.Fatalf("stopped = %q — a recovered lane must run until stop", st.Stopped)
	}
	if st.Reads < int64(want) {
		t.Fatalf("reads = %d, want at least %d (the loop kept reading after the re-dial)", st.Reads, want)
	}
	if st.Last == "" {
		t.Fatal("last_error must stay populated")
	}
	// Min == 0 is a legal summary: on Windows, Go 1.27 and earlier read
	// the monotonic clock from the kernel's interrupt time, which
	// advances only at clock interrupts (golang/go#67066) — a round
	// trip on this fake lane fits inside one tick and measures exactly
	// 0. The invariants that hold everywhere are the accounting (one
	// latency per successful read — the LatReads check below) and a
	// sorted summary, not a positive Min.
	if st.Lat == nil || st.Lat.Med < st.Lat.Min || st.Lat.Max < st.Lat.Med {
		t.Fatalf("latency summary = %+v", st.Lat)
	}
	if len(st.LatReads) != int(st.Reads) {
		t.Fatalf("per-read latencies = %d, want one per read (%d)", len(st.LatReads), st.Reads)
	}
}

func TestObserverLoopRedialsExhausted(t *testing.T) {
	old := observerBackoff
	observerBackoff = time.Millisecond
	defer func() { observerBackoff = old }()

	// every lane serves exactly one read then dies; every re-dial
	// succeeds with a fresh same-behavior lane — the sixth error finds
	// the budget spent
	lane := newObsLane(t, 1, nil, nil)
	redials := 0
	redial := func(<-chan struct{}) (*relayLane, error) {
		redials++
		return newObsLane(t, 1, nil, nil), nil
	}
	stop := make(chan struct{})
	st := &observerStat{Tag: "obs-test"}
	done := make(chan struct{})
	go func() {
		defer close(done)
		observerLoop(lane, stop, st, &atomic.Int64{}, redial)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the loop never stopped on its own")
	}

	if st.Stopped != "redials exhausted" {
		t.Fatalf("stopped = %q, want the exhaustion record", st.Stopped)
	}
	if st.Redials != maxObserverRedials || redials != maxObserverRedials {
		t.Fatalf("re-dials = %d / %d, want %d", st.Redials, redials, maxObserverRedials)
	}
	if st.Errors != maxObserverRedials+1 || len(st.Records) != maxObserverRedials+1 {
		t.Fatalf("errors=%d records=%d, want %d (one per lane death)", st.Errors, len(st.Records), maxObserverRedials+1)
	}
	if st.Reads != maxObserverRedials+1 {
		t.Fatalf("reads = %d, want one per lane", st.Reads)
	}
	if st.Records[maxObserverRedials].RedialOK {
		t.Fatal("the exhausted error's record must show no re-dial")
	}
}

func TestObserverLoopStopInterruptsBackoff(t *testing.T) {
	old := observerBackoff
	observerBackoff = 700 * time.Millisecond
	defer func() { observerBackoff = old }()

	// the lane dies on the first request; stop closes mid-backoff
	killed := make(chan struct{}, 1)
	lane := newObsLane(t, 0, nil, killed)
	redialCalled := make(chan struct{}, 1)
	redial := func(<-chan struct{}) (*relayLane, error) {
		redialCalled <- struct{}{}
		return newObsLane(t, -1, nil, nil), nil
	}
	stop := make(chan struct{})
	st := &observerStat{Tag: "obs-test"}
	done := make(chan struct{})
	go func() {
		defer close(done)
		observerLoop(lane, stop, st, &atomic.Int64{}, redial)
	}()

	select {
	case <-killed:
	case <-time.After(5 * time.Second):
		t.Fatal("the scripted lane never died")
	}
	time.Sleep(50 * time.Millisecond) // well inside the 700ms backoff
	tStop := time.Now()
	close(stop)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stop did not interrupt the backoff")
	}
	if elapsed := time.Since(tStop); elapsed > 500*time.Millisecond {
		t.Fatalf("stop took %v to interrupt the backoff — not prompt", elapsed)
	}
	if len(redialCalled) != 0 {
		t.Fatal("the re-dial must not start when stop wins the backoff")
	}
	if len(st.Records) != 1 || st.Records[0].RedialOK || st.Records[0].RedialMS != 0 {
		t.Fatalf("records = %+v — the interrupted error must show no attempted re-dial", st.Records)
	}
	if st.Redials != 0 || st.Stopped != "" {
		t.Fatalf("redials=%d stopped=%q — a stop is not a failure", st.Redials, st.Stopped)
	}
}

func TestObserverLoopStopInterruptsRedial(t *testing.T) {
	old := observerBackoff
	observerBackoff = time.Millisecond
	defer func() { observerBackoff = old }()

	// the lane dies on the first request; the re-dial itself blocks
	// until stop closes
	lane := newObsLane(t, 0, nil, nil)
	entered := make(chan struct{})
	redial := func(stop <-chan struct{}) (*relayLane, error) {
		close(entered)
		select {
		case <-stop:
			return nil, errObserverStopped
		case <-time.After(10 * time.Second):
			return nil, errors.New("the blocking re-dial timed out (stop never came)")
		}
	}
	stop := make(chan struct{})
	st := &observerStat{Tag: "obs-test"}
	done := make(chan struct{})
	go func() {
		defer close(done)
		observerLoop(lane, stop, st, &atomic.Int64{}, redial)
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop never reached the re-dial")
	}
	tStop := time.Now()
	close(stop)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stop did not interrupt the in-progress re-dial")
	}
	if elapsed := time.Since(tStop); elapsed > time.Second {
		t.Fatalf("stop took %v to interrupt the re-dial — not prompt", elapsed)
	}
	if len(st.Records) != 1 || st.Records[0].RedialOK {
		t.Fatalf("records = %+v — the interrupted re-dial must show not-ok", st.Records)
	}
	if st.Redials != 1 {
		t.Fatalf("redials = %d, want the one interrupted attempt accounted", st.Redials)
	}
	if st.Stopped != "" {
		t.Fatalf("stopped = %q — the scenario's own stop is not a lane failure", st.Stopped)
	}
}

func TestObserverVerdict(t *testing.T) {
	if observerVerdict([]observerStat{{Tag: "a", Reads: 62}, {Tag: "b", Reads: 5, Errors: 1}}) {
		t.Fatal("one error fails the leg (the criterion is unchanged)")
	}
	if !observerVerdict([]observerStat{{Tag: "a", Reads: 62}, {Tag: "b", Reads: 64}}) {
		t.Fatal("zero errors with both lanes read passes")
	}
	if observerVerdict([]observerStat{{Tag: "a", Reads: 0}, {Tag: "b", Reads: 64}}) {
		t.Fatal("a lane that never read fails the leg")
	}
	if observerVerdict([]observerStat{{Tag: "a", Errors: 1}, {Tag: "b", Reads: 64}}) {
		t.Fatal("a lane that never established (Errors=1) fails the leg")
	}
}

func TestObserverDetail(t *testing.T) {
	stats := []observerStat{
		{Tag: "ota-obs1", Reads: 5, Errors: 1, Redials: 1, Records: []observerErr{
			{Read: 6, OffsetMS: 412, Error: "replclient: connection dead (link closed by board): fs.read", RedialOK: true, RedialMS: 310},
		}},
		{Tag: "ota-obs2", Reads: 62},
	}
	ring := &ringCapture{File: "noise-ring-20261223-235959.txt", Lines: 512}
	d := observerDetail(stats, ring)
	for _, want := range []string{
		"observers reads=5/62 errs=1/0",
		"first err @412ms: replclient: connection dead (link closed by board): fs.read",
		"redials 1 ok=1",
		"ring=noise-ring-20261223-235959.txt",
	} {
		if !strings.Contains(d, want) {
			t.Fatalf("detail %q missing %q", d, want)
		}
	}

	// zero errors: the pass shape, ring still named
	d2 := observerDetail([]observerStat{{Tag: "a", Reads: 62}, {Tag: "b", Reads: 64}}, ring)
	if !strings.Contains(d2, "observers reads=62/64 errs=0/0 (zero errors)") || !strings.Contains(d2, "ring=") {
		t.Fatalf("zero-error detail = %q", d2)
	}

	// the FIRST error is the earliest offset, across lanes
	mixed := []observerStat{
		{Tag: "a", Reads: 9, Errors: 1, Records: []observerErr{{Read: 10, OffsetMS: 900, Error: "late error"}}},
		{Tag: "b", Reads: 2, Errors: 1, Records: []observerErr{{Read: 3, OffsetMS: 120, Error: "early error"}}},
	}
	if d3 := observerDetail(mixed, ring); !strings.Contains(d3, "first err @120ms: early error") {
		t.Fatalf("early-offset detail = %q", d3)
	}

	// long text trimmed, capture failure named, stopped lanes named
	heavy := []observerStat{{Tag: "a", Reads: 1, Errors: 1, Stopped: "redials exhausted", Records: []observerErr{
		{Read: 2, OffsetMS: 5, Error: strings.Repeat("x", 200)},
	}}}
	ringFail := &ringCapture{File: "noise-ring-x.txt", Err: "log.read: boom"}
	d4 := observerDetail(heavy, ringFail)
	if strings.Contains(d4, strings.Repeat("x", 100)) {
		t.Fatal("the error text must be trimmed for the verdict line")
	}
	if !strings.Contains(d4, "capture failed: log.read: boom") || !strings.Contains(d4, "ring=noise-ring-x.txt") {
		t.Fatalf("capture-failure detail = %q", d4)
	}
	if !strings.Contains(d4, "a stopped: redials exhausted") {
		t.Fatalf("stopped-lane detail = %q", d4)
	}

	// no ring object at all: named honestly
	if d5 := observerDetail(stats, nil); !strings.Contains(d5, "ring=not captured") {
		t.Fatalf("no-ring detail = %q", d5)
	}
}

func TestLatSummaryMS(t *testing.T) {
	if latSummaryMS(nil) != nil {
		t.Fatal("no reads: no summary")
	}
	s := latSummaryMS([]float64{5, 1, 9})
	if s.Min != 1 || s.Med != 5 || s.Max != 9 {
		t.Fatalf("odd-count summary = %+v", s)
	}
	e := latSummaryMS([]float64{1, 2, 3, 10})
	if e.Min != 1 || e.Med != 2.5 || e.Max != 10 {
		t.Fatalf("even-count summary = %+v (the two central values average)", e)
	}
	// an all-zero input is a legal summary: a coarse monotonic clock
	// can measure every read of a fast lane as 0 (see the
	// observer-loop test), so the answer stays non-nil and sorted —
	// never a positive Min.
	z := latSummaryMS([]float64{0, 0, 0})
	if z == nil || z.Min != 0 || z.Med != 0 || z.Max != 0 {
		t.Fatalf("all-zero input = %+v, want &{Min:0 Med:0 Max:0}", z)
	}
	in := []float64{3, 1}
	latSummaryMS(in)
	if in[0] != 3 || in[1] != 1 {
		t.Fatal("the input slice must not be sorted in place")
	}
}

func TestRingMatches(t *testing.T) {
	lines := []string{
		"[0] t=1ms boot: reset=poweron",
		"[1] t=2ms repl: hello client=x role=observer",
		"[2] t=3ms tcp: conn from peer:9 (n=1)",
		"[3] t=4ms tcp: conn closed (n=0)",
		"[4] t=5ms noise: handshake ok (1 ms)",
		"[5] t=6ms conn xs_tcp1: transport dead (read rc=-4)",
		"[6] t=7ms ota: begin slot=ota_1 len=1 (sequential-erase mode)",
		"[7] t=8ms tcp: refuse conn from peer:2 (cap 4)",
		"[8] t=9ms noise: hello deadline (5000 ms) - closing",
	}
	got := ringMatches(lines)
	wantIdx := []int{2, 3, 4, 5, 6, 7, 8}
	if len(got) != len(wantIdx) {
		t.Fatalf("matched %d lines, want %d: %v", len(got), len(wantIdx), got)
	}
	for i, w := range wantIdx {
		if got[i] != lines[w] {
			t.Fatalf("matched[%d] = %q, want %q", i, got[i], lines[w])
		}
	}
	if idx := firstRingIdx(lines); idx == nil || *idx != 0 {
		t.Fatalf("first_idx = %v, want 0", idx)
	}
	if firstRingIdx([]string{"no idx here"}) != nil {
		t.Fatal("a line without the [idx] prefix answers nil")
	}
	if firstRingIdx(nil) != nil {
		t.Fatal("no lines: nil")
	}
	if idx := firstRingIdx([]string{"[41] t=1ms x"}); idx == nil || *idx != 41 {
		t.Fatalf("first_idx = %v, want 41", idx)
	}
}

func TestCapturePreActivateRing(t *testing.T) {
	dir := t.TempDir()
	// three pages: 3 lines, 2 lines, the empty window that ends paging
	pages := [][]string{
		{"[7] t=1ms boot: reset=poweron", "[8] t=2ms repl: hello client=obs observer=1 role=observer", "[9] t=5ms tcp: conn from peer:9 (n=1)"},
		{"[10] t=6ms noise: handshake ok (286 ms)", "[11] t=99ms conn xs_tcp2: transport dead (read rc=-4)"},
		{},
	}
	nexts := []int64{10, 12, 12}
	pi := 0
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		for {
			var hdr [5]byte
			if _, err := io.ReadFull(b, hdr[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint32(hdr[:4]))
			if n < 1 || n > 1<<20 {
				t.Errorf("pager: frame length %d", n)
				return
			}
			body := make([]byte, n-1)
			if _, err := io.ReadFull(b, body); err != nil {
				return
			}
			msg, derr := decodeBoardMsg(body)
			if derr != nil {
				t.Errorf("pager: decode: %v", derr)
				return
			}
			id, _ := msg["id"].(int64)
			op, _ := msg["op"].(string)
			if op != "log.read" {
				t.Errorf("pager: unexpected op %q", op)
				return
			}
			ls := make([]any, len(pages[pi]))
			for i, l := range pages[pi] {
				ls[i] = l
			}
			pl, merr := msgpack.Marshal(map[string]any{"op": "reply", "id": id,
				"result": map[string]any{"lines": ls, "next": nexts[pi]}})
			if merr != nil {
				t.Errorf("pager: marshal: %v", merr)
				return
			}
			f, ferr := ctrlFrame(pl)
			if ferr != nil {
				t.Errorf("pager: frame: %v", ferr)
				return
			}
			if _, werr := b.Write(f); werr != nil {
				return
			}
			pi++
		}
	}()
	c := replclient.NewClient(relayLink{conn: a})
	defer c.Close()

	rc := capturePreActivateRing(c, dir, 77)

	if rc.Err != "" {
		t.Fatalf("capture error: %s", rc.Err)
	}
	if rc.Lines != 5 {
		t.Fatalf("lines = %d, want 5 (the pages joined)", rc.Lines)
	}
	if rc.File == "" || !strings.HasPrefix(rc.File, "noise-ring-") || !strings.HasSuffix(rc.File, ".txt") {
		t.Fatalf("file = %q", rc.File)
	}
	if rc.FirstIdx == nil || *rc.FirstIdx != 7 {
		t.Fatalf("first_idx = %v, want 7 (the wrap point of the oldest survivor)", rc.FirstIdx)
	}
	wantMatched := []string{pages[0][2], pages[1][0], pages[1][1]}
	if len(rc.Matched) != len(wantMatched) {
		t.Fatalf("matched = %v", rc.Matched)
	}
	for i, w := range wantMatched {
		if rc.Matched[i] != w {
			t.Fatalf("matched[%d] = %q, want %q", i, rc.Matched[i], w)
		}
	}
	raw, rerr := os.ReadFile(filepath.Join(dir, rc.File))
	if rerr != nil {
		t.Fatalf("the side file must exist: %v", rerr)
	}
	txt := string(raw)
	if !strings.Contains(txt, "boot_epoch=77") || !strings.Contains(txt, "log.read paged") {
		t.Fatalf("the header must state the method and the boot_epoch:\n%s", txt)
	}
	if strings.Contains(txt, "capture FAILED") {
		t.Fatalf("no failure was scripted:\n%s", txt)
	}
	for _, p := range pages[:2] {
		for _, l := range p {
			if !strings.Contains(txt, l) {
				t.Fatalf("ring line missing from the side file: %q", l)
			}
		}
	}
}

func TestCapturePreActivateRingFailure(t *testing.T) {
	dir := t.TempDir()
	// the responder reads one request and closes without replying —
	// the capture fails fast and records it, never aborting the leg
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		var hdr [5]byte
		if _, err := io.ReadFull(b, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint32(hdr[:4]))
		if n < 1 || n > 1<<20 {
			return
		}
		if _, err := io.ReadFull(b, make([]byte, n-1)); err != nil {
			return
		}
		// no reply: the mid-protocol close
	}()
	c := replclient.NewClient(relayLink{conn: a})
	defer c.Close()

	rc := capturePreActivateRing(c, dir, 9)

	if rc.Err == "" {
		t.Fatal("the capture failure must be recorded honestly")
	}
	if rc.Lines != 0 {
		t.Fatalf("lines = %d, want 0", rc.Lines)
	}
	if rc.File == "" {
		t.Fatal("the failure must still land its side file (named in the JSON)")
	}
	raw, rerr := os.ReadFile(filepath.Join(dir, rc.File))
	if rerr != nil {
		t.Fatalf("the side file must exist despite the failure: %v", rerr)
	}
	if !strings.Contains(string(raw), "capture FAILED") {
		t.Fatalf("the side file must say it failed:\n%s", raw)
	}
	if len(rc.Matched) != 0 {
		t.Fatalf("matched = %v, want none", rc.Matched)
	}
}

// ————————————————————————— the relay legs' bounded wait ——————————

// errRelayRefused stands in for the daemon's stream_relay refusal in
// the scripted dial sequences.
var errRelayRefused = errors.New("stream_relay did not establish (the refusal rides the notes)")

// mkRelayWait builds the wait's knobs around a fake clock that only
// advances on sleep, plus a dial popping a scripted answer sequence
// (nil = the establishing dial; past the script, refusals forever).
func mkRelayWait(ceiling time.Duration, script []error) (relayWait, func() (*relayLane, error), *[]time.Duration) {
	base := time.Unix(1700000000, 0)
	cur := base
	slept := []time.Duration{}
	calls := 0
	w := relayWait{
		ceiling:    ceiling,
		backoff:    500 * time.Millisecond,
		backoffMax: 5 * time.Second,
		now:        func() time.Time { return cur },
		sleep: func(d time.Duration) {
			slept = append(slept, d)
			cur = cur.Add(d)
		},
	}
	dial := func() (*relayLane, error) {
		i := calls
		calls++
		if i < len(script) {
			if script[i] == nil {
				return &relayLane{tag: "wait-test"}, nil
			}
			return nil, script[i]
		}
		return nil, errRelayRefused
	}
	return w, dial, &slept
}

func TestWaitRelayReady(t *testing.T) {
	cases := []struct {
		name         string
		ceiling      time.Duration
		script       []error // nil entry = the establishing dial
		wantOK       bool
		wantAttempts int
		wantElapsed  time.Duration
		wantSlept    []time.Duration // the exact expected sleep sequence
		wantPrefix   []time.Duration // the exact leading sleeps (long runs)
		wantMaxSleep time.Duration   // the cap every sleep must respect
		wantLast     string
	}{
		{
			name:         "immediate success: no sleeps, one attempt, zero elapsed",
			ceiling:      90 * time.Second,
			script:       []error{nil},
			wantOK:       true,
			wantAttempts: 1,
			wantElapsed:  0,
			wantSlept:    []time.Duration{},
		},
		{
			name:         "success after three refusals: 500ms/1s/2s backoffs, total under the ceiling",
			ceiling:      30 * time.Second,
			script:       []error{errRelayRefused, errRelayRefused, errRelayRefused, nil},
			wantOK:       true,
			wantAttempts: 4,
			wantElapsed:  3500 * time.Millisecond,
			wantSlept:    []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second},
		},
		{
			name:         "success after seven refusals: the cap holds the backoff at 5s",
			ceiling:      60 * time.Second,
			script:       []error{errRelayRefused, errRelayRefused, errRelayRefused, errRelayRefused, errRelayRefused, errRelayRefused, errRelayRefused, nil},
			wantOK:       true,
			wantAttempts: 8,
			wantElapsed:  22500 * time.Millisecond,
			wantSlept:    []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 5 * time.Second, 5 * time.Second, 5 * time.Second},
		},
		{
			name:         "ceiling exceeded: attempts, elapsed and the last refusal answer",
			ceiling:      5 * time.Second,
			script:       nil, // refuses forever
			wantOK:       false,
			wantAttempts: 5,
			wantElapsed:  5 * time.Second,
			wantSlept:    []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 1500 * time.Millisecond},
			wantLast:     errRelayRefused.Error(),
		},
		{
			// a configuration error is NOT waitable — the leg fails on
			// the first attempt, zero sleeps, zero retries
			name:         "unavailable (configuration error): immediate failure, zero sleeps, one attempt",
			ceiling:      90 * time.Second,
			script:       []error{fmt.Errorf("%w: -sock / XUANSI_SOCK not set (the relay legs need the running daemon)", errRelayConfig)},
			wantOK:       false,
			wantAttempts: 1,
			wantElapsed:  0,
			wantSlept:    []time.Duration{},
			wantLast:     "relay configuration error: -sock / XUANSI_SOCK not set (the relay legs need the running daemon)",
		},
		{
			name:         "long refusal run: doubling to the 5s cap, the last sleep trimmed to the remaining ceiling",
			ceiling:      40 * time.Second,
			script:       nil,
			wantOK:       false,
			wantAttempts: 12,
			wantElapsed:  40 * time.Second,
			wantPrefix:   []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second},
			wantMaxSleep: 5 * time.Second,
			wantLast:     errRelayRefused.Error(),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, dial, slept := mkRelayWait(tc.ceiling, tc.script)
			lane, attempts, elapsed, lastErr, ok := waitRelayReady(w, dial)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if attempts != tc.wantAttempts {
				t.Fatalf("attempts = %d, want %d", attempts, tc.wantAttempts)
			}
			if elapsed != tc.wantElapsed {
				t.Fatalf("elapsed = %v, want %v", elapsed, tc.wantElapsed)
			}
			if tc.wantOK {
				if lane == nil {
					t.Fatal("the establishing dial's lane must come back")
				}
				if lastErr != nil {
					t.Fatalf("last err = %v, want nil on success", lastErr)
				}
				if elapsed >= tc.ceiling {
					t.Fatalf("elapsed %v must stay under the ceiling %v", elapsed, tc.ceiling)
				}
			} else {
				if lane != nil {
					t.Fatal("a timeout must not answer a lane")
				}
				if lastErr == nil || lastErr.Error() != tc.wantLast {
					t.Fatalf("last err = %v, want %q", lastErr, tc.wantLast)
				}
				if elapsed > tc.ceiling {
					t.Fatalf("elapsed %v must not exceed the ceiling %v", elapsed, tc.ceiling)
				}
			}
			got := *slept
			if tc.wantSlept != nil && !reflect.DeepEqual(got, tc.wantSlept) {
				t.Fatalf("slept = %v, want %v", got, tc.wantSlept)
			}
			if tc.wantPrefix != nil {
				if len(got) < len(tc.wantPrefix) || !reflect.DeepEqual(got[:len(tc.wantPrefix)], tc.wantPrefix) {
					t.Fatalf("slept = %v, want the prefix %v", got, tc.wantPrefix)
				}
			}
			if tc.wantMaxSleep > 0 {
				for _, d := range got {
					if d > tc.wantMaxSleep {
						t.Fatalf("sleep %v exceeds the cap %v", d, tc.wantMaxSleep)
					}
				}
				if len(got) > len(tc.wantPrefix) && got[len(tc.wantPrefix)] != tc.wantMaxSleep {
					t.Fatalf("slept = %v — the capped sleeps must hold at %v", got, tc.wantMaxSleep)
				}
			}
		})
	}
}

// TestRelayDialerClassifiesConfig pins the classification wiring: the
// two configuration gaps answer errRelayConfig (an unset daemon
// socket, an empty board selector), so the wait fails the leg on the
// first attempt instead of burning the ceiling on an unretryable state.
func TestRelayDialerClassifiesConfig(t *testing.T) {
	r := &noiseRun{opts: noiseOpts{}}
	if _, err := r.relayDialer("rl1")(); !errors.Is(err, errRelayConfig) {
		t.Fatalf("no sock: err = %v, want errRelayConfig", err)
	}
	r.opts.sock = "/nonexistent/xuansi-hil-test.sock"
	if _, err := r.relayDialer("rl1")(); !errors.Is(err, errRelayConfig) {
		t.Fatalf("no board selector: err = %v, want errRelayConfig", err)
	}
}

// TestRelayWaitDetail pins the grep-friendly evidence formats:
// the wait's FAIL detail in both shapes and the relay-ready note.
func TestRelayWaitDetail(t *testing.T) {
	// the expiry form: ceiling, attempt count, elapsed time, and the
	// last refusal pointing at the [relay …] notes
	d := relayWaitDetail(90*time.Second, 18, 84200*time.Millisecond,
		errors.New("stream_relay did not establish (the refusal rides the [relay rl1] notes)"))
	want := "relay not ready within 1m30s: 18 attempts in 84.2s; last: stream_relay did not establish (the refusal rides the [relay rl1] notes)"
	if d != want {
		t.Fatalf("expiry detail = %q, want %q", d, want)
	}
	// the configuration form: immediate, not retried
	d2 := relayWaitDetail(90*time.Second, 1, 0,
		fmt.Errorf("%w: -sock / XUANSI_SOCK not set (the relay legs need the running daemon)", errRelayConfig))
	want2 := "relay unavailable (not retried): relay configuration error: -sock / XUANSI_SOCK not set (the relay legs need the running daemon)"
	if d2 != want2 {
		t.Fatalf("config detail = %q, want %q", d2, want2)
	}
	// the relay-ready note: emitted only when waiting happened
	if n := relayReadyNote(12300*time.Millisecond, 7); n != "relay ready after 12.3s (7 attempts)" {
		t.Fatalf("ready note = %q, want %q", n, "relay ready after 12.3s (7 attempts)")
	}
}
