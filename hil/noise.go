package main

// noise.go — the Noise-PSK acceptance scenario (-scenario noise), the
// daemon HIL legs added for TCP channel security:
//
//	handshake-time             10 dials through DialTCPNoiseLink, each <= 1s
//	wrong-psk-rejected         a fake key refuses; the correct key is still admitted
//	garbage-rejected           100 random bytes -> closed within 6s, zero bytes back
//	truncated-rejected         [u16 48]+10 bytes -> closed within 6s, zero bytes back
//	replay-transport-rejected  a recorded session's transport ciphertext replayed on
//	                           a fresh connection -> closed, zero bytes back
//	observer-handshakes        observer connections handshake and arbitrate
//	plaintext-rejected         a plaintext hello frame -> closed, zero bytes back
//	ota-over-noise             OtaStreamWrite of the -fw image (duration, staged sha
//	                           pin, activate, reconnect, ota_sha identity, confirm)
//	                           while 2 observer relays fs.read throughout
//	                           (instrumented: per-read latencies, error records
//	                           with lane re-dials, pre-activate ring capture)
//	relay-connload             K=3 stream_relay connections; the board-side live
//	                           connection tasks (diag.stats {tasks:true}) == K
//	diag-lat-relay             Client.Op("diag.lat", n=2000) over one relay:
//	                           p99 <= 1000us, max <= 5000us
//	throughput-tcp             FsStreamWrite 1MiB over Noise, KB/s recorded
//
// Sourcing rules: every Noise dial goes through replclient's exported
// entry points (DialTCPNoiseLink / DialTCPNoise / NewNoiseLink) — the
// prologue and psk_id logic stays single-sourced, never re-implemented
// here. The raw-probe legs (garbage / truncated / plaintext / replay)
// deliberately do NOT handshake: they write hostile bytes and assert
// the responder closes with zero bytes back. The relay legs ride a
// RUNNING daemon's stream_relay (the unix socket from -sock /
// XUANSI_SOCK, the board selector from -boardid / XUANSI_BOARD falling
// back to -board's host part, the seat-window token from -relaytoken /
// XUANSI_RELAY_TOKEN) — no default points at any host; the caller
// names everything.
//
// The -pskfile value is the 32-byte master in the daemon vault's own
// format (64 hex chars, whitespace-trimmed, case-insensitive) so the
// same file serves both. The master and the derived PSK never reach
// any log, error string or JSON — only the public psk_id fingerprint
// does (it is SHA-256(psk)[0:4], the same id the board's sec.psk_status
// reports; it is not key material).

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	msgpack "github.com/vmihailenco/msgpack/v5"

	"xuansi/internal/ota"
	"xuansi/internal/replclient"
	"xuansi/internal/server"
)

// ———————————————————————————————————————— pure helpers (host-tested) ———

// pskHexShape pins the -pskfile shape: exactly 64 hex chars — the same
// acceptance the daemon vault's per-board key files use (readBoardPSK:
// trimmed, case-insensitive, then lowercased).
var pskHexShape = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// readPSKMaster reads the 64-hex master key file the -pskfile flag
// names and answers the raw 32 bytes (DerivePSK's input). Errors name
// the path and the shape problem only — the file's value never
// travels in any error text.
func readPSKMaster(path string) ([32]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return [32]byte{}, fmt.Errorf("noise hil: read pskfile %s: %w", path, err)
	}
	s := strings.ToLower(strings.TrimSpace(string(b)))
	if !pskHexShape.MatchString(s) {
		return [32]byte{}, fmt.Errorf("noise hil: %s: not 64 hex chars (a 32-byte master key file — fix or delete it; the value never travels)", path)
	}
	raw, err := hex.DecodeString(s)
	if err != nil {
		return [32]byte{}, fmt.Errorf("noise hil: %s: decode: %w", path, err) // unreachable after the shape check
	}
	var master [32]byte
	copy(master[:], raw)
	return master, nil
}

// ctrlFrame wraps one msgpack payload in the frozen protocol's ctrl
// frame: [u32 BE len][0x01][payload], len counting the type byte. The
// writer refuses what the board's frame layer would treat as fatal (a
// payload above 65535 — maxFrame minus the type byte).
func ctrlFrame(payload []byte) ([]byte, error) {
	if len(payload) > 65535 {
		return nil, fmt.Errorf("hil: ctrl payload %dB exceeds the frame limit %d", len(payload), 65535)
	}
	f := make([]byte, 5, 5+len(payload))
	binary.BigEndian.PutUint32(f[:4], uint32(1+len(payload)))
	f[4] = 0x01
	return append(f, payload...), nil
}

// requestPayload builds one request's msgpack body {op, id, args?} in
// the same pinned key order replclient's encodeRequest uses, with the
// args key sent only when args is non-nil — the raw single-threaded
// legs (the detach-leak aux pump, the replay recorder) speak the same
// bytes a routed client would.
func requestPayload(op string, id int64, args map[string]any) ([]byte, error) {
	if id < 0 {
		return nil, fmt.Errorf("hil: request id %d is negative", id)
	}
	var buf bytes.Buffer
	enc := msgpack.NewEncoder(&buf)
	n := 2
	if args != nil {
		n = 3
	}
	if err := enc.EncodeMapLen(n); err != nil {
		return nil, err
	}
	if err := enc.EncodeString("op"); err != nil {
		return nil, err
	}
	if err := enc.EncodeString(op); err != nil {
		return nil, err
	}
	if err := enc.EncodeString("id"); err != nil {
		return nil, err
	}
	if err := enc.EncodeUint(uint64(id)); err != nil {
		return nil, err
	}
	if args != nil {
		if err := enc.EncodeString("args"); err != nil {
			return nil, err
		}
		if err := hilEncodeArgs(enc, args); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

// hilEncodeArgs writes one args map with sorted keys (deterministic
// bytes), covering the value domain the raw legs' requests need
// (string / bool / non-negative int).
func hilEncodeArgs(enc *msgpack.Encoder, args map[string]any) error {
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if err := enc.EncodeMapLen(len(keys)); err != nil {
		return err
	}
	for _, k := range keys {
		if err := enc.EncodeString(k); err != nil {
			return err
		}
		switch v := args[k].(type) {
		case string:
			if err := enc.EncodeString(v); err != nil {
				return err
			}
		case bool:
			if err := enc.EncodeBool(v); err != nil {
				return err
			}
		case int:
			if v < 0 {
				return fmt.Errorf("hil: negative int arg %q", k)
			}
			if err := enc.EncodeUint(uint64(v)); err != nil {
				return err
			}
		default:
			return fmt.Errorf("hil: arg %q type %T outside the raw legs' domain", k, args[k])
		}
	}
	return nil
}

// uplinkFrame builds one host-to-board data frame — the uplink cargo's
// wire shape (replclient's unexported uplinkFrame mirrored so the
// single-threaded aux leg can pump without a router):
// [u32 BE len][0x02][ch=253][u32 BE seq][payload], len counting the
// type byte plus the 6-byte sub-header.
func uplinkFrame(seq uint32, payload []byte) []byte {
	f := make([]byte, 10, 10+len(payload))
	binary.BigEndian.PutUint32(f[0:4], uint32(6+len(payload)))
	f[4] = 0x02
	f[5] = 253
	binary.BigEndian.PutUint32(f[6:10], seq)
	return append(f, payload...)
}

// nextFrame reads one protocol frame off r: [u32 BE len][type][body].
// Used by the raw single-threaded legs (the detach-leak aux pump, the
// replay recorder) where no router runs; reads may split any way, so
// everything goes through io.ReadFull. A length outside 1..65536 is a
// protocol error, not a read.
func nextFrame(r io.Reader) (t byte, body []byte, err error) {
	var hdr [4]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[:]))
	if n < 1 || n > 65536 {
		return 0, nil, fmt.Errorf("hil: frame length %d outside 1..65536", n)
	}
	f := make([]byte, n)
	if _, err = io.ReadFull(r, f); err != nil {
		return 0, nil, err
	}
	return f[0], f[1:], nil
}

// decodeBoardMsg decodes one ctrl frame payload as the protocol map
// (msgpack v5) with every integer normalized to int64 — the same
// canonicalization replclient's decoder applies (the library maps each
// msgpack int family to the narrowest Go type, which would make
// int64(1) and int8(1) incomparable — fatal for reply-id pairing).
func decodeBoardMsg(payload []byte) (map[string]any, error) {
	var m map[string]any
	if err := msgpack.Unmarshal(payload, &m); err != nil {
		return nil, fmt.Errorf("hil: decode board msg: %w", err)
	}
	return hilNormalizeMap(m).(map[string]any), nil
}

// hilNormalize walks one decoded value into the protocol domain: every
// integer kind becomes int64, float32 widens to float64, containers
// are walked recursively (replclient normalize's contract, mirrored
// for the raw single-threaded legs).
func hilNormalize(v any) any {
	switch v := v.(type) {
	case int:
		return int64(v)
	case int8:
		return int64(v)
	case int16:
		return int64(v)
	case int32:
		return int64(v)
	case int64:
		return v
	case uint:
		return int64(v)
	case uint8:
		return int64(v)
	case uint16:
		return int64(v)
	case uint32:
		return int64(v)
	case uint64:
		if v <= math.MaxInt64 {
			return int64(v)
		}
		return v
	case float32:
		return float64(v)
	case []any:
		for i := range v {
			v[i] = hilNormalize(v[i])
		}
		return v
	case map[string]any:
		return hilNormalizeMap(v)
	default:
		return v
	}
}

func hilNormalizeMap(m map[string]any) any {
	for k, v := range m {
		m[k] = hilNormalize(v)
	}
	return m
}

// resultOf pulls a reply's result map out of the decoded protocol map.
func resultOf(msg map[string]any) map[string]any {
	if msg == nil {
		return nil
	}
	res, _ := msg["result"].(map[string]any)
	return res
}

// numOf reads one number field out of a decoded map in either domain:
// msgpack-decoded int64 (the board protocol) or JSON-decoded float64
// (the daemon protocol) — the legs read both.
func numOf(m map[string]any, k string) (float64, bool) {
	if m == nil {
		return 0, false
	}
	switch v := m[k].(type) {
	case int64:
		return float64(v), true
	case float64:
		return v, true
	case uint64:
		return float64(v), true
	}
	return 0, false
}

// latLineRe pins the fw's diag.lat summary line (the LAT: line —
// prefix match, no tail anchor: gc=... follows the max figure).
var latLineRe = regexp.MustCompile(`^LAT: n=(\d+) med=(\d+)us p99=(\d+)us max=(\d+)us`)

// latStats is one diag.lat summary as the hard lines read it.
type latStats struct {
	N     int64 `json:"n"`
	Med   int64 `json:"med_us"`
	P99   int64 `json:"p99_us"`
	MaxUS int64 `json:"max_us"`
}

// parseLATLine finds the first LAT: line in a diag.lat reply's out and
// reads its four figures; ok=false when no such line exists.
func parseLATLine(out string) (latStats, bool) {
	for _, ln := range strings.Split(out, "\n") {
		m := latLineRe.FindStringSubmatch(strings.TrimSpace(ln))
		if m == nil {
			continue
		}
		n, _ := strconv.ParseInt(m[1], 10, 64)
		med, _ := strconv.ParseInt(m[2], 10, 64)
		p99, _ := strconv.ParseInt(m[3], 10, 64)
		mx, _ := strconv.ParseInt(m[4], 10, 64)
		return latStats{N: n, Med: med, P99: p99, MaxUS: mx}, true
	}
	return latStats{}, false
}

// connTaskRe matches one live per-connection task name (xs_tcp1,
// xs_tcp2, ...); the bare "xs_tcp" supervisor registers without the
// accept-sequence suffix and never counts as a connection.
var connTaskRe = regexp.MustCompile(`^xs_tcp[0-9]+$`)

// countTCPConnTasks counts the live TCP connection tasks in one
// diag.stats {tasks:true} reply — the board-side connection ledger the
// relay-connload leg reads: every live connection holds exactly one
// xs_tcp<N> conn task, and transient tasks unregister themselves on
// exit, so the count is the live-connection count.
func countTCPConnTasks(tasks any) int {
	arr, ok := tasks.([]any)
	if !ok {
		return 0
	}
	n := 0
	for _, e := range arr {
		t, ok := e.(map[string]any)
		if !ok {
			continue
		}
		name, _ := t["name"].(string)
		if connTaskRe.MatchString(name) {
			n++
		}
	}
	return n
}

// transportReplayBytes strips the initiator's handshake message 1
// ([u16 BE 48][48 bytes] — exactly 50 wire bytes) off a recorded
// outgoing byte stream and answers the transport ciphertext that
// followed: the replay leg re-sends those bytes on a FRESH connection.
// ok=false when the recording does not start with the frozen msg1
// shape — an ambiguous blob is never replayed.
func transportReplayBytes(rec []byte) ([]byte, bool) {
	if len(rec) < 50 || rec[0] != 0x00 || rec[1] != 0x30 {
		return nil, false
	}
	return rec[50:], true
}

// verdictLine renders the per-leg verdict in a grep-friendly form:
// one ASCII "PASS|FAIL <name>: <detail>" line.
func verdictLine(ok bool, name, detail string) string {
	v := "FAIL"
	if ok {
		v = "PASS"
	}
	return v + " " + name + ": " + asciiLine(detail)
}

// relayBoardSelector resolves the board the stream_relay request
// names: the -boardid flag (the XUANSI_BOARD env already fed its
// default), else the -board address's host part (the daemon's exact-IP
// fallback resolves an address it can dial). No pinned default —
// nothing points at any host the caller did not name.
func relayBoardSelector(sel, boardAddr string) string {
	if sel != "" {
		return sel
	}
	if h, _, err := net.SplitHostPort(boardAddr); err == nil && h != "" {
		return h
	}
	return ""
}

// legRecord is one leg's verdict as the JSON evidence carries it (both
// scenarios share it).
type legRecord struct {
	Name   string `json:"name"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail"`
}

// writeJSONReport lands the scenario's JSON evidence in outdir as
// <prefix>-<ts>.json and prints the path. A write failure is a note,
// never a verdict change: the transcript already carries every leg.
func writeJSONReport(outdir, prefix string, v any) string {
	if outdir == "" {
		outdir = "/tmp/xuansi-hil"
	}
	if err := os.MkdirAll(outdir, 0o755); err != nil {
		fmt.Printf("  [note] json outdir %s: %v\n", outdir, err)
		return ""
	}
	path := filepath.Join(outdir, prefix+"-"+time.Now().Format("20060102-150405")+".json")
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Printf("  [note] json encode: %v\n", err)
		return ""
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		fmt.Printf("  [note] json write %s: %v\n", path, err)
		return ""
	}
	fmt.Printf("json: %s\n", path)
	return path
}

// ———————————————————————————————————————————————— the noise scenario ———

// noiseOpts carries the scenario's command-line facts.
type noiseOpts struct {
	board      string // the board's TCP endpoint, ip:port
	pskfile    string // 64-hex master key file (the value never travels)
	fw         string // the fw image the ota leg stages
	outdir     string // the JSON evidence directory
	sock       string // the running daemon's unix socket (relay legs)
	boardID    string // the daemon-side board selector (mac6/alias)
	relayToken string // the seat-window relay token (stream_relay exception)
}

// msTriple is the handshake-time leg's min/med/max record.
type msTriple struct {
	Min float64 `json:"min"`
	Med float64 `json:"med"`
	Max float64 `json:"max"`
}

// otaReceipt is the ota-over-noise leg's account.
type otaReceipt struct {
	Seconds     float64 `json:"seconds"`
	ImageBytes  int     `json:"image_bytes"`
	Slot        string  `json:"slot,omitempty"`
	StagedLen   int64   `json:"staged_len"`
	StagedSha   string  `json:"staged_sha"`
	FileSha     string  `json:"file_sha"`
	ElfSha      string  `json:"elf_sha"`
	OtaShaSeen  string  `json:"ota_sha_after_reconnect"`
	OtaShaMatch bool    `json:"ota_sha_match"`
	Confirmed   bool    `json:"confirmed"`
}

// relayLoad is the relay-connload leg's account.
type relayLoad struct {
	K          int `json:"k"`
	BoardTasks int `json:"board_live_conn_tasks"`
}

// observerErr is one observer fs.read failure's record (the board
// showed single-lane mid-window deaths that the old loop
// flattened to "1 error, then silence" — the records keep the failing
// attempt's index, its offset from the push start, the full error
// text, and whether a re-dial re-established the lane).
type observerErr struct {
	Read     int64  `json:"read"`      // 1-based index of the failed fs.read attempt
	OffsetMS int64  `json:"offset_ms"` // since the push started (0 if it had not)
	Error    string `json:"error"`
	RedialOK bool   `json:"redial_ok"`
	RedialMS int64  `json:"redial_ms,omitempty"` // the re-dial's duration (0 = not attempted)
}

// observerStat is one OTA-window observer relay's account.
type observerStat struct {
	Tag      string        `json:"tag"`
	Reads    int64         `json:"fs_reads"`
	Errors   int64         `json:"errors"`
	Last     string        `json:"last_error,omitempty"`
	Lat      *msTriple     `json:"lat_ms,omitempty"`      // per-read fs.read latency summary
	LatReads []float64     `json:"read_lat_ms,omitempty"` // per-read latencies (index = read number)
	Redials  int           `json:"redials"`               // re-dials attempted
	Records  []observerErr `json:"error_records,omitempty"`
	Stopped  string        `json:"stopped,omitempty"` // "" = ran until stop
}

// ringCapture is the pre-activate ring snapshot's account. The board
// reboots on ota.activate and the ring does not survive resets, so the
// DEATH DISCRIMINATOR — the pre-reboot instance's
// "conn xs_tcpN: transport dead (read rc=...)" line (rc -4 decrypt,
// -3 badlen, -5 short, -6 i/o incl. EOF/RST) — must be pulled before
// activate or it is lost with the reset.
type ringCapture struct {
	Method   string   `json:"method"`
	File     string   `json:"file,omitempty"`      // base name; the file sits beside the JSON
	Lines    int      `json:"lines"`               // total ring lines captured
	FirstIdx *int64   `json:"first_idx,omitempty"` // the first line's [idx]: the wrap point (older boot history already lost)
	Matched  []string `json:"matched,omitempty"`   // the discriminator-set lines (ringMatchRe)
	Err      string   `json:"error,omitempty"`     // honest failure record (never aborts the leg)
}

// noiseReport is the scenario's JSON evidence shape.
type noiseReport struct {
	Scenario    string         `json:"scenario"`
	Started     string         `json:"started"`
	Board       string         `json:"board"`
	PskID       string         `json:"psk_id"`
	FwBuild     string         `json:"fw_build,omitempty"`
	ProtocolVer int64          `json:"protocol_ver,omitempty"`
	Handshake   *msTriple      `json:"handshake_ms,omitempty"`
	DiagLat     *latStats      `json:"diag_lat,omitempty"`
	Throughput  float64        `json:"throughput_kbs,omitempty"`
	OTA         *otaReceipt    `json:"ota,omitempty"`
	RelayLoad   *relayLoad     `json:"relay_connload,omitempty"`
	Observers   []observerStat `json:"ota_observers,omitempty"`
	Ring        *ringCapture   `json:"ota_ring_capture,omitempty"`
	Legs        []legRecord    `json:"legs"`
	Verdict     string         `json:"verdict"`
}

// noiseRun is one scenario execution's state.
type noiseRun struct {
	h    *harness
	opts noiseOpts
	psk  [32]byte

	started     time.Time
	legs        []legRecord
	fwBuild     string
	protocolVer int64

	handshake *msTriple
	lat       *latStats
	tput      float64
	ota       *otaReceipt
	rload     *relayLoad
	observers []observerStat
	ring      *ringCapture
}

// pskIDHex answers the public psk_id fingerprint as hex (SHA-256 of
// the PSK, first 4 bytes — the same id the board's sec.psk_status
// reports; not key material).
func pskIDHex(psk [32]byte) string {
	id := replclient.PSKID(psk)
	return hex.EncodeToString(id[:])
}

func runNoise(o noiseOpts) int {
	h := &harness{}
	if o.board == "" {
		return envMissing(h, "noise", "-board", "the board's TCP endpoint, ip:port")
	}
	if o.pskfile == "" {
		return envMissing(h, "noise", "-pskfile", "the 64-hex master key file")
	}
	if o.fw == "" {
		return envMissing(h, "noise", "-fw", "the fw image the ota-over-noise leg stages")
	}
	master, err := readPSKMaster(o.pskfile)
	if err != nil {
		h.check(false, err.Error())
		return h.finish("noise")
	}
	psk, err := replclient.DerivePSK(master[:])
	clear(master[:])
	if err != nil {
		h.check(false, "DerivePSK: "+err.Error())
		return h.finish("noise")
	}

	r := &noiseRun{h: h, opts: o, psk: psk, started: time.Now()}
	token := "unset"
	if o.relayToken != "" {
		token = "set"
	}
	fmt.Printf("=== noise acceptance HIL - %s ===\n", r.started.Format(time.RFC3339))
	fmt.Printf("board: %s  pskfile: %s (the value never travels)  psk_id: %s\n",
		o.board, o.pskfile, pskIDHex(psk))
	fmt.Printf("fw image: %s  outdir: %s\n", o.fw, o.outdir)
	fmt.Printf("daemon (relay legs): sock=%s board=%s relay_token=%s\n",
		orDash(o.sock), orDash(relayBoardSelector(o.boardID, o.board)), token)

	r.legHandshakeTime()
	r.legWrongPSK()
	r.legGarbage()
	r.legTruncated()
	r.legReplay()
	r.legObserver()
	r.legPlaintext()
	r.legOTA()
	r.legRelayConnload()
	r.legDiagLatRelay()
	r.legThroughput()
	return r.finish()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// leg records one leg's verdict: the greppable ASCII verdict line, the
// harness counter, and the JSON entry. The noise and detachleak
// scenarios count every verdict through their leg records — notes are
// sub-evidence, never counted.
func (r *noiseRun) leg(name string, pass bool, detail string) {
	fmt.Println(verdictLine(pass, name, detail))
	r.legs = append(r.legs, legRecord{Name: name, Pass: pass, Detail: asciiLine(detail)})
	if pass {
		r.h.pass++
	} else {
		r.h.fail++
		r.h.failures = append(r.h.failures, name)
	}
}

func (r *noiseRun) finish() int {
	code := r.h.finish("noise")
	verdict := "FAIL"
	if r.h.fail == 0 {
		verdict = "PASS"
	}
	rep := noiseReport{
		Scenario:    "noise",
		Started:     r.started.Format(time.RFC3339),
		Board:       r.opts.board,
		PskID:       pskIDHex(r.psk),
		FwBuild:     r.fwBuild,
		ProtocolVer: r.protocolVer,
		Handshake:   r.handshake,
		DiagLat:     r.lat,
		Throughput:  r.tput,
		OTA:         r.ota,
		RelayLoad:   r.rload,
		Observers:   r.observers,
		Ring:        r.ring,
		Legs:        r.legs,
		Verdict:     verdict,
	}
	writeJSONReport(r.opts.outdir, "noise", &rep)
	fmt.Printf("VERDICT: %s\n", verdict)
	return code
}

func (r *noiseRun) dialOpts() replclient.DialOpts {
	return replclient.DialOpts{Log: dialLog, HandshakeTimeout: 6 * time.Second}
}

// provider answers the derived PSK for any board selector — the HIL
// holds one key, the file it was told to read.
func (r *noiseRun) provider() replclient.PSKProvider {
	return func(string) ([32]byte, error) { return r.psk, nil }
}

// dialClient dials a full routed Noise client and hellos it.
func (r *noiseRun) dialClient(name string, observer bool) (*replclient.Client, *replclient.HelloInfo, error) {
	c, err := replclient.DialTCPNoise(r.opts.board, r.dialOpts(), name, r.provider())
	if err != nil {
		return nil, nil, err
	}
	hi, err := c.Hello(observer, name)
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	if r.fwBuild == "" {
		r.fwBuild, r.protocolVer = hi.FwBuild, hi.ProtocolVer
	}
	return c, hi, nil
}

// ———————————————————————————————— legs: dials and negative probes ———

func (r *noiseRun) legHandshakeTime() {
	const n = 10
	const budgetMS = 1000.0
	var ms []float64
	bad := ""
	for i := 0; i < n; i++ {
		t0 := time.Now()
		link, err := replclient.DialTCPNoiseLink(r.opts.board, r.dialOpts(), r.psk)
		dt := time.Since(t0)
		if err != nil {
			bad = fmt.Sprintf("dial %d: %v", i+1, err)
			continue
		}
		link.Close()
		ms = append(ms, float64(dt.Microseconds())/1000)
	}
	if bad != "" || len(ms) != n {
		r.leg("handshake-time", false, fmt.Sprintf("%d/%d dials handshook (%s)", len(ms), n, bad))
		return
	}
	sort.Float64s(ms)
	r.handshake = &msTriple{Min: ms[0], Med: ms[n/2], Max: ms[n-1]}
	over := 0
	for _, v := range ms {
		if v > budgetMS {
			over++
		}
	}
	r.leg("handshake-time", over == 0,
		fmt.Sprintf("%d DialTCPNoiseLink dials: min=%.0fms med=%.0fms max=%.0fms (budget %.0fms each, %d over)", n, ms[0], ms[n/2], ms[n-1], budgetMS, over))
}

func (r *noiseRun) legWrongPSK() {
	// A deliberately fake key (the unit tests' own fake material, never
	// a real one): its psk_id matches none of the board's slots, so the
	// responder closes right after message 1 — the no-slot close shape
	// (ErrPeerClosed, nothing back). The AEAD shape (ErrPSKMismatch)
	// fires only when a message 2 arrives and fails verification. The
	// daemon's own routing layer folds exactly this pair into the
	// psk-mismatch verdict (secdial.go dialBoardLink), so both shapes
	// are "the wrong key was rejected" — the detail names which fired.
	fake, err := replclient.DerivePSK(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		r.leg("wrong-psk-rejected", false, "derive fake key: "+err.Error())
		return
	}
	_, werr := replclient.DialTCPNoiseLink(r.opts.board, r.dialOpts(), fake)
	shape := "aead-verify"
	if errors.Is(werr, replclient.ErrPeerClosed) {
		shape = "no-slot close"
	}
	rejected := werr != nil &&
		(errors.Is(werr, replclient.ErrPSKMismatch) || errors.Is(werr, replclient.ErrPeerClosed))

	// the board still admits the correct key right after the refusal
	// (the failed attempt wedges nothing).
	c, hi, cerr := r.dialClient("noise-hil-afterwrong", false)
	admitted := false
	if cerr == nil {
		logHello("afterwrong", hi)
		admitted = hi.Role == "controller" || hi.Role == "observer"
		c.Close()
	}
	r.leg("wrong-psk-rejected", rejected && admitted,
		fmt.Sprintf("wrong-key dial rejected (%s; %v) — correct key still admitted=%v", shape, werr, admitted))
}

// rawProbe dials the board raw, writes the probe bytes, and waits for
// the close the channel contract promises: EOF (or a reset) within
// bound with ZERO bytes back. The negative legs share it.
func rawProbe(board string, probe []byte, bound time.Duration) (time.Duration, bool, string) {
	d := net.Dialer{Timeout: bound}
	conn, err := d.Dial("tcp", board)
	if err != nil {
		return 0, false, "dial: " + err.Error()
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(bound)); err != nil {
		return 0, false, "set deadline: " + err.Error()
	}
	t0 := time.Now()
	if _, err := conn.Write(probe); err != nil {
		return time.Since(t0), false, "write probe: " + err.Error()
	}
	buf := make([]byte, 4096)
	n, rerr := conn.Read(buf)
	elapsed := time.Since(t0)
	if n > 0 {
		return elapsed, false, fmt.Sprintf("%d bytes came back (want zero)", n)
	}
	if rerr == nil {
		return elapsed, false, "read returned neither bytes nor a close"
	}
	if errors.Is(rerr, os.ErrDeadlineExceeded) {
		return elapsed, false, fmt.Sprintf("no close within %v", bound)
	}
	return elapsed, true, fmt.Sprintf("closed after %v, zero bytes back (%v)", elapsed.Round(time.Millisecond), rerr)
}

func (r *noiseRun) legGarbage() {
	probe := make([]byte, 100)
	if _, err := crand.Read(probe); err != nil {
		r.leg("garbage-rejected", false, "random probe: "+err.Error())
		return
	}
	_, ok, d := rawProbe(r.opts.board, probe, 6*time.Second)
	r.leg("garbage-rejected", ok, "100B random probe: "+d)
}

func (r *noiseRun) legTruncated() {
	// The frozen handshake message 1 header ([u16 BE 48]) with only 10
	// body bytes: the responder waits its remaining handshake budget
	// for the missing 38 bytes, then closes — within the 6s bound.
	probe := make([]byte, 0, 12)
	probe = append(probe, 0x00, 0x30)
	probe = append(probe, make([]byte, 10)...)
	_, ok, d := rawProbe(r.opts.board, probe, 6*time.Second)
	r.leg("truncated-rejected", ok, "[u16 48]+10B probe: "+d)
}

func (r *noiseRun) legPlaintext() {
	// A well-formed PLAINTEXT hello frame — exactly what a legacy
	// client would send. The Noise responder reads the frame's first
	// two bytes as the message-1 length (0x0000), refuses, closes.
	payload, err := requestPayload("hello", 1, map[string]any{"client": "noise-hil-plain"})
	if err != nil {
		r.leg("plaintext-rejected", false, "encode hello: "+err.Error())
		return
	}
	probe, err := ctrlFrame(payload)
	if err != nil {
		r.leg("plaintext-rejected", false, "frame hello: "+err.Error())
		return
	}
	_, ok, d := rawProbe(r.opts.board, probe, 6*time.Second)
	r.leg("plaintext-rejected", ok, "plaintext hello frame: "+d)
}

func (r *noiseRun) legReplay() {
	// Record one live session's outgoing bytes (the handshake plus one
	// op frame) through a tee around the raw connection, then replay
	// the TRANSPORT ciphertext (everything after message 1) on a fresh
	// connection.
	conn, err := net.DialTimeout("tcp", r.opts.board, 6*time.Second)
	if err != nil {
		r.leg("replay-transport-rejected", false, "record session dial: "+err.Error())
		return
	}
	tee := &teeConn{Conn: conn}
	link, err := replclient.NewNoiseLink(tee, r.psk, r.dialOpts())
	if err != nil {
		conn.Close()
		r.leg("replay-transport-rejected", false, "record session handshake: "+err.Error())
		return
	}
	// The op is a 27-byte ping request (its 32-byte ctrl frame seals to
	// exactly 48 ciphertext bytes — a message-1-shaped blob, so the
	// replay walks the responder's deepest rejection path: the slot
	// AEAD check, not the length check). The pad keeps the size exact.
	ping, err := requestPayload("ping", 1, map[string]any{"pad": "012"})
	if err != nil {
		link.Close()
		r.leg("replay-transport-rejected", false, "encode ping: "+err.Error())
		return
	}
	f, err := ctrlFrame(ping)
	if err != nil {
		link.Close()
		r.leg("replay-transport-rejected", false, "frame ping: "+err.Error())
		return
	}
	if _, err := link.Write(f); err != nil {
		link.Close()
		r.leg("replay-transport-rejected", false, "write ping: "+err.Error())
		return
	}
	// bound the ping reply wait (the handshake itself was bounded by the
	// dial opts): a silent board fails the leg honestly, never hangs it
	if derr := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); derr != nil {
		link.Close()
		r.leg("replay-transport-rejected", false, "deadline: "+derr.Error())
		return
	}
	_, body, rerr := nextFrame(link)
	if rerr == nil {
		if msg, derr := decodeBoardMsg(body); derr == nil {
			r.h.note("record-session ping reply: id=%v", msg["id"])
		}
	}
	link.Close()

	transport, okShape := transportReplayBytes(tee.w.Bytes())
	if !okShape {
		r.leg("replay-transport-rejected", false, "the recording lacks the frozen msg1 prefix — refusing to replay an ambiguous blob")
		return
	}
	_, ok, d := rawProbe(r.opts.board, transport, 6*time.Second)
	r.leg("replay-transport-rejected", ok,
		fmt.Sprintf("%dB of recorded transport ciphertext on a fresh connection: %s", len(transport), d))
}

// teeConn copies every written byte into w while proxying the
// connection — the replay leg's recorder (the outgoing handshake plus
// the transport ciphertext).
type teeConn struct {
	net.Conn
	w bytes.Buffer
}

func (t *teeConn) Write(p []byte) (int, error) {
	n, err := t.Conn.Write(p)
	if n > 0 {
		t.w.Write(p[:n])
	}
	return n, err
}

func (r *noiseRun) legObserver() {
	ctl, chi, err := r.dialClient("noise-hil-ctl", false)
	if err != nil {
		r.leg("observer-handshakes", false, "controller dial: "+err.Error())
		return
	}
	defer ctl.Close()
	logHello("ctl", chi)
	ctlOK := chi.Role == "controller"

	// While the controller lives: a second connection handshakes and
	// hellos as observer, and a third's plain hello is DEMOTED to
	// observer (the arbitration holds — the slot never leaks).
	obs, ohi, oerr := r.dialClient("noise-hil-obs", true)
	obsOK := false
	if oerr == nil {
		logHello("obs", ohi)
		obsOK = ohi.Role == "observer"
		obs.Close()
	} else {
		r.h.note("observer dial: %v", oerr)
	}
	dem, dhi, derr := r.dialClient("noise-hil-demoted", false)
	demOK := false
	if derr == nil {
		logHello("demoted", dhi)
		demOK = dhi.Role == "observer"
		dem.Close()
	} else {
		r.h.note("demoted dial: %v", derr)
	}
	r.leg("observer-handshakes", ctlOK && obsOK && demOK,
		fmt.Sprintf("controller=%v observer-requested=%v plain-hello-demoted=%v (three Noise handshakes on one slot)", ctlOK, obsOK, demOK))
}

// ————————————————————————————————————— legs: relay + ota + tput ———

// relayLink adapts one daemon relay connection to replclient's Link:
// after the stream_relay reply the daemon pumps the board's frame
// stream verbatim (the Noise hop is the daemon's own board-side link).
type relayLink struct{ conn net.Conn }

func (l relayLink) Read(p []byte) (int, error)  { return l.conn.Read(p) }
func (l relayLink) Write(p []byte) (int, error) { return l.conn.Write(p) }
func (l relayLink) Close() error                { return l.conn.Close() }
func (l relayLink) Kind() string                { return "tcp" }

// relayLane is one live stream_relay session: the daemon unix socket
// after the hand-off, with a replclient client riding it.
type relayLane struct {
	conn net.Conn
	c    *replclient.Client
	tag  string
}

func (l *relayLane) close() {
	if l != nil {
		l.c.Close()
	}
}

// dialRelay opens one stream_relay through the running daemon: the
// request line is {"type":"stream_relay","id":1,"board":<selector>,
// "transport":"tcp","relay_token":<token-or-omitted>} — exactly the
// internal/server/relay.go contract. On success the connection is a
// raw byte pipe to the board and a client rides it; a refusal is a
// note and a nil (the calling leg fails on its own verdict).
func (r *noiseRun) dialRelay(tag string) *relayLane {
	sock := r.opts.sock
	sel := relayBoardSelector(r.opts.boardID, r.opts.board)
	if sock == "" {
		r.h.note("[relay %s] unavailable: -sock / XUANSI_SOCK not set (the relay legs need the running daemon)", tag)
		return nil
	}
	if sel == "" {
		r.h.note("[relay %s] unavailable: no board selector (-boardid / XUANSI_BOARD / -board host)", tag)
		return nil
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		r.h.note("[relay %s] dial daemon sock %s: %v", tag, sock, err)
		return nil
	}
	req := server.Request{Type: "stream_relay", ID: 1, Board: sel, Transport: "tcp", RelayToken: r.opts.relayToken}
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		conn.Close()
		r.h.note("[relay %s] deadline: %v", tag, err)
		return nil
	}
	if err := server.WriteMsg(conn, &req); err != nil {
		conn.Close()
		r.h.note("[relay %s] write stream_relay: %v", tag, err)
		return nil
	}
	frame, err := server.ReadFrame(conn)
	if err != nil {
		conn.Close()
		r.h.note("[relay %s] read reply: %v", tag, err)
		return nil
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		r.h.note("[relay %s] clear deadline: %v", tag, err)
		return nil
	}
	var rep server.Reply
	if err := json.Unmarshal(frame, &rep); err != nil {
		conn.Close()
		r.h.note("[relay %s] decode reply: %v", tag, err)
		return nil
	}
	if rep.Error != nil {
		conn.Close()
		r.h.note("[relay %s] refused: %s", tag, rep.Error.Error())
		return nil
	}
	res, _ := rep.Result.(map[string]any)
	r.h.note("[relay %s] board=%s transport=%s sec=%s", tag, strField(res, "board"), strField(res, "transport"), strField(res, "sec"))
	return &relayLane{conn: conn, c: replclient.NewClient(relayLink{conn: conn}), tag: tag}
}

// ————————————————————————— the relay legs' bounded wait ———

// errRelayConfig marks a NON-waitable failure (an unset daemon socket,
// an empty board selector): the wait fails the leg on the first
// attempt — zero sleeps, zero retries — the fail-fast these legs had
// before the wait existed (a configuration error must not burn the
// whole ceiling on retries). Only genuine daemon refusals (an endpoint
// not yet re-acquired after a reboot, a busy window) are retryable.
var errRelayConfig = errors.New("relay configuration error")

// relayWait carries the bounded relay-precondition wait's knobs: the
// total ceiling, the first backoff (doubling per refusal up to
// backoffMax), and the injected clock/sleep seams (the host tests
// drive both; production uses time.Now / time.Sleep).
type relayWait struct {
	ceiling    time.Duration
	backoff    time.Duration
	backoffMax time.Duration
	now        func() time.Time
	sleep      func(time.Duration)
}

// relayWaitDefaults names the wait's documented values: ceiling 90s —
// the worst-case autonomous recovery is ~6s of board boot (listener
// and mDNS advertise up ~5.5s after reset, per the ring capture)
// plus up to one full daemon discovery re-sweep tick (the 30s default
// cadence) plus the sweep's ~3s browse budget ≈ 39s, so 90s holds
// >2x that margin and still absorbs a slow flash-verify boot with
// wifi re-association and DHCP renewal; backoff 500ms doubling,
// capped at 5s (the refusal is answered by the daemon before any
// board dial, so every attempt costs only the unix socket — the wait
// never touches the board).
func relayWaitDefaults() relayWait {
	return relayWait{
		ceiling:    90 * time.Second,
		backoff:    500 * time.Millisecond,
		backoffMax: 5 * time.Second,
		now:        time.Now,
		sleep:      time.Sleep,
	}
}

// waitRelayReady dials until a relay establishes or the ceiling
// expires — the bounded precondition the relay legs that run right
// after the OTA leg's reboot apply before their substantive part (the
// daemon may not have re-acquired the board's TCP endpoint yet; it
// recovers on its own via the periodic discovery re-sweep). The
// answer: the lane (nil on timeout), the attempt count, the elapsed
// time, the last error (nil on success), and ok. A configuration
// error (errRelayConfig, wrapped by the dialer) fails immediately —
// one attempt, zero sleeps, zero retries. The elapsed time never
// exceeds the ceiling: the final backoff is trimmed to what remains.
func waitRelayReady(w relayWait, dial func() (*relayLane, error)) (*relayLane, int, time.Duration, error, bool) {
	attempts := 0
	var last error
	t0 := w.now()
	deadline := t0.Add(w.ceiling)
	bo := w.backoff
	for {
		attempts++
		lane, err := dial()
		if err == nil {
			return lane, attempts, w.now().Sub(t0), nil, true
		}
		if errors.Is(err, errRelayConfig) {
			return nil, attempts, w.now().Sub(t0), err, false
		}
		last = err
		rem := deadline.Sub(w.now())
		if rem <= 0 {
			return nil, attempts, w.now().Sub(t0), last, false
		}
		if bo > rem {
			bo = rem // the last backoff only spends what remains
		}
		w.sleep(bo)
		if bo < w.backoffMax {
			bo *= 2
			if bo > w.backoffMax {
				bo = w.backoffMax
			}
		}
	}
}

// relayDialer adapts dialRelay's nil answer into the error the wait
// carries, and classifies the two configuration gaps as unwaitable
// (an unset socket or an empty board selector used to burn the whole
// ceiling on a retry loop that could never succeed).
// dialRelay itself stays untouched — its own "unavailable" notes keep
// serving the OTA leg's direct dial sites; the daemon's verbatim
// refusal text rides dialRelay's [relay …] notes for every attempt.
func (r *noiseRun) relayDialer(tag string) func() (*relayLane, error) {
	return func() (*relayLane, error) {
		if r.opts.sock == "" {
			return nil, fmt.Errorf("%w: -sock / XUANSI_SOCK not set (the relay legs need the running daemon)", errRelayConfig)
		}
		if relayBoardSelector(r.opts.boardID, r.opts.board) == "" {
			return nil, fmt.Errorf("%w: no board selector (-boardid / XUANSI_BOARD / -board host)", errRelayConfig)
		}
		if nl := r.dialRelay(tag); nl != nil {
			return nl, nil
		}
		return nil, fmt.Errorf("stream_relay did not establish (the refusal rides the [relay %s] notes)", tag)
	}
}

// relayWaitDetail shapes the wait's FAIL line — a grep-friendly
// evidence format pinned by TestRelayWaitDetail: the expiry form names
// the ceiling, the attempt count, the elapsed time and the last
// refusal (which points at the [relay …] notes carrying the daemon's
// verbatim reason); a configuration error names the unwaitable reason
// with the not-retried mark.
func relayWaitDetail(ceiling time.Duration, attempts int, elapsed time.Duration, err error) string {
	if errors.Is(err, errRelayConfig) {
		return fmt.Sprintf("relay unavailable (not retried): %s", err)
	}
	return fmt.Sprintf("relay not ready within %s: %d attempts in %.1fs; last: %s", ceiling, attempts, elapsed.Seconds(), err)
}

// relayReadyNote shapes the evidence note emitted when the wait
// actually waited (attempts > 1) — pinned by TestRelayWaitDetail. A
// zero-refusal establishment reads exactly as today (no note).
func relayReadyNote(elapsed time.Duration, attempts int) string {
	return fmt.Sprintf("relay ready after %.1fs (%d attempts)", elapsed.Seconds(), attempts)
}

// waitFirstRelay is the relay legs' bounded precondition: wait until a
// relay CAN be established, then hand the lane to the leg — the leg
// itself then judges exactly what it judged before (a precondition,
// never a loosened verdict). A ceiling expiry fails the leg loudly
// with the elapsed time, the attempt count and the last refusal
// (relayWaitDetail); a configuration error fails immediately, zero
// sleeps.
func (r *noiseRun) waitFirstRelay(leg, tag string) *relayLane {
	w := relayWaitDefaults()
	lane, attempts, elapsed, err, ok := waitRelayReady(w, r.relayDialer(tag))
	if !ok {
		r.leg(leg, false, relayWaitDetail(w.ceiling, attempts, elapsed, err))
		return nil
	}
	if attempts > 1 {
		r.h.note("%s", relayReadyNote(elapsed, attempts))
	}
	return lane
}

// errObserverStopped marks a re-dial cut short by the scenario's own
// stop — not a board behavior, so it never becomes a stop reason.
var errObserverStopped = errors.New("stopped by the scenario")

// observerBackoff paces the re-dial after a lane death (a var so the
// host tests can shrink it).
var observerBackoff = 300 * time.Millisecond

// maxObserverRedials bounds one observer's lane re-establishments.
const maxObserverRedials = 5

// observerLoop fs.reads the fixture until stop closes — the "AEAD over
// the PSRAM buffers survives the flash-write window" pin: reads keep
// flowing while the OTA push writes flash. An Op error no
// longer ends the observer (the board showed single-lane mid-window
// deaths that the old first-error return flattened into "1 error, then
// silence" — no evidence for the remaining window). Each failure is
// recorded (the failing attempt's index, its offset from the push
// start, the full error text), the lane is re-established through
// redial (at most maxObserverRedials per observer, each attempt bound
// by the dial's own timeouts), and the reading continues; per-read
// latencies are summarized into st. stop is checked between ops,
// during the backoff, and at the re-dial's stage boundaries. The loop
// owns its lane: the old lane is closed at the error, the current one
// on exit. st is written only by this goroutine and read after
// wg.Wait.
func observerLoop(lane *relayLane, stop <-chan struct{}, st *observerStat,
	start *atomic.Int64, redial func(<-chan struct{}) (*relayLane, error)) {

	lats := make([]float64, 0, 64)
	redials := 0
	defer func() {
		st.Lat = latSummaryMS(lats)
		st.LatReads = lats
		st.Redials = redials
	}()
	defer func() { lane.close() }() // the closure reads the variable at exit

	for {
		select {
		case <-stop:
			return
		default:
		}
		ops := st.Reads + st.Errors + 1 // this attempt's 1-based index
		t0 := time.Now()
		_, err := lane.c.Op(context.Background(), "fs.read", map[string]any{"path": "/lua/noise-fix.tmp"})
		if err == nil {
			st.Reads++
			lats = append(lats, float64(time.Since(t0).Microseconds())/1000.0)
			continue
		}
		// the failure record: index, offset from the push start, full text
		off := int64(0)
		if pn := start.Load(); pn > 0 {
			off = (time.Now().UnixNano() - pn) / int64(time.Millisecond)
		}
		st.Errors++
		st.Last = err.Error()
		st.Records = append(st.Records, observerErr{Read: ops, OffsetMS: off, Error: err.Error()})
		rec := &st.Records[len(st.Records)-1]
		lane.close() // the dead lane leaves now
		if redials >= maxObserverRedials {
			st.Stopped = "redials exhausted"
			return
		}
		select {
		case <-stop:
			return // the record stands, its re-dial not attempted
		case <-time.After(observerBackoff):
		}
		redials++
		t1 := time.Now()
		nl, rerr := redial(stop)
		rec.RedialMS = time.Since(t1).Milliseconds()
		rec.RedialOK = rerr == nil
		if rerr != nil {
			if errors.Is(rerr, errObserverStopped) {
				return // the scenario's own stop, not a board behavior
			}
			st.Stopped = "re-dial failed: " + rerr.Error()
			return
		}
		lane = nl
	}
}

// latSummaryMS answers the min/median/max of one lane's per-read
// latencies (nil for none). The median is the middle value, or the
// mean of the two central values for an even count; the input is
// copied, not sorted in place.
func latSummaryMS(lats []float64) *msTriple {
	if len(lats) == 0 {
		return nil
	}
	s := append([]float64(nil), lats...)
	sort.Float64s(s)
	med := s[len(s)/2]
	if len(s)%2 == 0 {
		med = (s[len(s)/2-1] + s[len(s)/2]) / 2
	}
	return &msTriple{Min: s[0], Med: med, Max: s[len(s)-1]}
}

// observerVerdict is the leg's UNCHANGED criterion (the instrumentation
// only records the failure, it never relaxes the bar): every observer
// read at least once AND the total error count is zero. A lane that
// never established carries Errors=1, so the dial-failure path fails
// exactly the way it always did.
func observerVerdict(stats []observerStat) bool {
	for i := range stats {
		if stats[i].Tag == "" {
			continue // never started (no tag assigned)
		}
		if stats[i].Reads == 0 || stats[i].Errors > 0 {
			return false
		}
	}
	return true
}

// trimDetail clips a free-form error text for a verdict line (the full
// text rides the JSON error records).
func trimDetail(s string) string {
	s = asciiLine(s)
	if len(s) > 72 {
		s = s[:72] + "..."
	}
	return s
}

// observerDetail shapes the ota-over-noise verdict's observer segment:
// per-lane reads, per-lane errors, the first error's offset and
// (trimmed) text, the re-dial outcome, and the ring-capture file name.
func observerDetail(stats []observerStat, ring *ringCapture) string {
	var rs, es []string
	redials, redialOK := 0, 0
	var first *observerErr
	for i := range stats {
		rs = append(rs, strconv.FormatInt(stats[i].Reads, 10))
		es = append(es, strconv.FormatInt(stats[i].Errors, 10))
		redials += stats[i].Redials
		for j := range stats[i].Records {
			rec := &stats[i].Records[j]
			if rec.RedialOK {
				redialOK++
			}
			if first == nil || rec.OffsetMS < first.OffsetMS {
				first = rec
			}
		}
	}
	seg := fmt.Sprintf("observers reads=%s errs=%s", strings.Join(rs, "/"), strings.Join(es, "/"))
	if first != nil {
		seg += fmt.Sprintf("; first err @%dms: %s; redials %d ok=%d", first.OffsetMS, trimDetail(first.Error), redials, redialOK)
	} else {
		seg += " (zero errors)"
	}
	for i := range stats {
		if stats[i].Stopped != "" {
			seg += "; " + stats[i].Tag + " stopped: " + trimDetail(stats[i].Stopped)
		}
	}
	switch {
	case ring == nil:
		seg += "; ring=not captured"
	default:
		seg += "; ring=" + ring.File
		if ring.Err != "" {
			seg += " (capture failed: " + trimDetail(ring.Err) + ")"
		}
	}
	return seg
}

// ringMatchRe is the discriminator set the JSON keeps from a captured
// ring: the transport-dead rc codes (who closed the lane), the noise
// handshake/failure lines, the ota staging lines, the per-connection
// accept/close lines, and cap refusals.
var ringMatchRe = regexp.MustCompile(`transport dead|noise:|ota:|tcp: conn|refuse`)

func ringMatches(lines []string) []string {
	var out []string
	for _, l := range lines {
		if ringMatchRe.MatchString(l) {
			out = append(out, l)
		}
	}
	return out
}

// firstRingIdx parses the leading "[idx]" of a captured ring line —
// the idx space is the boot's monotonic write counter, so the first
// line's idx shows how much of the boot's history the 512-entry ring
// wrapped out.
func firstRingIdx(lines []string) *int64 {
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "[") {
		return nil
	}
	end := strings.IndexByte(lines[0], ']')
	if end < 0 {
		return nil
	}
	n, err := strconv.ParseInt(lines[0][1:end], 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

// capturePreActivateRing lands the pre-reboot instance's whole
// surviving ring in a side file next to the JSON. The capture
// discipline: ONE capture through the controller connection AFTER
// the observers stopped and BEFORE ota.status/ota.activate — no third
// relay lane, so the board's connection count and traffic during the
// push window stay exactly what they were. The wrap arithmetic that
// makes this sound (the ring holds 512 PSRAM entries, 80 chars each;
// log.read pages 256 lines per frame, the cursor continues with the
// reply's next): a discriminator line can only be lost if 512+ lines
// FOLLOW it, but the whole window logs ~17 lines (uplink open +
// fs: write_part/commit for the 16KB fixture, ota begin + staged, two
// relay conns' accept/handshake/hello, the closes, the fs: rm) and the
// instrumented worst case — one death per redial, 5 re-dials per
// observer, 4 lines per re-dialed conn — stays under ~60. The
// 64-entry fallback ring (PSRAM alloc failure) announces itself with
// its own boot line and the first line's [idx], so the capture is
// self-describing. A capture failure is recorded honestly and never
// aborts the leg before activate.
func capturePreActivateRing(c *replclient.Client, outdir string, bootEpoch uint32) *ringCapture {
	method := "log.read paged from since=0 on the controller connection (the full surviving ring, frames of at most 256 lines)"
	rc := &ringCapture{Method: method}
	if outdir == "" {
		outdir = "/tmp/xuansi-hil"
	}
	if err := os.MkdirAll(outdir, 0o755); err != nil {
		rc.Err = "outdir: " + err.Error()
		return rc
	}
	path := filepath.Join(outdir, "noise-ring-"+time.Now().Format("20060102-150405")+".txt")
	var lines []string
	since := uint32(0)
	pages := 0
	for pages < 8 { // a full 512-entry ring is 2 frames; 8 is a defensive bound
		pages++
		res, err := c.Op(context.Background(), "log.read", map[string]any{"since": since})
		if err != nil {
			rc.Err = fmt.Sprintf("log.read (since=%d): %v", since, err)
			break
		}
		got := 0
		if arr, ok := res["lines"].([]any); ok {
			for _, e := range arr {
				if s, ok := e.(string); ok {
					lines = append(lines, s)
					got++
				}
			}
		}
		if got == 0 {
			break // the empty window ends the paging (zero gap, zero repeat)
		}
		next, ok := numOf(res, "next")
		if !ok {
			rc.Err = fmt.Sprintf("log.read reply: no next cursor (page %d)", pages)
			break
		}
		if pages > 1 && uint32(next) <= since {
			break // no cursor progress — defensive
		}
		since = uint32(next)
	}
	rc.Lines = len(lines)
	rc.FirstIdx = firstRingIdx(lines)
	rc.Matched = ringMatches(lines)
	rc.File = filepath.Base(path)

	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n", method)
	fmt.Fprintf(&b, "# boot_epoch=%d (the staged-phase connection's hello) captured=%s pages=%d lines=%d\n",
		bootEpoch, time.Now().Format(time.RFC3339), pages, len(lines))
	if rc.Err != "" {
		fmt.Fprintf(&b, "# capture FAILED: %s\n", rc.Err)
	}
	for _, l := range lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	if werr := os.WriteFile(path, []byte(b.String()), 0o644); werr != nil {
		if rc.Err != "" {
			rc.Err += "; "
		}
		rc.Err += "file write: " + werr.Error()
		rc.File = ""
	}
	return rc
}

// returnedAfterReboot reports whether one post-activate hello proves
// the board actually came back: the hello's boot_epoch must be
// strictly greater than the pre-activate connection's. A completed
// handshake alone proves nothing — ota.activate's acknowledgement is
// followed by the reset a moment later, and in that window the
// PRE-REBOOT instance still accepts dials and completes handshakes
// (the board evidence: the "return" dial and the reconnect hello both
// landed on the old instance; the fresh boot's listener never recorded
// either source port). The epoch is the board's NVS-persistent boot
// counter, so a fresh boot always reports a strictly higher one.
func returnedAfterReboot(beforeEpoch uint32, hi *replclient.HelloInfo) bool {
	return hi != nil && hi.BootEpoch > beforeEpoch
}

// pollBoardReturn waits for the board to actually come back after
// ota.activate. Each iteration runs dial (the dial does the Noise
// handshake AND the hello); only returnedAfterReboot's verdict — a
// hello whose boot_epoch is strictly greater than beforeEpoch — ends
// the wait. A dial error during the window is the EXPECTED race with
// the reset (the old instance dying mid-handshake, the listener down
// while the board boots): it is retried after backoff, each attempt
// bounded by the dial's own timeouts, the whole wait by ceiling. The
// answer: the returned connection (the caller owns its close), its
// hello, the attempt count, the last observation note, and ok=false
// when the ceiling expired without a higher-epoch hello.
func pollBoardReturn(dial func() (*replclient.Client, *replclient.HelloInfo, error), beforeEpoch uint32, ceiling, backoff time.Duration) (*replclient.Client, *replclient.HelloInfo, int, string, bool) {
	deadline := time.Now().Add(ceiling)
	attempts := 0
	last := "no attempt made"
	for time.Now().Before(deadline) {
		attempts++
		c, hi, err := dial()
		if err != nil {
			last = err.Error()
			time.Sleep(backoff)
			continue
		}
		if returnedAfterReboot(beforeEpoch, hi) {
			return c, hi, attempts, fmt.Sprintf("hello boot_epoch=%d > %d", hi.BootEpoch, beforeEpoch), true
		}
		last = fmt.Sprintf("hello boot_epoch=%d, want > %d (the pre-activate instance still answering)", hi.BootEpoch, beforeEpoch)
		c.Close()
		time.Sleep(backoff)
	}
	return nil, nil, attempts, last, false
}

func (r *noiseRun) legOTA() {
	bin, err := os.ReadFile(r.opts.fw)
	if err != nil {
		r.leg("ota-over-noise", false, "read -fw image: "+err.Error())
		return
	}
	desc, err := ota.ParseAppDesc(bin)
	if err != nil {
		r.leg("ota-over-noise", false, "parse image: "+err.Error())
		return
	}
	fileSHA := sha256Hex(bin)
	ctx := context.Background()

	c, hi, err := r.dialClient("noise-hil-ota", false)
	if err != nil {
		r.leg("ota-over-noise", false, "controller dial: "+err.Error())
		return
	}
	logHello("ota", hi)

	// the fixture the observer relays fs.read throughout the push
	fix := make([]byte, 16*1024)
	for i := range fix {
		fix[i] = byte(i*13 + 5)
	}
	if err := c.FsStreamWrite(ctx, "/lua/noise-fix.tmp", fix, sha256Hex(fix)); err != nil {
		c.Close()
		r.leg("ota-over-noise", false, "stage the observer fixture: "+err.Error())
		return
	}

	// 2 observer relay connections, fs.reading for the whole push window
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var stats [2]observerStat
	var pushStart atomic.Int64
	for i := 0; i < 2; i++ {
		tag := fmt.Sprintf("ota-obs%d", i+1)
		stats[i].Tag = tag
		lane := r.dialRelay(tag)
		if lane == nil {
			stats[i].Errors = 1
			stats[i].Last = "relay did not establish (see notes)"
			continue
		}
		ohi, herr := lane.c.Hello(true, tag)
		if herr != nil || ohi == nil || ohi.Role != "observer" {
			role := ""
			if ohi != nil {
				role = ohi.Role
			}
			r.h.note("[relay %s] hello: role=%q err=%v", tag, role, herr)
			stats[i].Errors = 1
			stats[i].Last = fmt.Sprintf("hello role=%q err=%v", role, herr)
			lane.close()
			continue
		}
		// this observer's lane re-establishment: a fresh
		// stream_relay + observer hello — the same way the leg dialed
		// it initially — stop-aware at the stage boundaries, each
		// stage bound by its own existing timeouts
		redial := func(stop <-chan struct{}) (*relayLane, error) {
			select {
			case <-stop:
				return nil, errObserverStopped
			default:
			}
			nl := r.dialRelay(tag)
			if nl == nil {
				return nil, fmt.Errorf("stream_relay did not establish (see notes)")
			}
			select {
			case <-stop:
				nl.close()
				return nil, errObserverStopped
			default:
			}
			nhi, nherr := nl.c.Hello(true, tag)
			if nherr != nil {
				nl.close()
				return nil, nherr
			}
			nrole := ""
			if nhi != nil {
				nrole = nhi.Role
			}
			if nrole != "observer" {
				nl.close()
				return nil, fmt.Errorf("hello role=%q (observer required)", nrole)
			}
			return nl, nil
		}
		wg.Add(1)
		go func(i int, lane *relayLane, redial func(<-chan struct{}) (*relayLane, error)) {
			defer wg.Done()
			observerLoop(lane, stop, &stats[i], &pushStart, redial)
		}(i, lane, redial)
	}

	// the push itself
	t0 := time.Now()
	pushStart.Store(t0.UnixNano())
	slot, perr := c.OtaStreamWrite(ctx, bin, fileSHA)
	pushed := perr == nil
	dt := time.Since(t0)
	if perr != nil {
		r.h.note("OtaStreamWrite: %v", perr)
	}
	close(stop)
	wg.Wait()
	c.Op(ctx, "fs.rm", map[string]any{"path": "/lua/noise-fix.tmp"}) // the fixture leaves with the leg
	r.observers = stats[:]
	for i := range stats {
		if stats[i].Tag == "" {
			continue
		}
		lat := "-"
		if stats[i].Lat != nil {
			lat = fmt.Sprintf("%.0f/%.0f/%.0fms", stats[i].Lat.Min, stats[i].Lat.Med, stats[i].Lat.Max)
		}
		r.h.note("observer %s: %d fs.read, %d errors, %d re-dials, lat min/med/max=%s",
			stats[i].Tag, stats[i].Reads, stats[i].Errors, stats[i].Redials, lat)
	}
	// the criterion is UNCHANGED (the instrumentation records the failure,
	// it never relaxes the bar): every observer read at least once AND
	// the total error count is zero
	observersOK := observerVerdict(stats[:])

	// the pre-activate ring snapshot: the death discriminator lives in
	// the pre-reboot instance's ring and dies with the activate reset —
	// pull it now, through the controller connection, after the
	// observers stopped and before ota.status (a capture failure is
	// recorded, never an abort)
	r.ring = capturePreActivateRing(c, r.opts.outdir, hi.BootEpoch)
	if r.ring.Err != "" {
		r.h.note("ring capture: %s", r.ring.Err)
	} else {
		r.h.note("ring capture: %d lines -> %s (matched %d)", r.ring.Lines, r.ring.File, len(r.ring.Matched))
	}

	// the staged pin: ota.status answers state=staged with the board's
	// own staged sha and len
	stagedOK := false
	var stagedLen int64
	stagedSha := ""
	if pushed {
		res, serr := c.Op(ctx, "ota.status", nil)
		if serr != nil {
			r.h.note("ota.status: %v", serr)
		} else {
			state := strField(res, "state")
			if v, ok := numOf(res, "staged_len"); ok {
				stagedLen = int64(v)
			}
			stagedSha = strField(res, "staged_sha")
			stagedOK = state == "staged" && stagedSha == fileSHA && stagedLen == int64(len(bin))
			r.h.note("ota.status: state=%s slot=%s staged_len=%d staged_sha=%s", state, strField(res, "slot"), stagedLen, stagedSha)
		}
	}

	// activate (the board reboots), wait for the listener, reconnect,
	// check the running image's identity, confirm.
	activated := false
	if stagedOK {
		res, aerr := c.Op(ctx, "ota.activate", map[string]any{"reboot": true})
		if aerr != nil {
			r.h.note("ota.activate: %v", aerr)
		} else {
			activated, _ = res["reboot"].(bool)
		}
	}
	c.Close()

	receipt := &otaReceipt{
		Seconds:    dt.Seconds(),
		ImageBytes: len(bin),
		Slot:       slot,
		StagedLen:  stagedLen,
		StagedSha:  stagedSha,
		FileSha:    fileSHA,
		ElfSha:     desc.ElfShaHex,
	}
	r.ota = receipt

	if !activated {
		r.leg("ota-over-noise", false, fmt.Sprintf("push=%v staged=%v observers=%v activate refused (see notes)",
			pushed, stagedOK, observersOK))
		return
	}

	// the return detection: ota.activate's acknowledgement is followed
	// by the reset a moment later, and in that window the PRE-REBOOT
	// instance still accepts dials and completes handshakes — "a dial
	// succeeds" is NOT "the board came back". The return is proven only
	// by a hello whose boot_epoch is strictly greater than the
	// staged-phase connection's (hi's). Handshake failures during the
	// window are the expected race with the reset and are retried.
	// The 90s ceiling: the bench evidence shows ~6s from reset to
	// listener; 90s covers a slow flash-verify boot, wifi
	// re-association retries and DHCP renewal with an order of
	// magnitude to spare while still failing honestly inside the
	// scenario.
	fresh, fhi, attempts, lastNote, okBack := pollBoardReturn(
		func() (*replclient.Client, *replclient.HelloInfo, error) {
			return r.dialClient("noise-hil-afterota", false)
		}, hi.BootEpoch, 90*time.Second, 500*time.Millisecond)
	r.h.note("board return after activate: %v after %d dial attempts (%s)", okBack, attempts, lastNote)
	if !okBack {
		r.leg("ota-over-noise", false, fmt.Sprintf("no hello with boot_epoch > %d within 90s of activate (%d dial attempts; last: %s)",
			hi.BootEpoch, attempts, lastNote))
		return
	}
	defer fresh.Close()
	logHello("afterota", fhi)

	// the role race: a lingering connection may hold the fresh boot's
	// controller slot when the returned hello landed — re-hello until
	// the slot is ours (the confirm needs controller authority).
	for i := 0; fhi.Role != "controller" && i < 10; i++ {
		time.Sleep(300 * time.Millisecond)
		rh, herr := fresh.Hello(false, "noise-hil-afterota")
		if herr == nil && rh != nil {
			fhi = rh
		} else {
			r.h.note("re-hello %d after role=%q: %v", i+1, fhi.Role, herr)
		}
	}
	roleCtl := fhi.Role == "controller"
	r.h.note("reconnect role=%q (controller=%v)", fhi.Role, roleCtl)
	receipt.OtaShaSeen = fhi.OtaSha
	receipt.OtaShaMatch = fhi.OtaSha == desc.ElfShaHex

	// confirm on the fresh running image (the pending-45s milestone,
	// cleared now — zero resets before it)
	confirmed := false
	res, cerr := fresh.Op(ctx, "ota.confirm", nil)
	if cerr != nil {
		r.h.note("ota.confirm: %v", cerr)
	} else {
		confirmed, _ = res["confirmed"].(bool)
	}
	receipt.Confirmed = confirmed

	r.leg("ota-over-noise", pushed && stagedOK && observersOK && roleCtl && receipt.OtaShaMatch && confirmed,
		fmt.Sprintf("%dB in %.1fs over Noise (staged sha pinned, slot %s); board returned after %d dial attempts (boot_epoch %d -> %d); reconnect ota_sha match=%v role-controller=%v; confirmed=%v; %s",
			len(bin), dt.Seconds(), slot, attempts, hi.BootEpoch, fhi.BootEpoch, receipt.OtaShaMatch, roleCtl, confirmed,
			observerDetail(stats[:], r.ring)))
}

func (r *noiseRun) legRelayConnload() {
	const K = 3
	var lanes []*relayLane
	ok := true
	for i := 1; i <= K; i++ {
		tag := fmt.Sprintf("rl%d", i)
		var lane *relayLane
		if i == 1 {
			// the bounded precondition (right after the OTA leg's
			// reboot the daemon may not have re-acquired the board's
			// endpoint yet): the FIRST lane's dial is the wait's
			// probe — each refused attempt costs only the daemon's
			// unix socket. Once it establishes, the leg judges exactly
			// what it judges today.
			lane = r.waitFirstRelay("relay-connload", tag)
			if lane == nil {
				r.rload = &relayLoad{K: K}
				return
			}
		} else {
			lane = r.dialRelay(tag)
		}
		if lane == nil {
			ok = false
			break
		}
		hi, herr := lane.c.Hello(true, fmt.Sprintf("noise-hil-rl%d", i))
		role := ""
		if hi != nil {
			role = hi.Role
		}
		if herr != nil || role != "observer" {
			r.h.note("[relay rl%d] hello: role=%q err=%v", i, role, herr)
			ok = false
		}
		lanes = append(lanes, lane)
	}

	n := 0
	var names []string
	if ok && len(lanes) > 0 {
		res, terr := lanes[0].c.Op(context.Background(), "diag.stats", map[string]any{"tasks": true})
		if terr != nil {
			r.h.note("diag.stats over relay: %v", terr)
			ok = false
		} else {
			n = countTCPConnTasks(res["tasks"])
			if arr, isArr := res["tasks"].([]any); isArr {
				for _, e := range arr {
					if t, isMap := e.(map[string]any); isMap {
						if name, _ := t["name"].(string); connTaskRe.MatchString(name) {
							names = append(names, name)
						}
					}
				}
			}
		}
	}
	for _, lane := range lanes {
		lane.close()
	}
	r.rload = &relayLoad{K: K, BoardTasks: n}
	if !ok {
		r.leg("relay-connload", false, "the K relay connections did not all establish (see notes)")
		return
	}
	r.leg("relay-connload", n == K,
		fmt.Sprintf("K=%d stream_relay connections live; board-side live conn tasks=%d (%s)", K, n, strings.Join(names, ",")))
}

func (r *noiseRun) legDiagLatRelay() {
	// the same bounded precondition as relay-connload: this leg also
	// dials the daemon relay right after the OTA reboot
	lane := r.waitFirstRelay("diag-lat-relay", "lat")
	if lane == nil {
		return
	}
	defer lane.close()
	// diag.lat is controller-authorized: the relay connection must hold
	// the slot (the direct legs' connections are closed by now).
	hi, herr := lane.c.Hello(false, "noise-hil-lat")
	role := ""
	if hi != nil {
		role = hi.Role
	}
	if herr != nil || role != "controller" {
		r.leg("diag-lat-relay", false, fmt.Sprintf("relay hello: role=%q err=%v (controller required)", role, herr))
		return
	}
	res, err := lane.c.Op(context.Background(), "diag.lat", map[string]any{"n": 2000})
	if err != nil {
		r.leg("diag-lat-relay", false, "diag.lat over relay: "+err.Error())
		return
	}
	st, okLat := parseLATLine(strField(res, "out"))
	if !okLat {
		r.leg("diag-lat-relay", false, "no LAT: line in the diag.lat reply out")
		return
	}
	r.lat = &st
	r.leg("diag-lat-relay", st.P99 <= 1000 && st.MaxUS <= 5000,
		fmt.Sprintf("LAT n=%d med=%dus p99=%dus max=%dus over relay+noise (p99<=1000us, max<=5000us)", st.N, st.Med, st.P99, st.MaxUS))
}

func (r *noiseRun) legThroughput() {
	c, hi, err := r.dialClient("noise-hil-tput", false)
	if err != nil {
		r.leg("throughput-tcp", false, "dial: "+err.Error())
		return
	}
	defer c.Close()
	logHello("tput", hi)

	mib := make([]byte, 1024*1024)
	for i := range mib {
		mib[i] = byte(i*29 + 7)
	}
	t0 := time.Now()
	err = c.FsStreamWrite(context.Background(), "/lua/noise-tp.tmp", mib, sha256Hex(mib))
	dt := time.Since(t0)
	c.Op(context.Background(), "fs.rm", map[string]any{"path": "/lua/noise-tp.tmp"})
	if err != nil {
		r.leg("throughput-tcp", false, fmt.Sprintf("1MiB FsStreamWrite over Noise: %v", err))
		return
	}
	kbs := float64(len(mib)) / 1024 / dt.Seconds()
	r.tput = kbs
	r.leg("throughput-tcp", true,
		fmt.Sprintf("1MiB FsStreamWrite over Noise in %.2fs = %.0fKB/s (recorded; the baseline comparator runs offline)", dt.Seconds(), kbs))
}
