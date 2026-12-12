package replclient

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestOpTimeoutsTable: the per-op silence table — immediate queries
// 2s, fs.* 10s, eval/submit 5s (budget domain 0..4000ms + 1s), script.*
// 5s; diag.wdttest is deliberately absent (it never replies by design —
// the caller sees the default timeout expire and reconnects);
// unknown ops fall back to the 5s default.
func TestOpTimeoutsTable(t *testing.T) {
	for _, op := range []string{"hello", "ping", "caps", "log.read", "wifi.status"} {
		if OpTimeouts[op] != 2*time.Second {
			t.Errorf("OpTimeouts[%q] = %v, want 2s", op, OpTimeouts[op])
		}
	}
	for _, entry := range []struct {
		key  string
		want time.Duration
	}{
		{"fs.*", 10 * time.Second},
		{"eval", 5 * time.Second},
		{"submit", 5 * time.Second},
		{"script.*", 5 * time.Second},
	} {
		if OpTimeouts[entry.key] != entry.want {
			t.Errorf("OpTimeouts[%q] = %v, want %v", entry.key, OpTimeouts[entry.key], entry.want)
		}
	}
	if _, ok := OpTimeouts["diag.wdttest"]; ok {
		t.Error(`OpTimeouts["diag.wdttest"] must stay explicitly skipped (never replies)`)
	}
	for _, tc := range []struct {
		op   string
		want time.Duration
	}{
		{"hello", 2 * time.Second},
		{"fs.write", 10 * time.Second},    // fs.* family
		{"fs.read", 10 * time.Second},     // fs.* family
		{"script.start", 5 * time.Second}, // script.* family
		{"budget.set", 5 * time.Second},   // default
		{"diag.stats", 5 * time.Second},   // default
	} {
		if got := opTimeout(tc.op); got != tc.want {
			t.Errorf("opTimeout(%q) = %v, want %v", tc.op, got, tc.want)
		}
	}
}

// TestHelloParsesAndCachesCaps: hello round-trips the full board picture,
// reflects the granted role, and caches caps (hello.caps is the caps
// op's dict — the daemon never sends a separate caps op).
func TestHelloParsesAndCachesCaps(t *testing.T) {
	c, b := newTestClient(t)

	h, err := c.Hello(false, "daemon-test")
	if err != nil {
		t.Fatalf("hello: %v", err)
	}
	if h.ProtocolVer != 5 || h.APIVersion != 1 {
		t.Fatalf("ver/api = %d/%d, want 5/1", h.ProtocolVer, h.APIVersion)
	}
	if h.Role != "controller" {
		t.Fatalf("role = %q, want controller", h.Role)
	}
	if h.Fw != "xuansi-fw v0.1.0" || h.FwBuild != "deadbee" || h.FwVersion != "0.2.0" || h.Chip != "ESP32-S3" || h.Lua != "Lua 5.4.9" || h.Idf != "v5.5.5" {
		t.Fatalf("identity fields wrong: %#v", h)
	}
	if h.Reset != "usb" || !h.Fs {
		t.Fatalf("reset/fs = %q/%v", h.Reset, h.Fs)
	}
	if h.Net["port"] != int64(7777) || h.Heap["psram_free_kb"] != int64(7859) {
		t.Fatalf("net/heap snapshots wrong: %#v / %#v", h.Net, h.Heap)
	}
	if caps := c.Caps(); !reflect.DeepEqual(caps, h.Caps) || caps == nil {
		t.Fatalf("caps cache = %#v, want hello caps %#v", caps, h.Caps)
	}

	reqs := b.got()
	if len(reqs) != 1 || reqs[0].op != "hello" {
		t.Fatalf("board saw %#v", reqs)
	}
	if reqs[0].args["client"] != "daemon-test" {
		t.Fatalf("hello args = %#v", reqs[0].args)
	}
	if _, ok := reqs[0].args["observer"]; ok {
		t.Error("non-observer hello must not send the observer key")
	}

	h2, err := c.Hello(true, "daemon-test")
	if err != nil {
		t.Fatalf("observer hello: %v", err)
	}
	if h2.Role != "observer" {
		t.Fatalf("observer hello role = %q, want observer", h2.Role)
	}
	if reqs := b.got(); len(reqs) != 2 || reqs[1].args["observer"] != true {
		t.Fatalf("observer hello request args = %#v", reqs)
	}
}

// TestHelloParsesResetHistory: protocol v6's hello carries the fw's
// NVS last-8 reset-reason ring as reset_history, oldest→newest, in
// order; an older (v5) board sends no key and parses to an empty
// history.
func TestHelloParsesResetHistory(t *testing.T) {
	c, b := newTestClient(t)
	v6 := defaultHello()
	v6["protocol_ver"] = int64(6)
	v6["reset_history"] = []any{"poweron", "sw", "usb"} // oldest→newest
	b.setHello(v6)

	h, err := c.Hello(false, "daemon-test")
	if err != nil {
		t.Fatalf("hello: %v", err)
	}
	want := []string{"poweron", "sw", "usb"}
	if len(h.ResetHistory) != len(want) {
		t.Fatalf("reset history = %#v, want %v", h.ResetHistory, want)
	}
	for i, r := range h.ResetHistory {
		if r != want[i] {
			t.Fatalf("reset history = %#v, want %v (oldest→newest order preserved)", h.ResetHistory, want)
		}
	}

	// Older board: no key → empty history, parse still succeeds.
	b.setHello(defaultHello())
	h2, err := c.Hello(false, "daemon-test")
	if err != nil {
		t.Fatalf("old-board hello: %v", err)
	}
	if h2.ResetHistory == nil || len(h2.ResetHistory) != 0 {
		t.Fatalf("old-board reset history = %#v, want empty non-nil", h2.ResetHistory)
	}
}

// TestParseHelloResetHistoryFaces: the parser is tolerant on every
// face — absent key → empty, non-string entries skipped, and a v6
// hello carrying keys this daemon does not know yet parses clean with
// the known fields intact (forward compatibility).
func TestParseHelloResetHistoryFaces(t *testing.T) {
	empty := parseHello(defaultHello())
	if empty.ResetHistory == nil || len(empty.ResetHistory) != 0 {
		t.Fatalf("absent reset_history = %#v, want empty non-nil", empty.ResetHistory)
	}

	mixed := parseHello(map[string]any{
		"protocol_ver":  int64(6),
		"fw":            "xuansi-fw v0.3.0",
		"reset_reason":  "usb",
		"reset_history": []any{"poweron", int64(7), "task_wdt"}, // middle entry skipped
		"boot_epoch":    int64(12),
	})
	if got := mixed.ResetHistory; len(got) != 2 || got[0] != "poweron" || got[1] != "task_wdt" {
		t.Fatalf("mixed reset_history = %#v, want [poweron task_wdt]", got)
	}

	future := defaultHello()
	future["protocol_ver"] = int64(6)
	future["reset_history"] = []any{"sw"}
	future["reset_detail"] = map[string]any{"subtle": true} // unknown v6+ key
	future["later_face"] = []any{int64(1), "x"}
	h := parseHello(future)
	if h.ProtocolVer != 6 || h.Fw != "xuansi-fw v0.1.0" || h.BootEpoch != 0 {
		t.Fatalf("unknown keys must not disturb known fields: %#v", h)
	}
	if len(h.ResetHistory) != 1 || h.ResetHistory[0] != "sw" {
		t.Fatalf("reset_history = %#v, want [sw]", h.ResetHistory)
	}
}

// TestParseHelloModelRecord: the hello eFuse model record — the
// additive `model_id` (integer) + `mfg_date` ("YYYY-MM-DD") pair, no
// protocol bump — parses into HelloInfo verbatim, with HasModel as the
// pair's presence. A board whose fw predates the keys, or whose eFuse
// model block is not burned and locked, sends neither: HasModel stays
// false and the values zero — never "model id 0". The retired string
// `model` key is not a record.
func TestParseHelloModelRecord(t *testing.T) {
	c, b := newTestClient(t)
	withRecord := defaultHello()
	withRecord["protocol_ver"] = int64(11)
	withRecord["model_id"] = int64(0x2a7)
	withRecord["mfg_date"] = "2026-11-20"
	b.setHello(withRecord)

	h, err := c.Hello(false, "daemon-test")
	if err != nil {
		t.Fatalf("hello: %v", err)
	}
	if !h.HasModel || h.ModelID != 0x2a7 || h.MfgDate != "2026-11-20" {
		t.Fatalf("model record = %v/0x%x/%q, want present, 0x2a7, 2026-11-20", h.HasModel, h.ModelID, h.MfgDate)
	}
	if h.ProtocolVer != 11 || h.FwBuild != "deadbee" || h.FwVersion != "0.2.0" || h.Chip != "ESP32-S3" {
		t.Fatalf("the record must not disturb the other fields: %#v", h)
	}

	// Older fw: neither key → no record, zero values.
	b.setHello(defaultHello())
	h2, err := c.Hello(false, "daemon-test")
	if err != nil {
		t.Fatalf("old-board hello: %v", err)
	}
	if h2.HasModel || h2.ModelID != 0 || h2.MfgDate != "" {
		t.Fatalf("absent record = %v/0x%x/%q, want absent with zero values", h2.HasModel, h2.ModelID, h2.MfgDate)
	}

	// The integer shapes a reply map can carry: the wire's normalized
	// int64, and the int / float64 of a JSON-decoded face.
	for _, v := range []any{int64(24), int(24), float64(24)} {
		if h := parseHello(map[string]any{"model_id": v}); !h.HasModel || h.ModelID != 24 {
			t.Errorf("model_id %T(%v) = %v/0x%x, want present/0x18", v, v, h.HasModel, h.ModelID)
		}
	}
	// Anything that is not a 32-bit unsigned integer is no record.
	for _, v := range []any{nil, int64(-1), int64(1) << 32, 2.5, "7", true} {
		if h := parseHello(map[string]any{"model_id": v, "mfg_date": "2026-11-20"}); h.HasModel || h.ModelID != 0 || h.MfgDate != "" {
			t.Errorf("model_id %T(%v) parsed as a record (%v/0x%x/%q), want none", v, v, h.HasModel, h.ModelID, h.MfgDate)
		}
	}
	// The 24-bit ceiling itself is inside the domain (the fw's ids are u24).
	if h := parseHello(map[string]any{"model_id": int64(0xffffff)}); !h.HasModel || h.ModelID != 0xffffff {
		t.Fatalf("model_id 0xffffff = %v/0x%x, want present/0xffffff", h.HasModel, h.ModelID)
	}
	// A non-string mfg_date reads empty, the record itself still stands.
	if h := parseHello(map[string]any{"model_id": int64(7), "mfg_date": int64(20261120)}); !h.HasModel || h.ModelID != 7 || h.MfgDate != "" {
		t.Fatalf("non-string mfg_date = %v/0x%x/%q, want present/0x7/\"\"", h.HasModel, h.ModelID, h.MfgDate)
	}
	// The retired string key is not a record.
	if h := parseHello(map[string]any{"model": "goouuu-s3cam-v1.3"}); h.HasModel {
		t.Fatalf("the retired `model` string key parsed as a record: %#v", h)
	}
}

// TestPingOp: a plain op round-trips its result map.
func TestPingOp(t *testing.T) {
	c, _ := newTestClient(t)
	res, err := c.Op(context.Background(), "ping", nil)
	if err != nil {
		t.Fatalf("ping: %v", err)
	}
	if res["uptime_us"] != int64(123456) {
		t.Fatalf("ping result = %#v", res)
	}
}

// TestEvalPassesCodeAndArgs: eval carries the code key always and the
// args key only when non-nil (v3: args becomes the Lua global ARGS);
// out and the bridged value come back.
func TestEvalPassesCodeAndArgs(t *testing.T) {
	c, b := newTestClient(t)
	seen := make(chan map[string]any, 2)
	b.on("eval", func(args map[string]any) (map[string]any, *boardError) {
		seen <- args
		return map[string]any{"out": "ran", "value": []any{"a", int64(1)}}, nil
	})

	out, value, err := c.Eval(context.Background(), "return ARGS[1]", []any{"a", int64(1)}, 0)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if out != "ran" {
		t.Fatalf("out = %q, want ran", out)
	}
	if !reflect.DeepEqual(value, []any{"a", int64(1)}) {
		t.Fatalf("value = %#v", value)
	}
	select {
	case a := <-seen:
		if a["code"] != "return ARGS[1]" {
			t.Fatalf("eval request code = %#v", a["code"])
		}
		if !reflect.DeepEqual(a["args"], []any{"a", int64(1)}) {
			t.Fatalf("eval request args = %#v", a["args"])
		}
	default:
		t.Fatal("eval handler did not run")
	}

	if _, _, err := c.Eval(context.Background(), "return 1", nil, 0); err != nil {
		t.Fatalf("args-less eval: %v", err)
	}
	select {
	case a := <-seen:
		if _, ok := a["args"]; ok {
			t.Fatal("args key must be absent from the request when nil")
		}
	default:
		t.Fatal("second eval handler did not run")
	}
}

// TestEvalErrorPreservesClassAndByteOffset: a board error reply surfaces
// as *OpError with class and msg verbatim — including the ` at byte N`
// suffix (the error-reply shape).
func TestEvalErrorPreservesClassAndByteOffset(t *testing.T) {
	c, b := newTestClient(t)
	b.on("eval", func(args map[string]any) (map[string]any, *boardError) {
		return nil, &boardError{class: "rt", msg: "cannot bridge float at byte 3"}
	})
	out, _, err := c.Eval(context.Background(), "return 3.0", nil, 0)
	if out != "" {
		t.Fatalf("out = %q, want empty on error", out)
	}
	var oe *OpError
	if !errors.As(err, &oe) {
		t.Fatalf("err = %v (%T), want *OpError", err, err)
	}
	if oe.Class != "rt" || oe.Msg != "cannot bridge float at byte 3" {
		t.Fatalf("OpError = %q/%q", oe.Class, oe.Msg)
	}
	if !strings.HasSuffix(oe.Msg, " at byte 3") {
		t.Fatalf("byte-offset suffix not preserved: %q", oe.Msg)
	}
	if !strings.Contains(err.Error(), "eval: error rt:") {
		t.Fatalf("error text = %q", err.Error())
	}
}

// TestProtocolErrorWithIDIsNotFatal: a protocol-class error addressed to
// the request's id (e.g. an observer violation) is an ordinary
// error reply — only the nil-id protocol frame kills the connection.
func TestProtocolErrorWithIDIsNotFatal(t *testing.T) {
	c, b := newTestClient(t)
	b.on("eval", func(args map[string]any) (map[string]any, *boardError) {
		return nil, &boardError{class: "protocol", msg: "observer not allowed: eval"}
	})
	_, err := c.Op(context.Background(), "eval", map[string]any{"code": "x"})
	var oe *OpError
	if !errors.As(err, &oe) || oe.Class != "protocol" {
		t.Fatalf("err = %v, want protocol OpError", err)
	}
	if c.Dead() {
		t.Fatal("id-addressed protocol error must not kill the connection")
	}
	if _, err := c.Op(context.Background(), "ping", nil); err != nil {
		t.Fatalf("connection unusable after protocol error reply: %v", err)
	}
}

// TestSubmitAckAndJobEvent: submit returns on the ack; the result
// arrives later as a job event on the same connection, deliverable via
// OnEvent("job") (the job direct-delivery event source).
func TestSubmitAckAndJobEvent(t *testing.T) {
	c, b := newTestClient(t)
	jobs := make(chan Event, 1)
	cancel := c.OnEvent("job", func(e Event) { jobs <- e })
	defer cancel()

	b.setJob(map[string]any{"tag": "j1", "ok": true, "out": "done"})
	if err := c.Submit(context.Background(), "return 1", "j1", 0); err != nil {
		t.Fatalf("submit: %v", err)
	}
	select {
	case e := <-jobs:
		if e.Source != "job" {
			t.Fatalf("job event source = %q", e.Source)
		}
		if e.Data["tag"] != "j1" || e.Data["ok"] != true || e.Data["out"] != "done" {
			t.Fatalf("job event data = %#v", e.Data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("job event not delivered after the submit ack")
	}
}

// TestOnEventPrefixDelivery: prefix subscribers get only matching
// sources; cancel stops delivery.
func TestOnEventPrefixDelivery(t *testing.T) {
	c, b := newTestClient(t)
	gpio := make(chan Event, 4)
	cancel := c.OnEvent("gpio.", func(e Event) { gpio <- e })
	defer cancel()

	b.pushEvent("gpio.5", map[string]any{"edge": "rising", "level": int64(1)})
	b.pushEvent("uart1.rx", map[string]any{"data": []byte{1, 2}})
	b.pushEvent("gpio.6", map[string]any{"edge": "falling", "level": int64(0)})

	e := recvEvent(t, gpio)
	if e.Source != "gpio.5" || e.Data["edge"] != "rising" || e.Data["level"] != int64(1) {
		t.Fatalf("first gpio event = %#v", e)
	}
	e = recvEvent(t, gpio)
	if e.Source != "gpio.6" || e.Data["edge"] != "falling" {
		t.Fatalf("second gpio event = %#v", e)
	}

	cancel()
	b.pushEvent("gpio.7", map[string]any{"edge": "rising"})
	select {
	case e := <-gpio:
		t.Fatalf("event delivered after cancel: %#v", e)
	case <-time.After(150 * time.Millisecond):
	}
}

// TestOpTimeoutAndRecovery: a silent board times the op out with a
// deadline error; the connection stays usable and later ops route
// correctly (the timed-out id leaves no stale slot).
func TestOpTimeoutAndRecovery(t *testing.T) {
	c, b := newTestClient(t)
	old := OpTimeouts["ping"]
	OpTimeouts["ping"] = 80 * time.Millisecond
	defer func() { OpTimeouts["ping"] = old }()
	b.muteAll(true)

	start := time.Now()
	_, err := c.Op(context.Background(), "ping", nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout took %v, want ~80ms", elapsed)
	}
	if c.Dead() {
		t.Fatal("a silent board times the op out but does not kill the connection")
	}

	b.muteAll(false)
	res, err := c.Op(context.Background(), "ping", nil)
	if err != nil {
		t.Fatalf("post-timeout ping: %v", err)
	}
	if res["uptime_us"] != int64(123456) {
		t.Fatalf("post-timeout ping result = %#v", res)
	}
}

// TestOpContextCancel: caller cancellation aborts the wait immediately.
func TestOpContextCancel(t *testing.T) {
	c, b := newTestClient(t)
	b.muteAll(true)
	defer b.muteAll(false)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	_, err := c.Op(ctx, "ping", nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

// TestOpCanceledContextHonorsCancel pins the direct-cancellation
// contract for Op: a pre-cancelled context fails before anything is
// written, and a cancellation landing mid-wait (board muted) returns
// context.Canceled straight from the ctx case — the wait does not
// drain the reply channel on cancellation — and every exit releases
// the reply slot. The daemon's RPC contexts carry server-side
// timeouts and shutdowns, never agent-initiated cancels, so the
// context's own error is the truthful verdict.
func TestOpCanceledContextHonorsCancel(t *testing.T) {
	c, b := newTestClient(t)

	// pre-cancelled: refused before the write
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Op(ctx, "ping", nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-cancelled err = %v, want context.Canceled", err)
	}
	if n := len(b.got()); n != 0 {
		t.Fatalf("pre-cancelled op wrote %d requests, want none", n)
	}

	// mid-wait: the board is muted, the cancel lands while parked
	b.muteAll(true)
	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel2()
	}()
	_, err = c.Op(ctx2, "ping", nil)
	b.muteAll(false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-wait cancel err = %v, want context.Canceled", err)
	}

	// both cancelled exits released their slots: the table is empty
	// and a later op still round-trips
	c.rt.mu.Lock()
	n := len(c.rt.replies)
	c.rt.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d reply slots leaked after cancelled ops", n)
	}
	if _, err := c.Op(context.Background(), "ping", nil); err != nil {
		t.Fatalf("post-cancel ping: %v", err)
	}
}

// TestConcurrentOpsOutOfOrder: two ops in flight; the board answers the
// later one first (the earlier op's reply is held back) — each Op still
// pairs with its own reply (ops queue, replies may reorder).
func TestConcurrentOpsOutOfOrder(t *testing.T) {
	c, b := newTestClient(t)
	b.hold("eval")
	b.on("eval", func(args map[string]any) (map[string]any, *boardError) {
		return map[string]any{"out": "slow"}, nil
	})
	type opResult struct {
		out string
		err error
	}
	results := make(chan opResult, 1)
	go func() {
		res, err := c.Op(context.Background(), "eval", map[string]any{"code": "sleep(1)"})
		if err != nil {
			results <- opResult{err: err}
			return
		}
		out, _ := res["out"].(string)
		results <- opResult{out: out}
	}()
	waitFor(t, func() bool {
		reqs := b.got()
		return len(reqs) > 0 && reqs[0].op == "eval"
	})

	if _, err := c.Op(context.Background(), "ping", nil); err != nil {
		t.Fatalf("ping while eval reply is held: %v", err)
	}
	b.flushHeld()

	select {
	case r := <-results:
		if r.err != nil {
			t.Fatalf("held eval op: %v", r.err)
		}
		if r.out != "slow" {
			t.Fatalf("held eval result = %q, want slow", r.out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("held reply not routed back to its op")
	}
}

// TestFatalProtocolFrameKillsClient: the board's nil-id protocol error
// frame (its CS_DEAD notice) fails the pending op, marks the client
// dead with a protocol reason, and fast-fails later ops.
func TestFatalProtocolFrameKillsClient(t *testing.T) {
	c, b := newTestClient(t)
	opErr := make(chan error, 1)
	b.hold("eval") // keep the reply pending so the fatal frame arrives first
	b.on("eval", func(args map[string]any) (map[string]any, *boardError) {
		return map[string]any{"out": "never"}, nil
	})
	go func() {
		_, err := c.Op(context.Background(), "eval", map[string]any{"code": "1"})
		opErr <- err
	}()
	waitFor(t, func() bool { return len(b.got()) > 0 })

	b.goFatal("bad frame type 0x02")
	select {
	case err := <-opErr:
		if !errors.Is(err, ErrDead) {
			t.Fatalf("pending op err = %v, want ErrDead", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending op not failed by the fatal frame")
	}
	waitFor(t, c.Dead)
	if reason := c.DeadReason(); !strings.Contains(reason, "protocol") {
		t.Fatalf("dead reason = %q, want it to mention protocol", reason)
	}

	start := time.Now()
	if _, err := c.Op(context.Background(), "ping", nil); !errors.Is(err, ErrDead) {
		t.Fatalf("post-dead op err = %v, want ErrDead", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("post-dead op took %v, want fast-fail", elapsed)
	}
}

// TestOversizeFrameFromBoardKills: a length prefix above MAX_FRAME in
// the board's own stream is a fatal desync — the client marks the
// connection dead and fails pending ops.
func TestOversizeFrameFromBoardKills(t *testing.T) {
	c, b := newTestClient(t)
	b.muteAll(true)
	opErr := make(chan error, 1)
	go func() {
		_, err := c.Op(context.Background(), "ping", nil)
		opErr <- err
	}()
	waitFor(t, func() bool { return len(b.got()) > 0 })

	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[:4], maxFrame+1) // 65537 > 65536
	hdr[4] = 0x01
	b.sendRaw(hdr[:])

	select {
	case err := <-opErr:
		if !errors.Is(err, ErrDead) {
			t.Fatalf("pending op err = %v, want ErrDead", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("oversize frame did not fail the pending op")
	}
	waitFor(t, c.Dead)
	if reason := c.DeadReason(); !strings.Contains(reason, "65537") {
		t.Fatalf("dead reason = %q, want it to name 65537", reason)
	}
}

// TestZeroLenFramesTolerated: the board prefixing replies with len==0
// empty frames loses no frames — hello and ops still round-trip.
func TestZeroLenFramesTolerated(t *testing.T) {
	c, b := newTestClient(t)
	b.setZeroLen(true)

	h, err := c.Hello(false, "z")
	if err != nil {
		t.Fatalf("hello: %v", err)
	}
	if h.ProtocolVer != 5 {
		t.Fatalf("hello ver = %d", h.ProtocolVer)
	}
	if _, err := c.Op(context.Background(), "ping", nil); err != nil {
		t.Fatalf("ping: %v", err)
	}
}

// TestFragmentedBoardWrites: the board delivering frames in 3-byte
// fragments — splitting the 5-byte header across writes — still
// round-trips hello and eval, nested values intact.
func TestFragmentedBoardWrites(t *testing.T) {
	c, b := newTestClient(t)
	b.setFrag(3)

	h, err := c.Hello(false, "f")
	if err != nil {
		t.Fatalf("hello: %v", err)
	}
	if h.ProtocolVer != 5 || h.Role != "controller" {
		t.Fatalf("hello = ver %d role %q", h.ProtocolVer, h.Role)
	}

	b.on("eval", func(args map[string]any) (map[string]any, *boardError) {
		return map[string]any{"out": "chunked", "value": map[string]any{"k": []any{int64(1), int64(2)}}}, nil
	})
	out, value, err := c.Eval(context.Background(), "return {k={1,2}}", nil, 0)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if out != "chunked" {
		t.Fatalf("out = %q", out)
	}
	if !reflect.DeepEqual(value, map[string]any{"k": []any{int64(1), int64(2)}}) {
		t.Fatalf("value = %#v", value)
	}
}

// TestBoardCloseFailsPendingOps: the board end closing (EOF) fails
// pending ops and marks the client dead.
func TestBoardCloseFailsPendingOps(t *testing.T) {
	c, b := newTestClient(t)
	b.muteAll(true)
	opErr := make(chan error, 1)
	go func() {
		_, err := c.Op(context.Background(), "ping", nil)
		opErr <- err
	}()
	waitFor(t, func() bool { return len(b.got()) > 0 })

	b.close()
	select {
	case err := <-opErr:
		if !errors.Is(err, ErrDead) {
			t.Fatalf("pending op err = %v, want ErrDead", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("board EOF did not fail the pending op")
	}
	waitFor(t, c.Dead)
}

// TestReplySlotsReleased (I-1 regression): every Op exit — success,
// timeout, context cancellation — releases its reply slot; the Python
// oracle does this with `finally: del replies[k]` on all paths. 50
// sequential successful ops plus one timed-out and one cancelled op
// must leave the router's table empty (ids are monotonic, so a leaked
// slot is a permanent leak).
func TestReplySlotsReleased(t *testing.T) {
	c, b := newTestClient(t)
	for i := 0; i < 50; i++ {
		if _, err := c.Op(context.Background(), "ping", nil); err != nil {
			t.Fatalf("ping %d: %v", i, err)
		}
	}

	// timeout exit
	old := OpTimeouts["ping"]
	OpTimeouts["ping"] = 50 * time.Millisecond
	b.muteAll(true)
	if _, err := c.Op(context.Background(), "ping", nil); !errors.Is(err, context.DeadlineExceeded) {
		b.muteAll(false)
		OpTimeouts["ping"] = old
		t.Fatalf("muted ping err = %v, want context.DeadlineExceeded", err)
	}
	b.muteAll(false)
	OpTimeouts["ping"] = old

	// context-cancel exit (slot registered, then cancelled mid-wait)
	b.muteAll(true)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()
	if _, err := c.Op(ctx, "ping", nil); !errors.Is(err, context.Canceled) {
		b.muteAll(false)
		t.Fatalf("cancelled ping err = %v, want context.Canceled", err)
	}
	b.muteAll(false)

	c.rt.mu.Lock()
	n := len(c.rt.replies)
	c.rt.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d reply slots leaked across op exits", n)
	}
}

// eofLink is a Link whose Read can deliver the final bytes together
// with io.EOF — the io.Reader-legal shape a transport hit at unplug
// time may produce. The scripted answer is held back until the client
// writes: a board cannot answer a request it has not received, and Op
// registers its reply slot before the write, so the answer can never
// beat the slot to the router. A non-nil gate parks the writer inside
// its write while the reader consumes the answer — scripting the
// delivered-reply-then-death interleaving.
type eofLink struct {
	mu      sync.Mutex
	cond    *sync.Cond
	buf     []byte
	eof     bool
	pending []byte        // the scripted answer, released by the first Write
	gate    chan struct{} // when non-nil: every Write parks here until it is closed
}

func newEOFLink() *eofLink {
	l := &eofLink{}
	l.cond = sync.NewCond(&l.mu)
	return l
}

// arm loads the board's scripted answer: it becomes readable only when
// the client writes, and releasing it also ends the stream, so the
// answer's final byte reads back together with io.EOF.
func (l *eofLink) arm(p []byte) {
	l.mu.Lock()
	l.pending = append(l.pending, p...)
	l.mu.Unlock()
}

func (l *eofLink) Read(p []byte) (int, error) {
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

// Write sinks the client's frames; the first one releases the scripted
// answer into the read stream (ending it), then parks on the gate when
// one is set.
func (l *eofLink) Write(p []byte) (int, error) {
	l.mu.Lock()
	if l.pending != nil {
		l.buf = append(l.buf, l.pending...)
		l.pending = nil
		l.eof = true // the scripted answer is the stream's end
		l.cond.Broadcast()
	}
	gate := l.gate
	l.mu.Unlock()
	if gate != nil {
		<-gate
	}
	return len(p), nil
}

func (l *eofLink) Close() error {
	l.mu.Lock()
	l.eof = true
	l.cond.Broadcast()
	l.mu.Unlock()
	return nil
}

func (l *eofLink) Kind() string { return "tcp" }

// TestReaderContractFinalChunkWithError (I-2 regression): a Read
// returning (n>0, io.EOF) — legal per the io.Reader contract — must not
// lose the bytes it carried: a complete reply frame arriving in that
// final chunk is delivered to its waiter, and only after the buffered
// frames are exhausted does the connection die of EOF.
func TestReaderContractFinalChunkWithError(t *testing.T) {
	l := newEOFLink()
	c := NewClient(l)
	t.Cleanup(func() { c.Close() })

	payload, err := encodeMessage(map[string]any{
		"op":     "reply",
		"id":     int64(1),
		"result": map[string]any{"uptime_us": int64(1)},
	})
	if err != nil {
		t.Fatalf("encodeMessage: %v", err)
	}
	f, err := frame(payload)
	if err != nil {
		t.Fatalf("frame: %v", err)
	}
	l.arm(f) // the board's answer: released when the request is written, whole frame in one (n>0, io.EOF) read

	res, err := c.Op(context.Background(), "ping", nil) // first op → id 1
	if err != nil {
		t.Fatalf("op: %v — reply lost to a (n>0, EOF) read", err)
	}
	if res["uptime_us"] != int64(1) {
		t.Fatalf("reply result = %#v", res)
	}
	waitFor(t, c.Dead)
	if reason := c.DeadReason(); !strings.Contains(reason, "closed") && !strings.Contains(reason, "EOF") {
		t.Fatalf("dead reason = %q, want it to name the EOF/close", reason)
	}
}

// TestOpDeliveredReplyWinsOverDeath: when a reply is delivered to the
// op's slot and the link dies before the op parks in its wait — the
// unplug-right-after-the-reply face — the op must return the delivered
// reply, not the death notice: what already landed resolves before the
// wake reason is chosen. The gate holds the writer inside its write
// while the router delivers the answer and marks the client dead, so
// the op parks with both its reply buffered and death already noticed.
// The scenario runs 32 times because a single pass catches a
// reintroduced race only about half the time: with the bug back, the
// op parks with its reply and the death notice both ready and Go's
// select picks uniformly among ready cases, so only the runs that pick
// the death branch fail — 32 iterations make a miss vanishingly
// unlikely.
func TestOpDeliveredReplyWinsOverDeath(t *testing.T) {
	for i := 0; i < 32; i++ {
		runDeliveredReplyThenDeath(t, i)
	}
}

// runDeliveredReplyThenDeath is one iteration of the scenario above,
// on a fresh link and client, with the iteration index carried into
// every failure message.
func runDeliveredReplyThenDeath(t *testing.T, i int) {
	t.Helper()
	l := newEOFLink()
	l.gate = make(chan struct{})
	c := NewClient(l)
	defer c.Close()

	payload, err := encodeMessage(map[string]any{
		"op":     "reply",
		"id":     int64(1),
		"result": map[string]any{"uptime_us": int64(1)},
	})
	if err != nil {
		t.Fatalf("iteration %d: encodeMessage: %v", i, err)
	}
	f, err := frame(payload)
	if err != nil {
		t.Fatalf("iteration %d: frame: %v", i, err)
	}
	l.arm(f)

	type opResult struct {
		res map[string]any
		err error
	}
	done := make(chan opResult, 1)
	go func() {
		res, err := c.Op(context.Background(), "ping", nil) // first op → id 1
		done <- opResult{res, err}
	}()
	waitFor(t, c.Dead) // the router delivered the reply and saw the EOF
	close(l.gate)      // the writer returns; the op parks with the reply buffered

	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("iteration %d: op: %v — a delivered reply must outrank the death notice", i, r.err)
		}
		if r.res["uptime_us"] != int64(1) {
			t.Fatalf("iteration %d: reply result = %#v", i, r.res)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("iteration %d: op did not return after the gate opened", i)
	}
	if reason := c.DeadReason(); !strings.Contains(reason, "closed") && !strings.Contains(reason, "EOF") {
		t.Fatalf("iteration %d: dead reason = %q, want it to name the EOF/close", i, reason)
	}
}

// TestCloseIsCleanAndIdempotent: Close stops the router goroutine,
// marks the client dead as locally closed, and is safe to repeat.
func TestCloseIsCleanAndIdempotent(t *testing.T) {
	c, _ := newTestClient(t)
	if _, err := c.Hello(false, "closer"); err != nil {
		t.Fatalf("hello: %v", err)
	}
	done := c.rt.done

	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("router goroutine leaked past Close")
	}
	if !c.Dead() || c.DeadReason() != "client closed" {
		t.Fatalf("dead = %v/%q, want true/client closed", c.Dead(), c.DeadReason())
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}
