package apiclient

// client_test.go — the persistent client against an in-process fake
// daemon: a unix listener speaking the framed JSON contract
// (internal/server/proto.go), scripted per test for reply order, event
// pushes and death. Every wait is timeout-guarded: no assertion sleeps
// on acceptance.

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"xuansi/internal/server"
	"xuansi/internal/testutil"
)

// ---------------------------------------------------------------------------
// fake daemon harness

// fakeDaemon is a scriptable stand-in daemon: one accepted connection
// per test, handed to a handler closure that reads requests and writes
// replies/events/death in whatever order the test needs.
type fakeDaemon struct {
	ln   net.Listener
	path string
	wg   sync.WaitGroup
}

func newFakeDaemon(t *testing.T) *fakeDaemon {
	t.Helper()
	path := filepath.Join(testutil.ShortSockDir(t), "d.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("fake daemon listen: %v", err)
	}
	fd := &fakeDaemon{ln: ln, path: path}
	t.Cleanup(func() { ln.Close(); fd.wg.Wait() })
	return fd
}

// serve accepts exactly one connection and runs h on it.
func (fd *fakeDaemon) serve(t *testing.T, h func(conn net.Conn)) {
	t.Helper()
	fd.wg.Add(1)
	go func() {
		defer fd.wg.Done()
		conn, err := fd.ln.Accept()
		if err != nil {
			return
		}
		fd.wg.Add(1)
		go func() {
			defer fd.wg.Done()
			defer conn.Close()
			h(conn)
		}()
	}()
}

// readReq reads one request frame off the fake's side. Any read end
// (EOF from the client's Close, or a broken pipe) returns a zero
// Request, ending the handler loop silently: every client-side
// expectation is timeout-guarded, so a script that dies mid-way
// surfaces as a clear "timed out waiting for" failure, not as noise
// from the expected shutdown path.
func readReq(t *testing.T, conn net.Conn) server.Request {
	t.Helper()
	var req server.Request
	if err := server.ReadMsg(conn, &req); err != nil {
		return server.Request{}
	}
	return req
}

// writeReply replies to id with a result map.
func writeReply(t *testing.T, conn net.Conn, id int64, result map[string]any) {
	t.Helper()
	if err := server.WriteMsg(conn, &server.Reply{Type: "reply", ID: id, Result: result}); err != nil {
		t.Errorf("fake daemon reply: %v", err)
	}
}

// writeReplyErr replies to id with a structured error.
func writeReplyErr(t *testing.T, conn net.Conn, id int64, rerr *server.RPCError) {
	t.Helper()
	if err := server.WriteMsg(conn, &server.Reply{Type: "reply", ID: id, Error: rerr}); err != nil {
		t.Errorf("fake daemon error reply: %v", err)
	}
}

// pushEvent writes one unsolicited event push.
func pushEvent(t *testing.T, conn net.Conn, board, source string, data map[string]any) {
	t.Helper()
	ev := server.EventPush{Type: "event", Board: board, Event: server.WireEvent{Source: source, Data: data}}
	if err := server.WriteMsg(conn, &ev); err != nil {
		t.Errorf("fake daemon push: %v", err)
	}
}

// ---------------------------------------------------------------------------
// helpers

type callOut struct {
	res  map[string]any
	rerr *server.RPCError
	err  error
}

// callAsync runs one Call on its own goroutine; the buffered channel
// makes the outcome observable under a timeout.
func callAsync(c *Client, req server.Request) chan callOut {
	out := make(chan callOut, 1)
	go func() {
		res, rerr, err := c.Call(context.Background(), req)
		out <- callOut{res: res, rerr: rerr, err: err}
	}()
	return out
}

// waitRecv receives one value within 5s or fails the test.
func waitRecv[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

// ---------------------------------------------------------------------------
// tests

// TestDialUnreachableActionableError: a missing daemon gets the same
// actionable message the CLI prints, naming the path.
func TestDialUnreachableActionableError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.sock")
	_, err := Dial(path)
	if err == nil {
		t.Fatal("Dial on a missing socket succeeded")
	}
	for _, want := range []string{
		"cannot reach the daemon at " + path,
		"is `xuansi serve` running?",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err.Error(), want)
		}
	}
}

// TestCallPairsReplyByID: sequential calls over the one connection each
// get their own reply's result.
func TestCallPairsReplyByID(t *testing.T) {
	fd := newFakeDaemon(t)
	fd.serve(t, func(conn net.Conn) {
		for {
			req := readReq(t, conn)
			if req.Type == "" {
				return
			}
			writeReply(t, conn, req.ID, map[string]any{"echo": req.Type, "board": req.Board})
		}
	})
	c, err := Dial(fd.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	res, rerr, err := c.Call(context.Background(), server.Request{Type: "list_boards"})
	if err != nil || rerr != nil {
		t.Fatalf("call 1: err=%v rerr=%v", err, rerr)
	}
	if res["echo"] != "list_boards" {
		t.Errorf("call 1 result = %v, want echo list_boards", res)
	}

	res, rerr, err = c.Call(context.Background(), server.Request{Type: "board_status", Board: "d75884"})
	if err != nil || rerr != nil {
		t.Fatalf("call 2: err=%v rerr=%v", err, rerr)
	}
	if res["echo"] != "board_status" || res["board"] != "d75884" {
		t.Errorf("call 2 result = %v, want echoed board_status/d75884", res)
	}
}

// TestCallDaemonErrorBecomesRPCError: an error reply crosses as a
// non-nil *server.RPCError with nil error, fields preserved.
func TestCallDaemonErrorBecomesRPCError(t *testing.T) {
	fd := newFakeDaemon(t)
	fd.serve(t, func(conn net.Conn) {
		for {
			req := readReq(t, conn)
			if req.Type == "" {
				return
			}
			writeReplyErr(t, conn, req.ID, &server.RPCError{
				Class: "held", Msg: "held by e1", Holder: "e1", Since: "2026-11-05T00:00:00Z",
			})
		}
	})
	c, err := Dial(fd.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	res, rerr, err := c.Call(context.Background(), server.Request{Type: "lease", Board: "d75884"})
	if err != nil {
		t.Fatalf("error reply must not be a Go error: %v", err)
	}
	if res != nil {
		t.Errorf("result = %v, want nil", res)
	}
	if rerr == nil {
		t.Fatal("rerr = nil, want the structured held error")
	}
	if rerr.Class != "held" || rerr.Holder != "e1" {
		t.Errorf("rerr = %+v, want class held holder e1", rerr)
	}
}

// TestNonMapResultIsTypedError: every documented request result is a
// JSON object; a daemon replying anything else (bug or protocol drift)
// crosses as a typed error naming the shape — never a silent nil map.
func TestNonMapResultIsTypedError(t *testing.T) {
	fd := newFakeDaemon(t)
	fd.serve(t, func(conn net.Conn) {
		for {
			req := readReq(t, conn)
			if req.Type == "" {
				return
			}
			if err := server.WriteMsg(conn, &server.Reply{Type: "reply", ID: req.ID, Result: "not-an-object"}); err != nil {
				t.Errorf("fake daemon reply: %v", err)
			}
		}
	})
	c, err := Dial(fd.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	res, rerr, err := c.Call(context.Background(), server.Request{Type: "list_boards"})
	if res != nil {
		t.Errorf("result = %v, want nil", res)
	}
	if rerr != nil {
		t.Errorf("rerr = %v, want nil (not a daemon error reply)", rerr)
	}
	if err == nil || !strings.Contains(err.Error(), "want a JSON object") {
		t.Errorf("err = %v, want typed non-map result error", err)
	}
}

// TestOutOfOrderReplies: replies that arrive swapped still pair by id —
// each caller sees its own result, never the other's.
func TestOutOfOrderReplies(t *testing.T) {
	fd := newFakeDaemon(t)
	fd.serve(t, func(conn net.Conn) {
		first := readReq(t, conn)
		second := readReq(t, conn)
		if first.Type == "" || second.Type == "" {
			return
		}
		// answer the second arrival first, then the first
		writeReply(t, conn, second.ID, map[string]any{"board": second.Board})
		writeReply(t, conn, first.ID, map[string]any{"board": first.Board})
	})

	c, err := Dial(fd.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	outA := callAsync(c, server.Request{Type: "board_status", Board: "aaaaaa"})
	outB := callAsync(c, server.Request{Type: "board_status", Board: "bbbbbb"})
	a := waitRecv(t, outA, "call A under swapped replies")
	b := waitRecv(t, outB, "call B under swapped replies")
	for _, o := range []struct {
		name string
		got  callOut
		want string
	}{
		{"A", a, "aaaaaa"},
		{"B", b, "bbbbbb"},
	} {
		if o.got.err != nil || o.got.rerr != nil {
			t.Errorf("call %s: err=%v rerr=%v", o.name, o.got.err, o.got.rerr)
			continue
		}
		if o.got.res["board"] != o.want {
			t.Errorf("call %s got board %v, want %s (crossed pairing)", o.name, o.got.res["board"], o.want)
		}
	}
}

// TestEventFanOutTwoHandlersAndCancel: every registered handler sees
// every push; a cancelled handler sees nothing after its cancel.
func TestEventFanOutTwoHandlersAndCancel(t *testing.T) {
	fd := newFakeDaemon(t)
	fd.serve(t, func(conn net.Conn) {
		// barrier 1: one request round before the first pushes, so
		// registration has surely happened client-side
		req := readReq(t, conn)
		if req.Type == "" {
			return
		}
		writeReply(t, conn, req.ID, map[string]any{"ok": true})
		pushEvent(t, conn, "d75884", "gpio.4", map[string]any{"v": 1.0})
		pushEvent(t, conn, "d75884", "stdout", map[string]any{"line": "hi"})
		// barrier 2: one more round before the post-cancel push
		req = readReq(t, conn)
		if req.Type == "" {
			return
		}
		writeReply(t, conn, req.ID, map[string]any{"ok": true})
		pushEvent(t, conn, "d75884", "gpio.4", map[string]any{"v": 0.0})
		// park: keep the connection open for the quiet-period check
		for {
			if readReq(t, conn).Type == "" {
				return
			}
		}
	})

	c, err := Dial(fd.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	got1 := make(chan server.EventPush, 8)
	got2 := make(chan server.EventPush, 8)
	cancel1 := c.OnEvent(func(ev server.EventPush) { got1 <- ev })
	cancel2 := c.OnEvent(func(ev server.EventPush) { got2 <- ev })
	defer cancel2()

	if _, _, err := c.Call(context.Background(), server.Request{Type: "watch_events", Board: "d75884"}); err != nil {
		t.Fatal(err)
	}
	first := waitRecv(t, got1, "handler 1 first event")
	if first.Board != "d75884" || first.Event.Source != "gpio.4" || first.Event.Data["v"] != 1.0 {
		t.Errorf("event decode = %+v, want board d75884 gpio.4 v=1", first)
	}
	waitRecv(t, got1, "handler 1 second event")
	for i := 0; i < 2; i++ {
		waitRecv(t, got2, "handler 2 event")
	}

	cancel1()
	if _, _, err := c.Call(context.Background(), server.Request{Type: "ping"}); err != nil {
		t.Fatal(err)
	}
	third := waitRecv(t, got2, "handler 2 post-cancel event")
	if third.Event.Data["v"] != 0.0 {
		t.Errorf("post-cancel event = %+v, want v=0", third)
	}
	// quiet period: handler 1 must stay silent now (bounded negative
	// check — the only sleep in this suite, and it asserts absence)
	select {
	case ev := <-got1:
		t.Errorf("cancelled handler 1 received %+v", ev)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestSlowHandlerNeverBlocksReads: a handler that never returns must
// not stall the read loop — the next call still completes on time.
func TestSlowHandlerNeverBlocksReads(t *testing.T) {
	fd := newFakeDaemon(t)
	fd.serve(t, func(conn net.Conn) {
		req := readReq(t, conn)
		if req.Type == "" {
			return
		}
		writeReply(t, conn, req.ID, map[string]any{"ok": true})
		pushEvent(t, conn, "d75884", "gpio.4", map[string]any{"v": 1.0})
		req = readReq(t, conn)
		if req.Type == "" {
			return
		}
		writeReply(t, conn, req.ID, map[string]any{"ok": true})
		for {
			if readReq(t, conn).Type == "" {
				return
			}
		}
	})

	c, err := Dial(fd.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	started := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	cancel := c.OnEvent(func(ev server.EventPush) {
		started <- struct{}{}
		<-release // this handler never returns until the test ends
	})
	defer cancel()

	if _, _, err := c.Call(context.Background(), server.Request{Type: "watch_events"}); err != nil {
		t.Fatal(err)
	}
	waitRecv(t, started, "the stuck handler took the event")

	done := make(chan error, 1)
	go func() {
		_, _, err := c.Call(context.Background(), server.Request{Type: "list_boards"})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("call under a stuck handler failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("read loop stalled on a slow handler: call did not complete")
	}
}

// TestSocketDeathFailsInFlightCallsImmediately: an abrupt socket kill
// returns every in-flight call at once (not at any timeout) and later
// calls fail fast.
func TestSocketDeathFailsInFlightCallsImmediately(t *testing.T) {
	fd := newFakeDaemon(t)
	gone := make(chan struct{})
	fd.serve(t, func(conn net.Conn) {
		if readReq(t, conn).Type == "" {
			return
		}
		conn.Close() // abrupt death, no reply
		fd.ln.Close()
		close(gone)
	})

	c, err := Dial(fd.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	out := callAsync(c, server.Request{Type: "board_status", Board: "d75884"}) // reply never comes
	<-gone

	select {
	case r := <-out:
		if r.err == nil || !errors.Is(r.err, ErrDead) {
			t.Fatalf("in-flight call error = %v, want ErrDead", r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight call did not return after socket death")
	}

	done := make(chan error, 1)
	go func() {
		_, _, err := c.Call(context.Background(), server.Request{Type: "list_boards"})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !errors.Is(err, ErrDead) {
			t.Errorf("post-death call error = %v, want ErrDead (fail fast)", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("post-death call blocked instead of failing fast")
	}
}

// TestCancelAfterDeathIsNoop: review round 1's lock-in — a handler
// cancelled AFTER the client died (markDead already closed quit) must
// be a panic-free no-op. This is the long-lived MCP-face lifecycle the
// package exists for: daemon dies mid-session (mcp.go keeps the loop
// alive), teardown cancels subscriptions later.
func TestCancelAfterDeathIsNoop(t *testing.T) {
	fd := newFakeDaemon(t)
	gone := make(chan struct{})
	fd.serve(t, func(conn net.Conn) {
		if readReq(t, conn).Type == "" {
			return
		}
		conn.Close() // abrupt death, no reply
		fd.ln.Close()
		close(gone)
	})

	c, err := Dial(fd.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	cancel := c.OnEvent(func(server.EventPush) {})

	// the in-flight call's ErrDead return proves markDead ran — quit is
	// closed — before the cancel under test
	out := callAsync(c, server.Request{Type: "board_status", Board: "d75884"})
	<-gone
	if r := waitRecv(t, out, "in-flight call to die with the socket"); r.err == nil || !errors.Is(r.err, ErrDead) {
		t.Fatalf("in-flight call error = %v, want ErrDead", r.err)
	}

	// cancel after death: a no-op, not a close-of-closed-channel panic
	// (a panic would crash the test binary — a failure either way; the
	// timeout guard also catches a hypothetical hang)
	done := make(chan struct{})
	go func() {
		defer close(done)
		cancel()
		cancel() // double-cancel while at it
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cancel after death did not return")
	}
}

// TestCloseWakesInFlightAndIsIdempotent: Close returns every in-flight
// call immediately, and a second Close is a harmless no-op.
func TestCloseWakesInFlightAndIsIdempotent(t *testing.T) {
	fd := newFakeDaemon(t)
	sawReq := make(chan struct{}, 4)
	fd.serve(t, func(conn net.Conn) {
		for { // reads but never replies
			req := readReq(t, conn)
			if req.Type == "" {
				return
			}
			sawReq <- struct{}{}
		}
	})

	c, err := Dial(fd.path)
	if err != nil {
		t.Fatal(err)
	}

	out := callAsync(c, server.Request{Type: "board_status", Board: "d75884"})
	<-sawReq // the request landed daemon-side before Close

	if err := c.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	select {
	case r := <-out:
		if r.err == nil || !errors.Is(r.err, ErrDead) {
			t.Fatalf("in-flight call error = %v, want ErrDead after Close", r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not wake the in-flight call")
	}
	if err := c.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

// TestContextCancelKeepsClientUsable: a cancelled call returns
// ctx.Err() promptly and leaves the connection healthy for the next
// call (its id is simply never answered; no cross-talk).
func TestContextCancelKeepsClientUsable(t *testing.T) {
	fd := newFakeDaemon(t)
	fd.serve(t, func(conn net.Conn) {
		readReq(t, conn) // the cancelled one: hold it, never reply
		for {
			req := readReq(t, conn)
			if req.Type == "" {
				return
			}
			writeReply(t, conn, req.ID, map[string]any{"echo": req.Type})
		}
	})

	c, err := Dial(fd.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, _, err = c.Call(ctx, server.Request{Type: "board_status", Board: "d75884"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancelled call error = %v, want context.DeadlineExceeded", err)
	}

	res, rerr, err := c.Call(context.Background(), server.Request{Type: "list_boards"})
	if err != nil || rerr != nil {
		t.Fatalf("post-cancel call: err=%v rerr=%v", err, rerr)
	}
	if res["echo"] != "list_boards" {
		t.Errorf("post-cancel result = %v, want echo list_boards", res)
	}
}

// pushCaptureDone writes one unsolicited capture_done push.
func pushCaptureDone(t *testing.T, conn net.Conn, cd server.CaptureDone) {
	t.Helper()
	if err := server.WriteMsg(conn, cd); err != nil {
		t.Errorf("fake daemon capture_done push: %v", err)
	}
}

// TestOnCaptureDoneRoutesAndCoexistsWithEvents: the capture_done
// extension routes pushes to OnCaptureDone subscribers while the
// event flow is untouched (one of each, both delivered), cancels are
// idempotent, and Done() closes on Close.
func TestOnCaptureDoneRoutesAndCoexistsWithEvents(t *testing.T) {
	fd := newFakeDaemon(t)
	fd.serve(t, func(conn net.Conn) {
		req := readReq(t, conn)
		if req.Type == "" {
			return
		}
		writeReply(t, conn, req.ID, map[string]any{"echo": req.Type})
		pushEvent(t, conn, "d75884", "gpio.4", map[string]any{"level": 1})
		pushCaptureDone(t, conn, server.CaptureDone{
			Type: "capture_done", CaptureID: "cap-1", Path: "/p.bin", Bytes: 42, Reason: "limit",
		})
		// hold the connection until the client is done asserting
		time.Sleep(300 * time.Millisecond)
	})

	c, err := Dial(fd.path)
	if err != nil {
		t.Fatal(err)
	}

	evs := make(chan server.EventPush, 4)
	evCancel := c.OnEvent(func(ev server.EventPush) { evs <- ev })
	cds := make(chan server.CaptureDone, 4)
	cdCancel := c.OnCaptureDone(func(cd server.CaptureDone) { cds <- cd })

	if _, _, err := c.Call(context.Background(), server.Request{Type: "board_status", Board: "d75884"}); err != nil {
		t.Fatal(err)
	}

	select {
	case ev := <-evs:
		if ev.Board != "d75884" || ev.Event.Source != "gpio.4" {
			t.Errorf("event push = %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the event push")
	}
	select {
	case cd := <-cds:
		if cd.CaptureID != "cap-1" || cd.Path != "/p.bin" || cd.Bytes != 42 || cd.Reason != "limit" {
			t.Errorf("capture_done push = %+v", cd)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the capture_done push")
	}

	evCancel()
	evCancel() // idempotent
	cdCancel()
	cdCancel()

	c.Close()
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done() did not close after Close")
	}
}

// TestIsDeadTracksLifecycle: IsDead is the cheap liveness check the
// reconnect faces poll — false on a healthy connection, and it flips
// to true the moment the socket dies (a read-failure death here;
// Close flips it too, and is safe to call after death).
func TestIsDeadTracksLifecycle(t *testing.T) {
	fd := newFakeDaemon(t)
	died := make(chan struct{})
	fd.serve(t, func(conn net.Conn) {
		if readReq(t, conn).Type == "" {
			return
		}
		conn.Close() // abrupt death, no reply
		close(died)
	})

	c, err := Dial(fd.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() // safe after death: the idempotence pin
	if c.IsDead() {
		t.Fatal("IsDead = true on a fresh healthy connection")
	}

	// one call rides the wire; the fake answers it with death
	_, _, _ = c.Call(context.Background(), server.Request{Type: "ping"})
	<-died
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !c.IsDead() {
		time.Sleep(5 * time.Millisecond) // the read loop seals within moments
	}
	if !c.IsDead() {
		t.Fatal("IsDead = false after the socket died")
	}

	// a dead client answers calls with the sealed error, not a write
	if _, _, err := c.Call(context.Background(), server.Request{Type: "ping"}); !errors.Is(err, ErrDead) {
		t.Fatalf("post-death call err = %v, want ErrDead", err)
	}
}
