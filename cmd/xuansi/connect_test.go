package main

// connect_test.go — `xuansi connect` against an in-process fake daemon
// over a real unix socket: the stdio byte relay (request shape, echo
// round trip, stdin-EOF end) and the structured error face. The
// auto-spawn preflight is no-op'd — the fake IS the daemon; no test
// ever starts a real serve.

import (
	"bytes"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"xuansi/internal/server"
	"xuansi/internal/testutil"
)

// syncBuffer is a mutex-guarded bytes.Buffer (the pump goroutine
// writes while the test polls).
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

// startConnectFake listens on a temp unix socket and serves ONE
// connection: read the request, answer it with reply(req), then — on
// a success reply — echo every raw byte back until the client closes.
// The seen request is recorded.
func startConnectFake(t *testing.T, reply func(req *server.Request) *server.Reply) (*server.Request, string) {
	t.Helper()
	sock := filepath.Join(testutil.ShortSockDir(t), "connect.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	seen := &server.Request{}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var req server.Request
		if err := server.ReadMsg(conn, &req); err != nil {
			return
		}
		*seen = req
		rep := reply(&req)
		if err := server.WriteMsg(conn, rep); err != nil {
			return
		}
		if rep.Error != nil {
			return // the error face: no relay follows the refusal
		}
		io.Copy(conn, conn) // the relay: raw byte echo until the client ends
	}()
	return seen, sock
}

// noSpawn pins the auto-spawn preflight to a no-op: the fake daemon is
// the daemon, and no test may conjure a real serve.
func noSpawn(t *testing.T) {
	t.Helper()
	orig := ensureBeforeDial
	ensureBeforeDial = func(string) error { return nil }
	t.Cleanup(func() { ensureBeforeDial = orig })
}

// TestConnectRelaysStdio: the request the daemon sees (type, board,
// holder, transport, the env-read relay token), then the byte round
// trip — stdin crosses to the board side, the board's bytes cross back
// to stdout, stdin EOF ends the client side (never a wait for board
// EOF), exit 0, nothing extra on stdout.
func TestConnectRelaysStdio(t *testing.T) {
	t.Setenv("XUANSI_RELAY_TOKEN", "windowtoken")
	seen, sock := startConnectFake(t, func(req *server.Request) *server.Reply {
		return &server.Reply{Type: "reply", ID: req.ID,
			Result: map[string]any{"board": "aabbcc", "transport": "tcp", "sec": "noise1"}}
	})
	noSpawn(t)

	pr, pw := io.Pipe()
	var out syncBuffer
	var errb bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run(pr, &out, &errb, []string{"connect", "--sock", sock, "--holder", "repl", "aabbcc"})
	}()

	const payload = "hello board\n"
	if _, err := pw.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && out.String() != payload {
		time.Sleep(5 * time.Millisecond)
	}
	if got := out.String(); got != payload {
		t.Fatalf("stdout = %q, want the echoed board bytes %q (stderr %q)", got, payload, errb.String())
	}
	pw.Close() // stdin EOF: the client side must end here
	select {
	case code := <-done:
		if code != exitOK {
			t.Fatalf("exit = %d, want %d (stderr %q)", code, exitOK, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("connect did not end on stdin EOF — it must close the daemon side, not wait for board EOF")
	}

	if seen.Type != "stream_relay" {
		t.Errorf("request type = %q, want stream_relay", seen.Type)
	}
	if seen.Board != "aabbcc" {
		t.Errorf("request board = %q, want aabbcc", seen.Board)
	}
	if seen.Holder != "repl" {
		t.Errorf("request holder = %q, want the --holder value passed through", seen.Holder)
	}
	if seen.Transport != "tcp" {
		t.Errorf("request transport = %q, want tcp", seen.Transport)
	}
	if seen.RelayToken != "windowtoken" {
		t.Errorf("request relay_token = %q, want XUANSI_RELAY_TOKEN's value", seen.RelayToken)
	}
}

// TestConnectDrainsAfterStdinEOF: the half-close drain — after the
// success reply, the fake daemon sees the client's write-half close
// (stdin EOF), writes one final chunk of already-relayed board bytes,
// then closes (the daemon's own relay-teardown shape). The CLI must
// deliver that chunk on stdout and exit 0: stdin EOF ends the
// session's write half, and the exit waits for the daemon's close —
// the already-relayed bytes are never discarded.
func TestConnectDrainsAfterStdinEOF(t *testing.T) {
	sock := startDrainFake(t, "final-board-chunk")
	noSpawn(t)

	var out syncBuffer
	var errb bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run(strings.NewReader("payload"), &out, &errb, []string{"connect", "--sock", sock, "aabbcc"})
	}()
	select {
	case code := <-done:
		if code != exitOK {
			t.Fatalf("exit = %d, want %d (stderr %q)", code, exitOK, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("connect did not end after the daemon's close — the stdin-EOF drain must be bounded by the daemon, never hang")
	}
	if got := out.String(); got != "final-board-chunk" {
		t.Fatalf("stdout = %q, want the drained final chunk %q", got, "final-board-chunk")
	}
}

// startDrainFake is the drain-shaped fake daemon: answer the
// stream_relay request, consume the client's bytes until its EOF (the
// CloseWrite half-close), then deliver one final already-relayed
// chunk and close — exactly how the real daemon ends a relay on
// client EOF.
func startDrainFake(t *testing.T, final string) string {
	t.Helper()
	sock := filepath.Join(testutil.ShortSockDir(t), "drain.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var req server.Request
		if err := server.ReadMsg(conn, &req); err != nil {
			return
		}
		if err := server.WriteMsg(conn, &server.Reply{Type: "reply", ID: req.ID,
			Result: map[string]any{"board": "aabbcc", "transport": "tcp", "sec": "none"}}); err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, conn) // consume until the client's write half closes
		if _, err := conn.Write([]byte(final)); err != nil {
			return
		}
		// the deferred close ends the CLI's board→stdout pump
	}()
	return sock
}

// TestConnectPrintsError: a structured error reply prints the class,
// the msg and the hint on stderr and exits 1 — nothing on stdout.
func TestConnectPrintsError(t *testing.T) {
	_, sock := startConnectFake(t, func(req *server.Request) *server.Reply {
		return &server.Reply{Type: "reply", ID: req.ID, Error: &server.RPCError{
			Class: "busy",
			Msg:   `board "aabbcc" is blocked by an active maintenance window (scope board)`,
			Hint:  "obtain the relay_token from `xuansi window renew --json` and re-run with XUANSI_RELAY_TOKEN set",
		}}
	})
	noSpawn(t)

	var out, errb bytes.Buffer
	code := run(strings.NewReader("board data"), &out, &errb, []string{"connect", "--sock", sock, "aabbcc"})
	if code != exitError {
		t.Fatalf("exit = %d, want %d", code, exitError)
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q, want empty (the error face writes stderr only)", out.String())
	}
	for _, want := range []string{"busy", "maintenance window", "XUANSI_RELAY_TOKEN"} {
		if !strings.Contains(errb.String(), want) {
			t.Fatalf("stderr = %q, want it to carry the class/msg/hint (%q missing)", errb.String(), want)
		}
	}
}
