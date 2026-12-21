package main

// cli_test.go — the CLI subcommands against an in-process daemon (the
// real server package over a fake board controller). Flag handling,
// output rendering, holder plumbing and exit codes are pinned here; the
// live-board smoke belongs to the hil/ legs.

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	msgpack "github.com/vmihailenco/msgpack/v5"

	"xuansi/internal/board"
	"xuansi/internal/discover"
	"xuansi/internal/replclient"
	"xuansi/internal/server"
	"xuansi/internal/testutil"
)

// cmdFake is the minimal board controller the CLI tests need (the
// server package's own fake is test-scoped there; this one stays local
// to keep the two test suites independent).
type cmdFake struct {
	mu     sync.Mutex
	calls  []string
	hellos int
}

func (f *cmdFake) Op(ctx context.Context, op string, args map[string]any) (map[string]any, error) {
	f.mu.Lock()
	f.calls = append(f.calls, op)
	f.mu.Unlock()
	switch op {
	case "hello":
		return map[string]any{"protocol_ver": int64(5), "role": "controller", "fw_build": "deadbee"}, nil
	case "eval":
		if code, _ := args["code"].(string); code == "return {ok=1}" {
			return map[string]any{"out": "hello\n", "value": map[string]any{"ok": int64(1)}}, nil
		}
		// deterministic bridge for the repl test's first line — its
		// "2" assertion previously passed only by accident, matching
		// the epoch-based session id in the banner (pre-existing flake)
		if code, _ := args["code"].(string); code == "return 1+1" {
			return map[string]any{"value": int64(2)}, nil
		}
		return map[string]any{"out": "ok"}, nil
	case "script.list":
		return map[string]any{"out": "scripts (0):"}, nil
	case "diag.pins":
		return map[string]any{"out": "pins (0):"}, nil
	case "wifi.status":
		return map[string]any{"state": "off"}, nil
	case "events.subscribe":
		return map[string]any{"source": args["source"]}, nil
	case "session.reset":
		return map[string]any{"stopped": int64(0)}, nil
	default:
		return map[string]any{}, nil
	}
}

func (f *cmdFake) Hello(observer bool, name string) (*replclient.HelloInfo, error) {
	f.mu.Lock()
	f.hellos++
	f.mu.Unlock()
	return &replclient.HelloInfo{ProtocolVer: 5, Role: "controller", FwBuild: "deadbee"}, nil
}
func (f *cmdFake) Dead() bool                                         { return false }
func (f *cmdFake) DeadReason() string                                 { return "" }
func (f *cmdFake) Close() error                                       { return nil }
func (f *cmdFake) OnEvent(p string, fn func(replclient.Event)) func() { return func() {} }
func (f *cmdFake) OnStream(sink replclient.StreamSink)                {}

// FsStreamWrite satisfies the v8 upload-lane face;
// unscripted refusal — the cmd tests do not exercise the lane.
func (f *cmdFake) FsStreamWrite(ctx context.Context, path string, data []byte, sha256hex string) error {
	return &replclient.OpError{Op: "fs.stream_write", Class: "api",
		Msg: "upload lane not scripted (cmd tests)"}
}

// OtaStreamWrite satisfies the same lane's v10 ota cargo;
// unscripted refusal, same discipline.
func (f *cmdFake) OtaStreamWrite(ctx context.Context, data []byte, sha256hex string) (string, error) {
	return "", &replclient.OpError{Op: "ota.begin", Class: "api",
		Msg: "ota upload lane not scripted (cmd tests)"}
}

// startMockDaemon serves one fake board on a temp sock; returns the path.
func startMockDaemon(t *testing.T) string {
	sock, _ := startMockDaemonUSB(t)
	return sock
}

// startMockDaemonUSB is startMockDaemon that also wires the deliberate
// USB dial seam (lease --usb) and returns the USB-side fake so tests
// can prove the route reached it.
func startMockDaemonUSB(t *testing.T) (string, *cmdFake) {
	t.Helper()
	fake := &cmdFake{}
	usbFake := &cmdFake{}
	boards := []discover.Board{{
		MAC6: "d75884", Sources: []string{discover.SourceUSB, discover.SourceMDNS},
		USBPath: "/dev/serial/by-id/fake-d75884",
		Host:    "xuansi-d75884.local", IP: "192.0.2.205", Port: 7777,
	}}
	reg := discover.NewRegistry(map[string]string{"d75884": "bench"}, nil,
		discover.WithUSB(func(ctx context.Context) ([]discover.Board, error) { return boards, nil }),
		discover.WithMDNS(func(ctx context.Context) ([]discover.Board, error) { return boards, nil }),
	)
	srv, err := server.New(server.Opts{
		SockPath:        testutil.ShortSockDir(t) + "/d.sock",
		Registry:        reg,
		GraceTTL:        10 * time.Second,
		RefreshInterval: -1,
		NewSupervisor: func(ref board.BoardRef) *board.Supervisor {
			return board.NewSupervisor(ref, board.SupOpts{
				DialTCP: func() (board.Controller, error) { return fake, nil },
				DialUSB: func() (board.Controller, error) { return usbFake, nil },
			})
		},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	// let the startup audit settle so list shows the fw column
	time.Sleep(100 * time.Millisecond)
	return srv.SockPath(), usbFake
}

// TestListPrintsColumns: list renders the documented columns —
// alias?/mac6/sources/host/fw — as plain aligned text (fw appears once
// the startup audit's hello enrichment lands; polled). The HOST column
// shows the DIALED endpoint: the mDNS-resolved IP with the hostname in
// parens (the daemon dials the IP; a review minor).
func TestListPrintsColumns(t *testing.T) {
	sock := startMockDaemon(t)
	var out, errb strings.Builder
	var got string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		out.Reset()
		errb.Reset()
		if code := run(strings.NewReader(""), &out, &errb, []string{"list", "--sock", sock}); code != 0 {
			t.Fatalf("list exit=%d stdout=%q stderr=%q", code, out.String(), errb.String())
		}
		got = out.String()
		if strings.Contains(got, "deadbee") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	for _, want := range []string{"bench", "d75884", "usb+mdns", "192.0.2.205:7777 (xuansi-d75884.local)", "deadbee"} {
		if !strings.Contains(got, want) {
			t.Fatalf("list output missing %q: %q", want, got)
		}
	}
}

// TestDialEndpoint pins the HOST-column renderer: IP-first (the
// dialed address) with the hostname in parens, hostname-only fallback,
// and "-" when neither is known.
func TestDialEndpoint(t *testing.T) {
	cases := []struct {
		name     string
		host, ip string
		port     float64
		want     string
	}{
		{"ip and host", "xuansi-d75884.local", "192.0.2.205", 7777, "192.0.2.205:7777 (xuansi-d75884.local)"},
		{"host only", "xuansi-d75884.local", "", 7777, "xuansi-d75884.local:7777"},
		{"ip only", "", "192.0.2.205", 7777, "192.0.2.205:7777"},
		{"neither", "", "", 7777, "-"},
	}
	for _, c := range cases {
		if got := dialEndpoint(c.host, c.ip, c.port); got != c.want {
			t.Errorf("%s: dialEndpoint(%q,%q,%d) = %q, want %q", c.name, c.host, c.ip, int64(c.port), got, c.want)
		}
	}
}

// TestEvalPrintsOutAndValue: eval prints the captured out and, when the
// board bridged a value, its JSON form.
func TestEvalPrintsOutAndValue(t *testing.T) {
	sock := startMockDaemon(t)
	var out, errb strings.Builder
	if code := run(strings.NewReader(""), &out, &errb, []string{"lease", "--sock", sock, "--holder", "cli-t", "d75884"}); code != 0 {
		t.Fatalf("lease exit=%d: %q %q", code, out.String(), errb.String())
	}
	out.Reset()
	if code := run(strings.NewReader(""), &out, &errb, []string{"eval", "--sock", sock, "--holder", "cli-t", "d75884", "return {ok=1}"}); code != 0 {
		t.Fatalf("eval exit=%d: %q %q", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "hello") {
		t.Fatalf("eval output missing out: %q", out.String())
	}
	if !strings.Contains(out.String(), `"ok":1`) {
		t.Fatalf("eval output missing value face: %q", out.String())
	}
}

// TestEvalWithoutLeaseFails: the exclusive-lease rule surfaces as a
// class not_held error, exit 1, stderr.
func TestEvalWithoutLeaseFails(t *testing.T) {
	sock := startMockDaemon(t)
	var out, errb strings.Builder
	code := run(strings.NewReader(""), &out, &errb, []string{"eval", "--sock", sock, "d75884", "return 1"})
	if code != 1 {
		t.Fatalf("eval exit=%d, want 1", code)
	}
	if !strings.Contains(errb.String(), "not_held") {
		t.Fatalf("stderr missing not_held: %q", errb.String())
	}
}

// TestMissingArgsIsUsageError: a missing positional is a flag error —
// usage on stderr, exit 2 (the established usage-error pattern).
func TestMissingArgsIsUsageError(t *testing.T) {
	sock := startMockDaemon(t)
	var out, errb strings.Builder
	code := run(strings.NewReader(""), &out, &errb, []string{"eval", "--sock", sock})
	if code != exitUsage {
		t.Fatalf("eval exit=%d, want %d", code, exitUsage)
	}
	if errb.Len() == 0 {
		t.Fatalf("usage not on stderr")
	}
	if out.Len() != 0 {
		t.Fatalf("stdout not empty: %q", out.String())
	}
}

// TestReplFeedsLinesAndExitsOnEOF: repl is the line-by-line debug face:
// each stdin line is one eval; EOF (Ctrl-D) ends the session without
// releasing (the lease follows the standard grace lifecycle).
func TestReplFeedsLinesAndExitsOnEOF(t *testing.T) {
	sock := startMockDaemon(t)
	var out, errb strings.Builder
	in := "return 1+1\nprint('hi')\n"
	code := run(strings.NewReader(in), &out, &errb, []string{"repl", "--sock", sock, "--holder", "repl-t", "d75884"})
	if code != 0 {
		t.Fatalf("repl exit=%d stdout=%q stderr=%q", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "2") {
		t.Fatalf("repl output missing first eval value: %q", out.String())
	}
	if !strings.Contains(out.String(), "ok") {
		t.Fatalf("repl output missing second eval out: %q", out.String())
	}
}

// TestLeaseReleaseRoundtrip: release by the same holder succeeds.
func TestLeaseReleaseRoundtrip(t *testing.T) {
	sock := startMockDaemon(t)
	var out, errb strings.Builder
	if code := run(strings.NewReader(""), &out, &errb, []string{"lease", "--sock", sock, "--holder", "r1", "d75884"}); code != 0 {
		t.Fatalf("lease exit=%d: %q", code, errb.String())
	}
	out.Reset()
	if code := run(strings.NewReader(""), &out, &errb, []string{"release", "--sock", sock, "--holder", "r1", "d75884"}); code != 0 {
		t.Fatalf("release exit=%d: %q %q", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "released") {
		t.Fatalf("release output: %q", out.String())
	}
}

// TestLeaseUSBPrintsTransportNote: `lease --usb` (I-1) rides the
// deliberate USB route — the daemon's DialUSB seam is reached, the
// success output carries transport=usb plus the honest no-reset note
// (NOTE: — rebooted:false on the healthy mock board) — while a plain
// lease (same holder, no --usb) never mentions USB.
func TestLeaseUSBPrintsTransportNote(t *testing.T) {
	sock, usbFake := startMockDaemonUSB(t)
	var out, errb strings.Builder

	// plain lease first: default TCP route, no USB anywhere
	if code := run(strings.NewReader(""), &out, &errb, []string{"lease", "--sock", sock, "--holder", "u1", "d75884"}); code != 0 {
		t.Fatalf("plain lease exit=%d: %q %q", code, out.String(), errb.String())
	}
	if strings.Contains(out.String(), "NOTE") || strings.Contains(out.String(), "WARNING") || strings.Contains(out.String(), "transport=usb") {
		t.Fatalf("plain lease output mentions USB: %q", out.String())
	}
	usbFake.mu.Lock()
	usbHellos := usbFake.hellos
	usbFake.mu.Unlock()
	if usbHellos != 0 {
		t.Fatalf("plain lease reached the usb seam (hellos=%d)", usbHellos)
	}

	// then the deliberate route (same holder: re-lease is idempotent) —
	// the healthy board's no-reset open: NOTE, not WARNING
	out.Reset()
	if code := run(strings.NewReader(""), &out, &errb, []string{"lease", "--sock", sock, "--holder", "u1", "--usb", "d75884"}); code != 0 {
		t.Fatalf("lease --usb exit=%d: %q %q", code, out.String(), errb.String())
	}
	got := out.String()
	for _, want := range []string{"transport=usb", "NOTE:", "no reset", "did not reboot the board"} {
		if !strings.Contains(got, want) {
			t.Fatalf("lease --usb output missing %q: %q", want, got)
		}
	}
	if strings.Contains(got, "WARNING") {
		t.Fatalf("a healthy no-reset open must not print a WARNING: %q", got)
	}
	// the deliberate route reached the USB controller (ConnectUSB +
	// the server tap both hello on it; the USB fake sees no ops —
	// a lease touches no board op)
	usbFake.mu.Lock()
	hellos := usbFake.hellos
	ops := len(usbFake.calls)
	usbFake.mu.Unlock()
	if hellos == 0 {
		t.Fatalf("usb controller hellos = 0, want ≥1 from ConnectUSB (ops=%d)", ops)
	}
}

// TestStatusPrintsBlock: status shows the composed view, the tcp line
// carrying the DIALED endpoint — the mDNS-resolved IP first, the
// hostname in parens (a review minor).
func TestStatusPrintsBlock(t *testing.T) {
	sock := startMockDaemon(t)
	var out, errb strings.Builder
	if code := run(strings.NewReader(""), &out, &errb, []string{"status", "--sock", sock, "d75884"}); code != 0 {
		t.Fatalf("status exit=%d: %q %q", code, out.String(), errb.String())
	}
	for _, want := range []string{"d75884", "bench", "connected", "tcp:       192.0.2.205:7777 (xuansi-d75884.local)"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("status output missing %q: %q", want, out.String())
		}
	}
}

// TestDaemonDownIsCleanError: no daemon → one clear stderr line, exit 1.
func TestDaemonDownIsCleanError(t *testing.T) {
	// no-op the auto-spawn seam (preflight rule): this test pins the
	// PLAIN dial failure; with the real ensureDaemon it would spawn a
	// serve and burn the retry window first.
	orig := ensureBeforeDial
	ensureBeforeDial = func(string) error { return nil }
	t.Cleanup(func() { ensureBeforeDial = orig })

	var out, errb strings.Builder
	code := run(strings.NewReader(""), &out, &errb, []string{"list", "--sock", t.TempDir() + "/missing.sock"})
	if code != 1 {
		t.Fatalf("exit=%d, want 1", code)
	}
	if !strings.Contains(errb.String(), "daemon") {
		t.Fatalf("stderr does not mention the daemon: %q", errb.String())
	}
}

// TestServeAlreadyListeningExitsZero: a second serve against a live
// daemon's socket is the spawn-race loser (or a deliberate double
// start) — one clear line, exit 0, harmless.
func TestServeAlreadyListeningExitsZero(t *testing.T) {
	sock := startMockDaemon(t)
	var out, errb strings.Builder
	code := run(strings.NewReader(""), &out, &errb, []string{"serve", "--sock", sock})
	if code != exitOK {
		t.Fatalf("serve exit=%d, want %d (stdout %q stderr %q)", code, exitOK, out.String(), errb.String())
	}
	if !strings.Contains(errb.String(), "xuansi serve: another daemon is already listening — leaving") {
		t.Fatalf("stderr missing the leaving line: %q", errb.String())
	}
}

// ---------------------------------------------------------------------------
// the legacy-plaintext opt-in (--allow-legacy-plaintext and its env
// inheritance form)
// ---------------------------------------------------------------------------

// cmdLegacyBoard is the CLI test's plaintext-only board: a loopback
// listener answering the wire protocol (hello without the sec key —
// older firmware). A Noise initiator's message-1 header ([00 30]) gets
// the old board's reaction: one protocol error frame, then silence.
type cmdLegacyBoard struct {
	ln   net.Listener
	addr string
	wg   sync.WaitGroup
}

func startCmdLegacyBoard(t *testing.T) *cmdLegacyBoard {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &cmdLegacyBoard{ln: ln, addr: ln.Addr().String()}
	t.Cleanup(func() { ln.Close(); b.wg.Wait() })
	go b.accept()
	return b
}

func (b *cmdLegacyBoard) accept() {
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			b.serve(conn)
		}()
	}
}

// cmdFrame wraps one msgpack payload in the frozen wire frame
// ([u32 BE len][u8 0x01][body], len counting the type byte).
func cmdFrame(payload []byte) []byte {
	f := make([]byte, 5+len(payload))
	binary.BigEndian.PutUint32(f[:4], uint32(1+len(payload)))
	f[4] = 0x01
	copy(f[5:], payload)
	return f
}

func (b *cmdLegacyBoard) serve(conn net.Conn) {
	defer conn.Close()
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return
	}
	if head[0] == 0x00 && head[1] == 0x30 {
		// the Noise probe: the old board reads an oversize length
		// prefix and answers its fatal protocol-error frame
		payload, _ := msgpack.Marshal(map[string]any{
			"op": "reply", "id": nil,
			"error": map[string]any{"class": "protocol", "msg": "frame length 12582912 exceeds 65536"},
		})
		conn.Write(cmdFrame(payload))
		return
	}
	rw := io.MultiReader(bytes.NewReader(head[:]), conn)
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(rw, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint32(hdr[:4]))
		if n < 1 || n > 65536 {
			return
		}
		body := make([]byte, n-1)
		if _, err := io.ReadFull(rw, body); err != nil {
			return
		}
		var msg map[string]any
		if err := msgpack.Unmarshal(body, &msg); err != nil {
			return
		}
		reply := map[string]any{"op": "reply", "id": msg["id"]}
		if op, _ := msg["op"].(string); op == "hello" {
			reply["result"] = map[string]any{
				"protocol_ver": int64(5), "role": "controller",
				"fw": "xuansi-fw v0.1.0", "fw_build": "deadbee", "fs": true,
			}
		} else {
			reply["result"] = map[string]any{"out": "ok"}
		}
		payload, err := msgpack.Marshal(reply)
		if err != nil {
			return
		}
		if _, err := conn.Write(cmdFrame(payload)); err != nil {
			return
		}
	}
}

// awaitCmdSock polls until the daemon's socket answers a dial.
func awaitCmdSock(t *testing.T, sock string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.Dial("unix", sock)
		if err == nil {
			conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon socket %s never answered: %v", sock, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// legPort splits the port off a host:port listener address.
func legPort(addr string) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		panic("test listener address: " + err.Error())
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		panic("test listener port: " + err.Error())
	}
	return n
}

// cmdSockCall sends one framed request over the daemon's socket and
// returns the reply map. The CLI's run() carries global state (the
// shared --verbose flag prelude and the process-wide slog default), so
// a serve running in a goroutine must be the ONLY concurrent run()
// call — the test's client legs speak the daemon wire directly
// instead.
func cmdSockCall(t *testing.T, sock string, id int64, req map[string]any) map[string]any {
	t.Helper()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial %s: %v", sock, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	req["id"] = id
	if err := server.WriteMsg(conn, req); err != nil {
		t.Fatalf("send %s: %v", req["type"], err)
	}
	var rep map[string]any
	if err := server.ReadMsg(conn, &rep); err != nil {
		t.Fatalf("recv %s: %v", req["type"], err)
	}
	return rep
}

// TestServeAllowLegacyPlaintextFlagAndEnv: the plaintext-TCP opt-in
// arms from the --allow-legacy-plaintext flag AND from
// XUANSI_ALLOW_LEGACY_PLAINTEXT (any non-empty value — the
// auto-spawned child's inheritance form, a spawned serve gets no
// flags). Pinned end-to-end against a board pinned at runtime whose
// loopback listener speaks plaintext only: the gate armed, the eval
// completes over the plaintext route; the default (neither flag nor
// env) refuses with the legacy_refused class. The serve's state lands
// in temp XDG dirs (vault, boot records, logs hermetic); discovery is
// STOOD DOWN (--no-discovery: the pin is the registry's only face, so
// the loopback board is the only endpoint that exists — hermetic by
// construction, not by timing), and its short idle exit closes the
// daemon once the requests are done.
func TestServeAllowLegacyPlaintextFlagAndEnv(t *testing.T) {
	legs := []struct {
		name   string
		args   []string
		env    bool
		wantOK bool
	}{
		{"flag on", []string{"--allow-legacy-plaintext"}, false, true},
		{"env on", nil, true, true},
		{"default off", nil, false, false},
	}
	for _, leg := range legs {
		t.Run(leg.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
			t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data"))
			t.Setenv("XDG_RUNTIME_DIR", root)
			if leg.env {
				t.Setenv("XUANSI_ALLOW_LEGACY_PLAINTEXT", "1")
			} else {
				t.Setenv("XUANSI_ALLOW_LEGACY_PLAINTEXT", "")
			}

			board := startCmdLegacyBoard(t)
			sock := filepath.Join(testutil.ShortSockDir(t), "d.sock")

			done := make(chan int, 1)
			var sout, serr strings.Builder
			go func() {
				args := append([]string{
					"serve", "--sock", sock,
					"--idle-exit", "1s", "--grace-ttl", "1s", "--no-provision",
					"--no-discovery",
				}, leg.args...)
				done <- run(strings.NewReader(""), &sout, &serr, args)
			}()
			awaitCmdSock(t, sock)

			// the board is pinned at RUNTIME over the socket. Discovery
			// is STOOD DOWN (--no-discovery: no USB scan, no mDNS browse)
			// — the pinned loopback board is the only endpoint the
			// registry knows, so the daemon can contact nothing else:
			// hermetic by construction, not by timing.
			rep := cmdSockCall(t, sock, 1, map[string]any{"type": "boards_pin", "mac6": "aabbcc", "ip": "127.0.0.1", "port": legPort(board.addr)})
			if rep["error"] != nil {
				t.Fatalf("boards_pin failed: %#v", rep["error"])
			}
			// a fixed holder carries the lease across the two requests
			cmdSockCall(t, sock, 2, map[string]any{"type": "lease", "board": "aabbcc", "holder": "sec-cli"})
			rep = cmdSockCall(t, sock, 3, map[string]any{"type": "eval", "board": "aabbcc", "holder": "sec-cli", "code": "return 1"})
			er, _ := rep["error"].(map[string]any)
			if leg.wantOK {
				if er != nil {
					t.Fatalf("eval refused with the gate armed: %#v", er)
				}
			} else {
				if er == nil {
					t.Fatalf("eval succeeded with the gate closed: %#v", rep)
				}
				if class, _ := er["class"].(string); class != "legacy_refused" {
					t.Fatalf("error class = %q, want legacy_refused (%#v)", class, er)
				}
			}
			select {
			case c := <-done:
				if c != exitOK {
					t.Fatalf("serve exit=%d, want %d (stdout %q stderr %q)", c, exitOK, sout.String(), serr.String())
				}
			case <-time.After(15 * time.Second):
				t.Fatal("the serve never exited within its idle window")
			}
		})
	}
}

// ---------------------------------------------------------------------------
// the discovery stand-down (--no-discovery and its env inheritance
// form)
// ---------------------------------------------------------------------------

// TestServeNoDiscoveryFlagAndEnv: the hermetic switch arms from the
// --no-discovery flag AND from XUANSI_NO_DISCOVERY (any non-empty
// value — the auto-spawned child's inheritance form, a spawned serve
// gets no flags). Pinned on a real serve: its stderr carries the one
// "discovery disabled" line, and list_boards answers EXACTLY the
// pinned loopback board with sources ["pin"] — the pin is the
// registry's only face, so no real board can appear in it, and the
// mdns_error column says the browse is not running instead of the
// empty "healthy" string. No default leg: a serve without the switch
// is exactly what must never run from a test (default-off is pinned
// server-side, in TestDisableDiscoveryStandsDownSweep's contrast leg).
func TestServeNoDiscoveryFlagAndEnv(t *testing.T) {
	legs := []struct {
		name string
		args []string
		env  bool
	}{
		{"flag on", []string{"--no-discovery"}, false},
		{"env on", nil, true},
	}
	for _, leg := range legs {
		t.Run(leg.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
			t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data"))
			t.Setenv("XDG_RUNTIME_DIR", root)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config")) // the default boards.conf resolves under it: hermetic zero-config
			if leg.env {
				t.Setenv("XUANSI_NO_DISCOVERY", "1")
			} else {
				t.Setenv("XUANSI_NO_DISCOVERY", "")
			}

			board := startCmdLegacyBoard(t)
			sock := filepath.Join(testutil.ShortSockDir(t), "d.sock")

			done := make(chan int, 1)
			var sout, serr strings.Builder
			go func() {
				args := append([]string{
					"serve", "--sock", sock,
					"--idle-exit", "1s", "--grace-ttl", "1s", "--no-provision",
				}, leg.args...)
				done <- run(strings.NewReader(""), &sout, &serr, args)
			}()
			awaitCmdSock(t, sock)

			// the registry's one face: a runtime pin at the loopback board
			rep := cmdSockCall(t, sock, 1, map[string]any{"type": "boards_pin", "mac6": "aabbcc", "ip": "127.0.0.1", "port": legPort(board.addr)})
			if rep["error"] != nil {
				t.Fatalf("boards_pin failed: %#v", rep["error"])
			}
			rep = cmdSockCall(t, sock, 2, map[string]any{"type": "list_boards"})
			if er := rep["error"]; er != nil {
				t.Fatalf("list_boards failed: %#v", er)
			}
			res, _ := rep["result"].(map[string]any)
			boards, _ := res["boards"].([]any)
			if len(boards) != 1 {
				t.Fatalf("boards = %#v, want exactly the pinned board (nothing else may exist with discovery stood down)", res["boards"])
			}
			b, _ := boards[0].(map[string]any)
			if b["mac6"] != "aabbcc" {
				t.Errorf("board mac6 = %#v, want aabbcc", b["mac6"])
			}
			srcs, _ := b["sources"].([]any)
			if len(srcs) != 1 || srcs[0] != "pin" {
				t.Errorf("board sources = %#v, want [pin] (the pin is the registry's only face)", b["sources"])
			}
			if mdnsErr, _ := res["mdns_error"].(string); !strings.Contains(mdnsErr, "discovery disabled") {
				t.Errorf("mdns_error = %q, want the honest disabled marker (the mDNS browse is not running)", mdnsErr)
			}
			select {
			case c := <-done:
				if c != exitOK {
					t.Fatalf("serve exit=%d, want %d (stdout %q stderr %q)", c, exitOK, sout.String(), serr.String())
				}
			case <-time.After(15 * time.Second):
				t.Fatal("the serve never exited within its idle window")
			}
			// the one clear line on the daemon's own stderr
			if !strings.Contains(serr.String(), "discovery disabled") {
				t.Fatalf("serve stderr missing the discovery-disabled line: %q", serr.String())
			}
		})
	}
}
