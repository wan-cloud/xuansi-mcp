package mcp

// reconnect_test.go — the auto-reconnect face (v0.8.1) and the daemon
// identity seat (tools_daemon.go) against a MULTI-connection fake
// daemon: the toolset's initial dial is connection 1, the reconnect
// factory's dials are connections 2+. Every behavior the mission of
// the face demands is pinned:
//
//   - a dead connection is swapped BEFORE the next call (the call
//     succeeds first-try on the fresh client, zero retries);
//   - a read-only idempotent request that died MID-flight is retried
//     once on the fresh client;
//   - a mutating request that died mid-flight is NEVER replayed — the
//     honest mid-call error, the next call already live;
//   - a reconnect factory that fails surfaces the original
//     lost-connection error;
//   - the swap's bookkeeping: reconnectedCount/clientGen bump, the LA
//     lane drops, an armed event feed re-arms, and the next refresh
//     re-issues watch_events for every listed board;
//   - xuansi_daemon_info's verdict ladder and list_boards's lazy
//     once-per-generation version warning.

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"xuansi/internal/apiclient"
	"xuansi/internal/server"
	"xuansi/internal/testutil"
)

// ---------------------------------------------------------------------------
// the multi-connection fake daemon

// reconFake keeps accepting connections and hands each to the same
// scripted handler: connection 1 is the toolset's initial dial (the
// env wiring dials it), connections 2+ are the reconnect factory's.
// Per-connection request logs and the latest live conn (for event
// pushes) are exposed for assertions.
type reconFake struct {
	ln   net.Listener
	path string

	script reconFakeOpts

	mu    sync.Mutex
	conns []net.Conn       // ordinal → the accepted conn
	seen  map[int][]string // ordinal → request types, in order
	// wmu serializes frame writes (replies from handler goroutines +
	// test-pushed events — frames never interleave on any one conn)
	wmu sync.Mutex
}

func newReconFake(t *testing.T) *reconFake {
	t.Helper()
	path := filepath.Join(testutil.ShortSockDir(t), "r.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("reconFake listen: %v", err)
	}
	rf := &reconFake{ln: ln, path: path, seen: map[int][]string{}}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		// stop accepting, then drop every accepted conn FIRST — the
		// handler goroutines park in ReadMsg and only their conn's
		// close unblocks them (the swapped-in reconnect clients are
		// closed by nobody else; waiting before closing would
		// deadlock).
		ln.Close()
		rf.mu.Lock()
		for _, c := range rf.conns {
			c.Close()
		}
		rf.mu.Unlock()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for n := 1; ; n++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			rf.mu.Lock()
			rf.conns = append(rf.conns, conn)
			rf.mu.Unlock()
			wg.Add(1)
			go func(conn net.Conn, n int) {
				defer wg.Done()
				defer conn.Close()
				rf.handler(conn, n)
			}(conn, n)
		}
	}()
	return rf
}

// reconFakeOpts is the fake's shared script.
type reconFakeOpts struct {
	// daemonVer is the daemon_info version the answering connections
	// report ("" answers the structured unknown-request refusal — the
	// pre-0.8.1 shape).
	daemonVer string
	// conn1Midflight, when set, makes connection 1 read ONE request
	// and then close without replying (the mid-flight death shape).
	conn1Midflight bool
	// leaseDiesOnConn, when > 0, makes THAT connection answer a lease
	// request with an abrupt close (mid-flight death of a mutating
	// call) instead of the normal reply.
	leaseDiesOnConn int
	// boards is the list_boards result (mac6 list).
	boards []string
}

// handler is the per-connection script: every connection answers the
// read faces from the shared script (list_boards / daemon_info /
// lease / watch_events / op caps), with the scripted DEATHS layered
// on top — conn1Midflight kills connection 1 after its first request
// (the mid-flight shape), leaseDiesOnConn kills a lease in flight.
func (rf *reconFake) handler(conn net.Conn, n int) {
	for i := 0; ; i++ {
		var req server.Request
		if err := server.ReadMsg(conn, &req); err != nil {
			return // closed underneath us
		}
		rf.mu.Lock()
		rf.seen[n] = append(rf.seen[n], req.Type)
		opts := rf.script
		rf.mu.Unlock()

		// the scripted deaths
		if opts.conn1Midflight && n == 1 && i == 0 {
			return // read it, drop it: the request died mid-flight
		}
		if opts.leaseDiesOnConn == n && req.Type == "lease" {
			return // no reply: the mutating call died mid-flight
		}

		var rep *server.Reply
		switch req.Type {
		case "list_boards":
			boards := make([]any, len(opts.boards))
			for j, b := range opts.boards {
				boards[j] = map[string]any{"mac6": b}
			}
			rep = &server.Reply{Type: "reply", ID: req.ID,
				Result: map[string]any{"boards": boards, "mdns_error": ""}}
		case "daemon_info":
			if opts.daemonVer == "" {
				rep = &server.Reply{Type: "reply", ID: req.ID, Error: &server.RPCError{
					Class: "server", Msg: fmt.Sprintf("unknown request type %q", req.Type)}}
			} else {
				rep = &server.Reply{Type: "reply", ID: req.ID, Result: map[string]any{
					"version": opts.daemonVer, "pid": 4242.0,
					"sock": rf.path, "started_at": "2026-12-12T00:00:00Z"}}
			}
		case "lease":
			rep = &server.Reply{Type: "reply", ID: req.ID, Result: map[string]any{
				"board": req.Board, "holder": req.Holder, "session": 7.0,
				"transport": "tcp", "rebooted": false}}
		case "watch_events":
			rep = &server.Reply{Type: "reply", ID: req.ID, Result: map[string]any{"board": req.Board}}
		case "op":
			rep = &server.Reply{Type: "reply", ID: req.ID, Result: v1Caps()}
		default:
			rep = &server.Reply{Type: "reply", ID: req.ID, Error: &server.RPCError{
				Class: "server", Msg: "reconFake: unexpected request type " + req.Type}}
		}
		rf.wmu.Lock()
		err := server.WriteMsg(conn, rep)
		rf.wmu.Unlock()
		if err != nil {
			return
		}
	}
}

// setScript pins the fake's behavior (read per request, so mid-test
// mutation is legal).
func (rf *reconFake) setScript(o reconFakeOpts) {
	rf.mu.Lock()
	defer rf.mu.Unlock()
	rf.script = o
}

// seenOf returns a copy of one connection's request-type log.
func (rf *reconFake) seenOf(n int) []string {
	rf.mu.Lock()
	defer rf.mu.Unlock()
	return append([]string(nil), rf.seen[n]...)
}

// seenHas reports whether connection n logged the request type.
func (rf *reconFake) seenHas(n int, typ string) bool {
	for _, t := range rf.seenOf(n) {
		if t == typ {
			return true
		}
	}
	return false
}

// countOf counts request-type occurrences on one connection.
func (rf *reconFake) countOf(n int, typ string) int {
	c := 0
	for _, t := range rf.seenOf(n) {
		if t == typ {
			c++
		}
	}
	return c
}

// killConn closes the n-th (1-based) connection — the daemon-side
// death the toolset's client has to notice.
func (rf *reconFake) killConn(t *testing.T, n int) {
	t.Helper()
	rf.mu.Lock()
	defer rf.mu.Unlock()
	if n < 1 || n > len(rf.conns) {
		t.Fatalf("killConn: no connection %d (have %d)", n, len(rf.conns))
	}
	rf.conns[n-1].Close()
}

// pushEvent writes one event frame on the latest live conn (serialized
// against that handler's replies by wmu).
func (rf *reconFake) pushEvent(mac6, source string) bool {
	rf.mu.Lock()
	var conn net.Conn
	if len(rf.conns) > 0 {
		conn = rf.conns[len(rf.conns)-1]
	}
	rf.mu.Unlock()
	if conn == nil {
		return false
	}
	rf.wmu.Lock()
	defer rf.wmu.Unlock()
	return server.WriteMsg(conn, server.EventPush{
		Type: "event", Board: mac6, Event: server.WireEvent{Source: source, Data: map[string]any{"seq": 1.0}},
	}) == nil
}

// wireRecon wires the MCP env against the fake with a reconnect
// factory that dials the fake's socket, and answers how many times
// the factory ran.
func wireRecon(t *testing.T, rf *reconFake, opts Options) (*env, *atomic.Int64) {
	t.Helper()
	dials := &atomic.Int64{}
	reconn := func() (*apiclient.Client, error) {
		dials.Add(1)
		return apiclient.Dial(rf.path)
	}
	opts.Reconnect = reconn
	e := wireMCPSock(t, rf.path, opts, nil)
	// the swapped-in clients (the reconnect factory's dials) are
	// closed by nobody else — tear the current one down with the env
	t.Cleanup(func() { e.ts.client().Close() })
	return e, dials
}

// waitDead polls until the toolset's CURRENT client is sealed (bounded).
func waitDead(t *testing.T, ts *toolset) {
	t.Helper()
	waitClientDead(t, ts.client())
}

// waitClientDead polls until the given client snapshot is sealed (bounded),
// avoiding a race when a background refresh loop swaps the live client before
// the test observes death.
func waitClientDead(t *testing.T, c *apiclient.Client) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c.IsDead() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the toolset's client never went dead")
}

// waitSeen polls until connection n logged the request type (bounded).
func waitSeen(t *testing.T, rf *reconFake, n int, typ string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if rf.seenHas(n, typ) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("connection %d never saw a %s request (log: %v)", n, typ, rf.seenOf(n))
}

// ---------------------------------------------------------------------------
// the reconnect discipline

// TestReconnectBeforeCallFirstTry: the daemon died BETWEEN tool calls
// (idle exit + socket close, or a serve restart). The next call
// reconnects BEFORE sending — so it succeeds cleanly on the first
// try: connection 2 sees exactly ONE list_boards (no failed attempt,
// no retry), the tool answer is the normal listing.
func TestReconnectBeforeCallFirstTry(t *testing.T) {
	rf := newReconFake(t)
	rf.setScript(reconFakeOpts{daemonVer: "0.8.1", boards: []string{"d75884"}})
	e, dials := wireRecon(t, rf, Options{Holder: "mcp-fixed01"})
	// the daemon-side death: the fake drops connection 1 (the wiring
	// dial) with no request in sight — the client seals on EOF
	rf.killConn(t, 1)
	waitDead(t, e.ts)

	res := e.call("xuansi_list_boards", nil)
	if res.IsError {
		t.Fatalf("list_boards after reconnect failed: %s", resultText(t, res))
	}
	if d := dials.Load(); d != 1 {
		t.Fatalf("reconnect factory ran %d times, want exactly 1", d)
	}
	if got := structured(t, res)["boards"]; got == nil {
		t.Fatalf("list_boards result = %#v, want the boards array", structured(t, res))
	}
	if n := rf.countOf(2, "list_boards"); n != 1 {
		t.Fatalf("connection 2 saw %d list_boards, want exactly 1 (first-try, zero retries)", n)
	}
	if rf.seenHas(1, "list_boards") {
		t.Fatal("connection 1 saw the list_boards — the call crossed on the dead connection")
	}
	if got := e.ts.reconnCount.Load(); got != 1 {
		t.Fatalf("reconnected_count = %d, want 1", got)
	}
}

// TestReconnectMidFlightReadOnlyRetriedOnce: the connection died
// MID-FLIGHT on a read-only idempotent request (list_boards) — the
// retry lands on the fresh client and the tool call SUCCEEDS: the
// agent never sees the death.
func TestReconnectMidFlightReadOnlyRetriedOnce(t *testing.T) {
	rf := newReconFake(t)
	rf.setScript(reconFakeOpts{daemonVer: "0.8.1", boards: []string{"d75884"}, conn1Midflight: true})
	e, dials := wireRecon(t, rf, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_list_boards", nil)
	if res.IsError {
		t.Fatalf("list_boards mid-flight death was not healed by the retry: %s", resultText(t, res))
	}
	if d := dials.Load(); d != 1 {
		t.Fatalf("reconnect factory ran %d times, want exactly 1", d)
	}
	if n := rf.countOf(1, "list_boards"); n != 1 {
		t.Fatalf("connection 1 saw %d list_boards, want 1 (the one that died)", n)
	}
	if n := rf.countOf(2, "list_boards"); n != 1 {
		t.Fatalf("connection 2 saw %d list_boards, want exactly 1 (retried ONCE)", n)
	}
}

// TestReconnectMidFlightMutatingNeverReplayed: a lease that died
// mid-flight is NEVER replayed (the daemon may have granted it before
// dying — a replay could double-grant). The tool answers the honest
// mid-call error, and the NEXT call is already live on the fresh
// client (no second reconnect).
func TestReconnectMidFlightMutatingNeverReplayed(t *testing.T) {
	rf := newReconFake(t)
	rf.setScript(reconFakeOpts{daemonVer: "0.8.1", boards: []string{"d75884"}, leaseDiesOnConn: 1})
	e, dials := wireRecon(t, rf, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_lease", map[string]any{"board": "d75884"})
	if !res.IsError {
		t.Fatalf("the mid-flight lease call succeeded — a mutating replay is forbidden: %+v", res)
	}
	if txt := resultText(t, res); !containsAll(txt, "daemon connection lost mid-call", "reconnected to daemon", "verify board state before retrying") {
		t.Fatalf("mid-call error = %q, want the never-replay coaching", txt)
	}
	if n := rf.countOf(1, "lease"); n != 1 {
		t.Fatalf("connection 1 saw %d lease requests, want 1 (never replayed)", n)
	}
	for c := 1; c <= 2; c++ {
		if rf.seenHas(c, "lease") && c != 1 {
			t.Fatalf("connection %d saw a lease request — the mutating call was replayed", c)
		}
	}

	// the next call rides the reconnected client with no new dial
	res2 := e.call("xuansi_list_boards", nil)
	if res2.IsError {
		t.Fatalf("the follow-up call failed: %s", resultText(t, res2))
	}
	if d := dials.Load(); d != 1 {
		t.Fatalf("reconnect factory ran %d times, want 1 (the next call was already live)", d)
	}
	if n := rf.countOf(2, "list_boards"); n != 1 {
		t.Fatalf("connection 2 saw %d list_boards, want 1", n)
	}
}

// TestReconnectFactoryFailureSurfacesError: the re-dial itself fails
// (the daemon did not come back) — the call surfaces the original
// lost-connection error, the mapping the agent already knows.
func TestReconnectFactoryFailureSurfacesError(t *testing.T) {
	rf := newReconFake(t)
	rf.setScript(reconFakeOpts{daemonVer: "0.8.1", boards: []string{"d75884"}, conn1Midflight: true})
	deadPath := filepath.Join(testutil.ShortSockDir(t), "gone.sock")
	e := wireMCPSock(t, rf.path, Options{Holder: "mcp-fixed01"}, nil)
	e.ts.reconnectFn = func() (*apiclient.Client, error) {
		return apiclient.Dial(deadPath) // nothing listens: the factory fails
	}

	res := e.call("xuansi_list_boards", nil)
	if !res.IsError {
		t.Fatal("the call succeeded although the reconnect failed")
	}
	if txt := resultText(t, res); !containsAll(txt, "daemon connection lost") {
		t.Fatalf("error = %q, want the lost-connection mapping", txt)
	}
}

// TestEnsureAliveSwapBookkeeping: the swap's white-box pin — the new
// client lands in ts.c, the counters bump, and a stale LA lane is
// closed and dropped (its holder binding died with the old
// connection; the next la_capture dials fresh).
func TestEnsureAliveSwapBookkeeping(t *testing.T) {
	rf := newReconFake(t)
	rf.setScript(reconFakeOpts{daemonVer: "0.8.1", boards: []string{"d75884"}})
	e, _ := wireRecon(t, rf, Options{Holder: "mcp-fixed01"})

	// a stale LA lane pointing at the (about to die) shared client
	stale, err := apiclient.Dial(rf.path)
	if err != nil {
		t.Fatal(err)
	}
	e.ts.laMu.Lock()
	e.ts.laCli = stale
	e.ts.laMu.Unlock()

	old := e.ts.client()
	rf.killConn(t, 1)
	waitDead(t, e.ts)

	fresh, ferr := e.ts.ensureAlive()
	if ferr != nil {
		t.Fatalf("ensureAlive: %v", ferr)
	}
	if fresh == old {
		t.Fatal("ensureAlive returned the dead client")
	}
	if e.ts.client() != fresh {
		t.Fatal("the swap did not land in ts.c")
	}
	if fresh.IsDead() {
		t.Fatal("the fresh client is already dead")
	}
	if got := e.ts.reconnCount.Load(); got != 1 {
		t.Fatalf("reconnected_count = %d, want 1", got)
	}
	if got := e.ts.clientGen.Load(); got != 1 {
		t.Fatalf("clientGen = %d, want 1", got)
	}
	e.ts.laMu.Lock()
	lane := e.ts.laCli
	e.ts.laMu.Unlock()
	if lane != nil {
		t.Fatal("the stale LA lane survived the swap")
	}
	if !stale.IsDead() {
		t.Fatal("the stale LA lane was not closed")
	}
	// idempotence: a live client answers itself, no dial, no bump
	if c, err := e.ts.ensureAlive(); err != nil || c != fresh {
		t.Fatalf("ensureAlive on a live client = (%p, %v), want the same client", c, err)
	}
	if got := e.ts.reconnCount.Load(); got != 1 {
		t.Fatalf("reconnected_count bumped on a live client: %d", got)
	}
}

// TestReconnectReIssuesWatchesAndReArmsFeed: with the refresh loop
// on, a reconnect makes the NEXT refresh (a) re-issue watch_events for
// every listed board on the new connection (the daemon's watch sets
// died with the old one) and (b) re-arm the event feed so pushed
// events land in the rings again — the events_recent answer proves
// the feed end to end.
func TestReconnectReIssuesWatchesAndReArmsFeed(t *testing.T) {
	rf := newReconFake(t)
	rf.setScript(reconFakeOpts{daemonVer: "0.8.1", boards: []string{"d75884"}})
	e, dials := wireRecon(t, rf, Options{Holder: "mcp-fixed01", Refresh: 40 * time.Millisecond})

	waitSeen(t, rf, 1, "watch_events") // the first refresh armed the feed + watch
	if d := dials.Load(); d != 0 {
		t.Fatalf("reconnect factory ran before any death: %d", d)
	}

	first := e.ts.client()
	rf.killConn(t, 1)
	waitClientDead(t, first)

	// the next tick reconnects, resets the watch set, re-watches
	waitSeen(t, rf, 2, "watch_events")
	if d := dials.Load(); d != 1 {
		t.Fatalf("reconnect factory ran %d times, want 1", d)
	}
	// the feed re-armed: an event pushed on the NEW connection lands
	// in the board's ring
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if rf.pushEvent("d75884", "gpio.4") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	waitRing := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitRing) {
		res := e.call("xuansi_events_recent", map[string]any{"board": "d75884"})
		sc := structured(t, res)
		if evs, ok := sc["events"].([]any); ok && len(evs) > 0 {
			return // the feed is live again — done
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no event landed in the ring after the reconnect — the feed did not re-arm")
}

// ---------------------------------------------------------------------------
// the daemon identity seat and the version warning

// TestDaemonInfoVerdicts: the seat's answer ladder — matched versions
// (an optional v prefix tolerated), a mismatch with the coaching note,
// and the pre-0.8.1 daemon's structured refusal decoded gracefully
// (empty daemon_version, honest note, NOT a tool failure).
func TestDaemonInfoVerdicts(t *testing.T) {
	t.Run("match", func(t *testing.T) {
		rf := newReconFake(t)
		rf.setScript(reconFakeOpts{daemonVer: "v0.8.1"})
		e, _ := wireRecon(t, rf, Options{Holder: "mcp-fixed01", MCPVersion: "0.8.1"})
		res := e.call("xuansi_daemon_info", nil)
		if res.IsError {
			t.Fatalf("daemon_info failed: %s", resultText(t, res))
		}
		sc := structured(t, res)
		if sc["version_match"] != true {
			t.Fatalf("version_match = %v, want true (v-prefix tolerated)", sc["version_match"])
		}
		if sc["daemon_version"] != "v0.8.1" || sc["mcp_version"] != "0.8.1" {
			t.Fatalf("versions = %v/%v, want 0.8.1/v0.8.1", sc["mcp_version"], sc["daemon_version"])
		}
		if pid, ok := sc["daemon_pid"].(float64); !ok || int(pid) != 4242 {
			t.Fatalf("daemon_pid = %v, want 4242", sc["daemon_pid"])
		}
		if _, present := sc["note"]; present {
			t.Fatalf("a matched pair carries a note: %v", sc["note"])
		}
	})
	t.Run("mismatch", func(t *testing.T) {
		rf := newReconFake(t)
		rf.setScript(reconFakeOpts{daemonVer: "0.8.0"})
		e, _ := wireRecon(t, rf, Options{Holder: "mcp-fixed01", MCPVersion: "0.8.1"})
		res := e.call("xuansi_daemon_info", nil)
		if res.IsError {
			t.Fatalf("daemon_info failed: %s", resultText(t, res))
		}
		sc := structured(t, res)
		if sc["version_match"] != false {
			t.Fatalf("version_match = %v, want false", sc["version_match"])
		}
		note, _ := sc["note"].(string)
		if !containsAll(note, "mcp_version 0.8.1", "daemon_version 0.8.0", "restart") {
			t.Fatalf("note = %q, want the mismatch coaching naming both versions", note)
		}
	})
	t.Run("pre-0.8.1 daemon", func(t *testing.T) {
		rf := newReconFake(t)
		rf.setScript(reconFakeOpts{daemonVer: ""}) // the unknown-request refusal
		e, _ := wireRecon(t, rf, Options{Holder: "mcp-fixed01", MCPVersion: "0.8.1"})
		res := e.call("xuansi_daemon_info", nil)
		if res.IsError {
			t.Fatalf("the pre-0.8.1 refusal must NOT fail the tool: %s", resultText(t, res))
		}
		sc := structured(t, res)
		if sc["version_match"] != false {
			t.Fatalf("version_match = %v, want false", sc["version_match"])
		}
		if sc["daemon_version"] != "" {
			t.Fatalf("daemon_version = %v, want empty", sc["daemon_version"])
		}
		note, _ := sc["note"].(string)
		if !containsAll(note, "predates daemon_info", "restart") {
			t.Fatalf("note = %q, want the predates/restart coaching", note)
		}
	})
	t.Run("reconnected_count", func(t *testing.T) {
		rf := newReconFake(t)
		rf.setScript(reconFakeOpts{daemonVer: "0.8.1"})
		e, _ := wireRecon(t, rf, Options{Holder: "mcp-fixed01", MCPVersion: "0.8.1"})
		rf.killConn(t, 1)
		waitDead(t, e.ts)
		res := e.call("xuansi_daemon_info", nil)
		if res.IsError {
			t.Fatalf("daemon_info failed: %s", resultText(t, res))
		}
		if n, ok := structured(t, res)["reconnected_count"].(float64); !ok || int64(n) != 1 {
			t.Fatalf("reconnected_count = %v, want 1 (the transparent reconnect is visible)", structured(t, res)["reconnected_count"])
		}
	})
}

// TestListBoardsVersionWarningLazyPerGeneration: the warning rides
// list_boards, is probed lazily — ONE daemon_info per client
// generation (the second listing costs zero probes) — and a
// reconnect re-probes (the generation moved). A matching pair warns
// nothing.
func TestListBoardsVersionWarningLazyPerGeneration(t *testing.T) {
	rf := newReconFake(t)
	rf.setScript(reconFakeOpts{daemonVer: "0.8.0", boards: []string{"d75884"}})
	e, _ := wireRecon(t, rf, Options{Holder: "mcp-fixed01", MCPVersion: "0.8.1"})

	warnOf := func(res *mcpsdk.CallToolResult) string {
		sc := structured(t, res)
		w, _ := sc["daemon_version_warning"].(string)
		return w
	}

	res := e.call("xuansi_list_boards", nil)
	if res.IsError {
		t.Fatalf("list_boards failed: %s", resultText(t, res))
	}
	w := warnOf(res)
	if !containsAll(w, "mcp_version 0.8.1", "daemon_version 0.8.0", "daemon_pid 4242", "xuansi_daemon_info") {
		t.Fatalf("warning = %q, want the mismatch coaching naming versions, pid and the seat", w)
	}
	if n := rf.countOf(1, "daemon_info"); n != 1 {
		t.Fatalf("daemon_info probed %d times on the first listing, want exactly 1", n)
	}

	// the second listing is cached: zero new probes
	res = e.call("xuansi_list_boards", nil)
	if res.IsError {
		t.Fatalf("second list_boards failed: %s", resultText(t, res))
	}
	if warnOf(res) != w {
		t.Fatalf("cached warning drifted: %q vs %q", warnOf(res), w)
	}
	if n := rf.countOf(1, "daemon_info"); n != 1 {
		t.Fatalf("the cached listing still probed: %d daemon_info calls", n)
	}

	// a reconnect moves the generation: the next listing re-probes on
	// the fresh connection and re-derives the warning
	rf.killConn(t, 1)
	waitDead(t, e.ts)
	res = e.call("xuansi_list_boards", nil)
	if res.IsError {
		t.Fatalf("post-reconnect list_boards failed: %s", resultText(t, res))
	}
	if warnOf(res) == "" {
		t.Fatal("the post-reconnect listing lost the warning")
	}
	if n := rf.countOf(2, "daemon_info"); n != 1 {
		t.Fatalf("connection 2 saw %d daemon_info probes, want 1 (re-probed per generation)", n)
	}
}

// TestListBoardsNoWarningWhenMatchedOrUnpinned: a matching pair (or a
// build that pinned no version) warns nothing and probes nothing.
func TestListBoardsNoWarningWhenMatchedOrUnpinned(t *testing.T) {
	t.Run("matched", func(t *testing.T) {
		rf := newReconFake(t)
		rf.setScript(reconFakeOpts{daemonVer: "v0.8.1", boards: []string{"d75884"}})
		e, _ := wireRecon(t, rf, Options{Holder: "mcp-fixed01", MCPVersion: "0.8.1"})
		res := e.call("xuansi_list_boards", nil)
		if res.IsError {
			t.Fatalf("list_boards failed: %s", resultText(t, res))
		}
		if sc := structured(t, res); sc["daemon_version_warning"] != nil {
			t.Fatalf("a matched pair carries a warning: %v", sc["daemon_version_warning"])
		}
	})
	t.Run("unpinned mcp version", func(t *testing.T) {
		rf := newReconFake(t)
		rf.setScript(reconFakeOpts{daemonVer: "0.8.1", boards: []string{"d75884"}})
		e, _ := wireRecon(t, rf, Options{Holder: "mcp-fixed01"}) // MCPVersion ""
		res := e.call("xuansi_list_boards", nil)
		if res.IsError {
			t.Fatalf("list_boards failed: %s", resultText(t, res))
		}
		if sc := structured(t, res); sc["daemon_version_warning"] != nil {
			t.Fatalf("an unpinned build carries a warning: %v", sc["daemon_version_warning"])
		}
		if n := rf.countOf(1, "daemon_info"); n != 0 {
			t.Fatalf("an unpinned build still probed: %d daemon_info calls", n)
		}
	})
}

// TestVersionMatchTable: the comparison helper's ladder, pinned.
func TestVersionMatchTable(t *testing.T) {
	cases := []struct {
		mcp, daemon string
		want        bool
	}{
		{"", "", true},            // neither face pinned a version: dev/dev
		{"", "0.8.1", false},      // a missing half never matches
		{"0.8.1", "", false},      // ...either half
		{"0.8.1", "0.8.1", true},  // exact
		{"v0.8.1", "0.8.1", true}, // v-prefix tolerated (either side)
		{"0.8.1", "v0.8.1", true},
		{"0.8.1", "0.8.2", false},
		{"v0.8.1-rc.1", "0.8.1-rc.1", true},
		{"dev", "dev", true},
		{"dev", "0.8.1", false},
	}
	for _, c := range cases {
		if got := versionMatch(c.mcp, c.daemon); got != c.want {
			t.Errorf("versionMatch(%q, %q) = %v, want %v", c.mcp, c.daemon, got, c.want)
		}
	}
}

// TestListBoardsWarningPre081Daemon: a pre-0.8.1 daemon (the
// unknown-request refusal) is a mismatch by construction — the
// warning names the "<0.8.1>" marker and no pid (the daemon cannot
// report either).
func TestListBoardsWarningPre081Daemon(t *testing.T) {
	rf := newReconFake(t)
	rf.setScript(reconFakeOpts{daemonVer: "", boards: []string{"d75884"}}) // the refusal
	e, _ := wireRecon(t, rf, Options{Holder: "mcp-fixed01", MCPVersion: "0.8.1"})

	res := e.call("xuansi_list_boards", nil)
	if res.IsError {
		t.Fatalf("list_boards failed: %s", resultText(t, res))
	}
	w, _ := structured(t, res)["daemon_version_warning"].(string)
	if !containsAll(w, "mcp_version 0.8.1", "daemon_version <0.8.1>", "xuansi_daemon_info", "restart") {
		t.Fatalf("warning = %q, want the <0.8.1> mismatch coaching", w)
	}
	if strings.Contains(w, "daemon_pid") {
		t.Fatalf("warning names a pid the daemon never reported: %q", w)
	}
}

// containsAll reports whether s contains every want (assert helper).
func containsAll(s string, wants ...string) bool {
	for _, w := range wants {
		if !strings.Contains(s, w) {
			return false
		}
	}
	return true
}
