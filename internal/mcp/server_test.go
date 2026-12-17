package mcp

// server_test.go — the static tool face tested end-to-end: a fake
// daemon over a real unix socket (the internal/apiclient harness
// pattern), a real apiclient.Client, and a REAL MCP server↔client pair
// over the go-sdk's in-memory transport — so every test exercises the
// exact wiring `xuansi mcp` serves: SDK schema inference, typed
// handlers, tool-error packing. The fake daemon asserts the
// server.Request each tool actually sends.

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"xuansi/internal/apiclient"
	"xuansi/internal/server"
	"xuansi/internal/testutil"
)

// ---------------------------------------------------------------------------
// fake daemon harness (mirrors internal/apiclient/client_test.go)

// fakeDaemon is a scriptable stand-in daemon: one accepted connection
// per test, handed to a handler closure speaking the framed-JSON
// contract (internal/server/proto.go).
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

// step is one scripted reply: a result, a structured refusal, or an
// abrupt connection death (no reply at all).
type step struct {
	result map[string]any
	rerr   *server.RPCError
	death  bool
}

// serveScript answers each request from the script in order and
// publishes every request it reads on the returned channel (buffered;
// under-receiving surfaces as a timeout, over-receiving as an
// "unexpected request" error — the zero-contact proof rides on that).
func (fd *fakeDaemon) serveScript(t *testing.T, script []step) chan server.Request {
	t.Helper()
	reqs := make(chan server.Request, 16)
	fd.serve(t, func(conn net.Conn) {
		for i := 0; ; i++ {
			var req server.Request
			if err := server.ReadMsg(conn, &req); err != nil {
				return // client close / broken pipe: expected shutdown path
			}
			select {
			case reqs <- req:
			default:
				t.Errorf("fake daemon: unexpected extra request %+v", req)
			}
			if i >= len(script) {
				t.Errorf("fake daemon: request %d (%s) beyond the %d-step script", i, req.Type, len(script))
				return
			}
			st := script[i]
			if st.death {
				conn.Close() // abrupt death, no reply
				return
			}
			rep := &server.Reply{Type: "reply", ID: req.ID, Result: st.result}
			if st.rerr != nil {
				rep = &server.Reply{Type: "reply", ID: req.ID, Error: st.rerr}
			}
			if err := server.WriteMsg(conn, rep); err != nil {
				t.Errorf("fake daemon reply: %v", err)
			}
		}
	})
	return reqs
}

// ---------------------------------------------------------------------------
// MCP environment: fake daemon ← apiclient ← MCP server ⇄ MCP client

// env is one wired test environment over the in-memory MCP transport.
type env struct {
	t    *testing.T
	c    *apiclient.Client
	ts   *toolset // the registered toolset (tests drive its dynamic face)
	stop func()   // the dynamic refresh loop's stop func (no-op when off)
	ss   *mcpsdk.ServerSession
	cl   *mcpsdk.ClientSession
}

// wireMCPClient wires the MCP half (apiclient ← server ⇄ in-memory
// client) against a caller-owned fake daemon, with caller-supplied
// client options (e.g. a ToolListChangedHandler). The toolset is built
// explicitly (not via RegisterTools) so tests hold it for direct
// refreshDynamic drives; wireMCP is the nil-client-opts convenience.
func wireMCPClient(t *testing.T, fd *fakeDaemon, opts Options, copts *mcpsdk.ClientOptions) *env {
	t.Helper()
	return wireMCPSock(t, fd.path, opts, copts)
}

// wireMCPSock is the wiring itself, against a daemon LISTENING AT
// sock — a caller-owned fake's socket (wireMCPClient) or a real
// in-process server's (the alias face's restart test, boards_alias_test.go).
func wireMCPSock(t *testing.T, sock string, opts Options, copts *mcpsdk.ClientOptions) *env {
	t.Helper()
	c, err := apiclient.Dial(sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(&mcpsdk.Implementation{Name: "xuansi", Version: "test"})
	ts := newToolset(c, opts)
	ts.register(srv)
	ts.dyn = newDynState()
	stop := ts.startDynamic(srv, opts.Refresh)

	ctx := context.Background()
	ct, st := mcpsdk.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "test-client", Version: "0"}, copts).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, c: c, ts: ts, stop: stop, ss: ss, cl: cl}
	t.Cleanup(func() {
		stop()          // the refresh loop goes down before the connection it rides
		ts.stopEvents() // the event face's feed + notifier (no-op for the loop's own stop)
		ts.closeLA()    // the LA face's dedicated long-call lane (no-op when never dialed)
		cl.Close()
		ss.Close()
		c.Close()
	})
	return e
}

// wireMCP wires the MCP half against a caller-owned fake daemon — for
// scripted daemons beyond serveScript's fixed reply queue (e.g.
// request-dependent behavior).
func wireMCP(t *testing.T, fd *fakeDaemon, opts Options) *env {
	return wireMCPClient(t, fd, opts, nil)
}

// newEnv wires a full environment against a scripted fake daemon.
func newEnv(t *testing.T, script []step, opts Options) (*env, chan server.Request) {
	t.Helper()
	fd := newFakeDaemon(t)
	reqs := fd.serveScript(t, script)
	return wireMCP(t, fd, opts), reqs
}

// call invokes one tool; tool errors (IsError results) are part of the
// contract, so they return as results rather than failing here.
func (e *env) call(name string, args map[string]any) *mcpsdk.CallToolResult {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := e.cl.CallTool(ctx, &mcpsdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		e.t.Fatalf("call %s: %v", name, err)
	}
	return res
}

// callAsync invokes one tool on its own goroutine — concurrent-call
// scenarios, observed under a timeout via waitResult.
func (e *env) callAsync(name string, args map[string]any) chan *mcpsdk.CallToolResult {
	out := make(chan *mcpsdk.CallToolResult, 1)
	go func() { out <- e.call(name, args) }()
	return out
}

// waitResult receives one async tool result within 5s or fails.
func waitResult(t *testing.T, ch <-chan *mcpsdk.CallToolResult, what string) *mcpsdk.CallToolResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return nil
	}
}

// resultText returns the first text content of a tool result.
func resultText(t *testing.T, res *mcpsdk.CallToolResult) string {
	t.Helper()
	for _, c := range res.Content {
		if tc, ok := c.(*mcpsdk.TextContent); ok {
			return tc.Text
		}
	}
	t.Fatalf("result carries no text content: %+v", res.Content)
	return ""
}

// structured returns the structured content as a JSON object map.
func structured(t *testing.T, res *mcpsdk.CallToolResult) map[string]any {
	t.Helper()
	m, ok := res.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("structured content = %#v, want a JSON object", res.StructuredContent)
	}
	return m
}

// wantReq receives the next request the daemon saw, or fails.
func wantReq(t *testing.T, reqs chan server.Request) server.Request {
	t.Helper()
	select {
	case r := <-reqs:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the daemon to receive a request")
		return server.Request{}
	}
}

// noContact asserts the daemon saw nothing — the zero-contact proof
// for client-side refusals (bounded quiet window, apiclient-suite
// style).
func noContact(t *testing.T, reqs chan server.Request) {
	t.Helper()
	select {
	case r := <-reqs:
		t.Fatalf("daemon was contacted despite a client-side refusal: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
}

// staticTools is GONE: the test-side hand copy of the
// static tool list drifted every time a face extended the contract
// (its count prose said 17 when the list was 20). Both pins —
// TestRegistersExactStaticToolset here and TestStaticToolNamesSingleSource
// (tools_static_test.go) — now derive from the PRODUCTION
// staticToolNames (tools_static.go), the same lockstep-pinned list the
// register calls keep; adding a tool without the list fails loudly.

// ---------------------------------------------------------------------------
// registration, holder identity, error mapping

// TestRegistersExactStaticToolset: the served tool list is exactly the
// production staticToolNames list (the daemon-surface set, since
// extended by events_recent, the workspace tools, capture, and
// fs_rm/driver_pull/session_reset — the count
// drifts BY DESIGN as each face extends the same static contract, so
// the pin is the shared list, never a hand-copied count: drift fails
// here and again in TestStaticToolNamesSingleSource), each with a
// non-empty agent-facing description, and the inferred schemas mark
// the required/optional split the handlers rely on (board required,
// holder/transport optional).
func TestRegistersExactStaticToolset(t *testing.T) {
	e, _ := newEnv(t, nil, Options{Holder: "mcp-fixed01"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lr, err := e.cl.ListTools(ctx, &mcpsdk.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	desc := map[string]string{}
	for _, tool := range lr.Tools {
		got = append(got, tool.Name)
		desc[tool.Name] = tool.Description
		if tool.Description == "" {
			t.Errorf("tool %s has an empty description", tool.Name)
		}
	}
	sort.Strings(got)
	want := append([]string(nil), staticToolNames...)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("served tools = %v, want exactly %v", got, want)
	}

	byName := map[string]map[string]any{}
	for _, tool := range lr.Tools {
		m, ok := tool.InputSchema.(map[string]any)
		if !ok {
			t.Fatalf("tool %s input schema = %#v, want a JSON object", tool.Name, tool.InputSchema)
		}
		byName[tool.Name] = m
	}
	required := func(schema map[string]any) map[string]bool {
		out := map[string]bool{}
		if r, ok := schema["required"].([]any); ok {
			for _, x := range r {
				if s, ok := x.(string); ok {
					out[s] = true
				}
			}
		}
		return out
	}
	if r := required(byName["xuansi_board_status"]); !r["board"] || r["holder"] {
		t.Errorf("board_status required = %v, want board required and no holder field", r)
	}
	if r := required(byName["xuansi_lease"]); !r["board"] || r["holder"] || r["transport"] {
		t.Errorf("lease required = %v, want only board (holder/transport optional)", r)
	}
	if r := required(byName["xuansi_run_lua"]); !r["board"] || !r["code"] || r["args"] || r["holder"] {
		t.Errorf("run_lua required = %v, want board+code only", r)
	}
	if r := required(byName["xuansi_events_recent"]); !r["board"] || r["source_prefix"] || r["limit"] {
		t.Errorf("events_recent required = %v, want only board (source_prefix/limit optional)", r)
	}
	if r := required(byName["xuansi_ws_put"]); !r["name"] || !r["version"] || !r["content"] {
		t.Errorf("ws_put required = %v, want name+version+content", r)
	}
	if r := required(byName["xuansi_driver_push"]); !r["board"] || !r["name"] || r["version"] || r["holder"] {
		t.Errorf("driver_push required = %v, want board+name only (version/holder optional)", r)
	}
	// the polling tool carries the events face's arming precondition
	// (final review): gpio.N/uartN.rx/stdout/net flow only after the
	// source is armed board-side, and xuansi_capture is this face's
	// in-contract arming path.
	if d := desc["xuansi_events_recent"]; !strings.Contains(d, "armed") || !strings.Contains(d, "xuansi_capture") {
		t.Errorf("events_recent description = %q, want the arming precondition naming xuansi_capture", d)
	}
}

// TestStaticToolsDeCamerad: the camera face is retired —
// tools/list serves exactly the staticToolNames count (24 since the
// retirement; the pin pair, job_wait, and the reference/lint/doc
// tools ride on top) and none of
// them is a camera tool. This is the seat-facing pin (an agent reads
// tools/list, not Go tables): a camera tool reappearing fails here
// even if staticToolNames were internally consistent with it.
func TestStaticToolsDeCamerad(t *testing.T) {
	e, _ := newEnv(t, nil, Options{Holder: "mcp-fixed01"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lr, err := e.cl.ListTools(ctx, &mcpsdk.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	if len(lr.Tools) != len(staticToolNames) {
		names := make([]string, len(lr.Tools))
		for i, tool := range lr.Tools {
			names[i] = tool.Name
		}
		t.Fatalf("tools/list serves %d tools, want exactly %d (%v)", len(lr.Tools), len(staticToolNames), names)
	}
	for _, tool := range lr.Tools {
		if strings.Contains(tool.Name, "camera") {
			t.Errorf("tool %s survived the camera retirement", tool.Name)
		}
	}
}

// TestListBoardsBootIdentity: the daemon's boot-identity
// fields cross the MCP mapping — a list_boards entry carrying
// boot_epoch/reset_reason/last_seen answers with all three (before
// the fix, the agent seat could not see a board's boot identity at all).
func TestListBoardsBootIdentity(t *testing.T) {
	e, _ := newEnv(t, []step{{result: map[string]any{
		"boards": []any{map[string]any{
			"mac6": "d75884", "alias": "bench1",
			"sources": []any{"usb", "mdns"}, "host": "xuansi-d75884.local",
			"port": 7777.0, "fw": "dcaa9ae", "fw_version": "0.2.0",
			"boot_epoch":   8.0,
			"reset_reason": "usb",
			"last_seen":    "2026-11-09T12:34:56Z",
		}},
	}}}, Options{})
	res := e.call("xuansi_list_boards", map[string]any{})
	if res.IsError {
		t.Fatalf("list_boards failed: %s", resultText(t, res))
	}
	m := structured(t, res)
	boards, _ := m["boards"].([]any)
	if len(boards) != 1 {
		t.Fatalf("boards = %#v, want the one board", m["boards"])
	}
	b0, _ := boards[0].(map[string]any)
	if b0["boot_epoch"] != 8.0 {
		t.Errorf("boot_epoch = %#v, want 8", b0["boot_epoch"])
	}
	if b0["reset_reason"] != "usb" {
		t.Errorf("reset_reason = %#v, want usb", b0["reset_reason"])
	}
	if b0["last_seen"] != "2026-11-09T12:34:56Z" {
		t.Errorf("last_seen = %#v, want the daemon's RFC3339 crossing time", b0["last_seen"])
	}
}

// TestListBoardsChipColumn: the daemon board list's chip
// column (hello-cached) crosses the mapping — the pairing decision's
// architecture source must be VISIBLE at the seat, honestly absent
// before the first hello crossing.
func TestListBoardsChipColumn(t *testing.T) {
	e, _ := newEnv(t, []step{{result: map[string]any{
		"boards": []any{
			map[string]any{
				"mac6": "d75884", "alias": "bench1",
				"sources": []any{"usb"}, "chip": "ESP32-S3", "fw": "dcaa9ae",
			},
			map[string]any{"mac6": "aabbcc", "sources": []any{"mdns"}},
		},
	}}}, Options{Holder: "mcp-fixed01"})
	res := e.call("xuansi_list_boards", nil)
	if res.IsError {
		t.Fatalf("list_boards failed: %s", resultText(t, res))
	}
	m := structured(t, res)
	boards, _ := m["boards"].([]any)
	if len(boards) != 2 {
		t.Fatalf("boards = %#v, want the two-board list", m["boards"])
	}
	b0, _ := boards[0].(map[string]any)
	if b0["chip"] != "ESP32-S3" {
		t.Errorf("board[0].chip = %#v, want ESP32-S3 (the hello-cached chip)", b0["chip"])
	}
	b1, _ := boards[1].(map[string]any)
	if _, ok := b1["chip"]; ok {
		t.Errorf("board[1].chip = %#v, want honest absence (no hello crossing yet)", b1["chip"])
	}
}

// TestListBoardsTransportAlwaysPresent: the
// omitempty asymmetry fix made transport ALWAYS present
// on list_boards entries — the empty string IS the no-live-controller
// verdict. A board the daemon has never controlled must still carry the
// key (a client must never distinguish an absent key from an empty
// route); a controlled one carries the live route.
func TestListBoardsTransportAlwaysPresent(t *testing.T) {
	e, _ := newEnv(t, []step{{result: map[string]any{
		"boards": []any{
			map[string]any{
				"mac6": "d75884", "sources": []any{"usb"},
				"transport": "usb",
			},
			map[string]any{"mac6": "aabbcc", "sources": []any{"mdns"}},
		},
	}}}, Options{})
	res := e.call("xuansi_list_boards", nil)
	if res.IsError {
		t.Fatalf("list_boards failed: %s", resultText(t, res))
	}
	m := structured(t, res)
	boards, _ := m["boards"].([]any)
	if len(boards) != 2 {
		t.Fatalf("boards = %#v, want the two-board list", m["boards"])
	}
	b0, _ := boards[0].(map[string]any)
	if b0["transport"] != "usb" {
		t.Errorf("board[0].transport = %#v, want the live route usb", b0["transport"])
	}
	b1, _ := boards[1].(map[string]any)
	v, ok := b1["transport"]
	if !ok {
		t.Errorf("board[1].transport absent — the omitempty asymmetry is back (want the always-present empty string)")
	} else if v != "" {
		t.Errorf("board[1].transport = %#v, want the empty string (no live controller)", v)
	}
}

// TestListBoardsLeaseColumnPassesThrough: the daemon's per-board
// lease column crosses the typed decode — live holder/session/since
// (grace_deadline only when the daemon sent it), null when free.
func TestListBoardsLeaseColumnPassesThrough(t *testing.T) {
	e, _ := newEnv(t, []step{{result: map[string]any{
		"boards": []any{
			map[string]any{
				"mac6": "d75884", "sources": []any{"usb"},
				"lease": map[string]any{
					"holder": "e1", "session": 3.0, "since": "2026-11-23T00:00:00Z",
				},
			},
			map[string]any{
				"mac6": "bb77cc", "sources": []any{"mdns"},
				"lease": map[string]any{
					"holder": "e2", "session": 5.0, "since": "2026-11-23T01:00:00Z",
					"grace_deadline": "2026-11-23T01:02:00Z",
				},
			},
			map[string]any{"mac6": "aabbdd", "sources": []any{"mdns"}, "lease": nil},
		},
	}}}, Options{})
	res := e.call("xuansi_list_boards", nil)
	if res.IsError {
		t.Fatalf("list_boards failed: %s", resultText(t, res))
	}
	m := structured(t, res)
	boards, _ := m["boards"].([]any)
	if len(boards) != 3 {
		t.Fatalf("boards = %#v, want the three-board list", m["boards"])
	}
	live, _ := boards[0].(map[string]any)
	llease, _ := live["lease"].(map[string]any)
	if llease == nil || llease["holder"] != "e1" || llease["session"] != 3.0 || llease["since"] != "2026-11-23T00:00:00Z" {
		t.Errorf("live lease = %#v, want holder e1/session 3/since", live["lease"])
	}
	if _, ok := llease["grace_deadline"]; ok {
		t.Errorf("live grace_deadline = %#v, want honest absence while the holder is live", llease["grace_deadline"])
	}
	grace, _ := boards[1].(map[string]any)
	glease, _ := grace["lease"].(map[string]any)
	if glease == nil || glease["grace_deadline"] != "2026-11-23T01:02:00Z" {
		t.Errorf("grace lease = %#v, want the grace deadline carried through", grace["lease"])
	}
	free, _ := boards[2].(map[string]any)
	if v, ok := free["lease"]; !ok || v != nil {
		t.Errorf("free board lease = %#v (present=%v), want the explicit null", v, ok)
	}
}

// TestListBoardsModelPassesThrough: the model chain's columns cross
// the typed decode — model + model_source on a conf board and on an
// eFuse board whose id the daemon's table knows. A board whose source
// is unknown carries NO model key (honest absence, never an empty
// string), and so does an eFuse board whose id the table MISSES — the
// source tells them apart; a daemon that sends neither key (an older
// one) still reads "unknown" — model_source is ALWAYS present, the
// transport precedent. The raw eFuse record (model_id + mfg_date)
// passes through beside the verdict, present together and only when
// the daemon's row carries it — a conf override or a table miss does
// not hide it. The column claims are documented on both board tools'
// Descs.
func TestListBoardsModelPassesThrough(t *testing.T) {
	e, _ := newEnv(t, []step{{result: map[string]any{
		"boards": []any{
			map[string]any{"mac6": "d75884", "model": "goouuu-s3cam-v1.3", "model_source": "conf",
				"model_id": 683, "mfg_date": "2026-11-20"},
			map[string]any{"mac6": "aabbcc", "model": "table-1", "model_source": "efuse",
				"model_id": 684, "mfg_date": "2026-11-21"},
			map[string]any{"mac6": "bb77cc", "model": "", "model_source": "efuse",
				"model_id": 685, "mfg_date": "2026-11-22"},
			map[string]any{"mac6": "0d0e0f", "model": "", "model_source": "unknown"},
			map[string]any{"mac6": "cafe01"},
			map[string]any{"mac6": "beef00", "model_source": "efuse", "model_id": 0, "mfg_date": ""},
		},
	}}}, Options{Holder: "mcp-fixed01"})
	res := e.call("xuansi_list_boards", nil)
	if res.IsError {
		t.Fatalf("list_boards failed: %s", resultText(t, res))
	}
	boards, _ := structured(t, res)["boards"].([]any)
	if len(boards) != 6 {
		t.Fatalf("boards = %#v, want the six-board list", structured(t, res)["boards"])
	}
	b0, _ := boards[0].(map[string]any)
	if b0["model"] != "goouuu-s3cam-v1.3" || b0["model_source"] != "conf" {
		t.Errorf("conf board = %v/%v, want goouuu-s3cam-v1.3/conf", b0["model"], b0["model_source"])
	}
	checkRecordColumn(t, b0, "conf board with a record", true, 683, "2026-11-20")
	b1, _ := boards[1].(map[string]any)
	if b1["model"] != "table-1" || b1["model_source"] != "efuse" {
		t.Errorf("efuse table-hit board = %v/%v, want table-1/efuse", b1["model"], b1["model_source"])
	}
	checkRecordColumn(t, b1, "efuse table-hit board", true, 684, "2026-11-21")
	// the table miss and the unknown board: no model either way, the
	// source (and, for the miss, the record) tells them apart
	for i, why := range map[int]string{3: "unknown-source row", 4: "row from a daemon without the keys"} {
		b, _ := boards[i].(map[string]any)
		if v, present := b["model"]; present {
			t.Errorf("%s carries model = %#v, want the key absent", why, v)
		}
		if v, present := b["model_source"]; !present || v != "unknown" {
			t.Errorf("%s model_source = %#v (present=%v), want the always-present \"unknown\"", why, v, present)
		}
		checkRecordColumn(t, b, why, false, 0, "")
	}
	miss, _ := boards[2].(map[string]any)
	if v, present := miss["model"]; present {
		t.Errorf("table-miss board carries model = %#v, want the key absent (model_source says efuse)", v)
	}
	if miss["model_source"] != "efuse" {
		t.Errorf("table-miss board model_source = %v, want efuse", miss["model_source"])
	}
	checkRecordColumn(t, miss, "table-miss board", true, 685, "2026-11-22")
	// a record is passed through as it came, zero id and empty date
	// included: the columns ride the record's PRESENCE, not its values
	zero, _ := boards[5].(map[string]any)
	checkRecordColumn(t, zero, "zero-id record board", true, 0, "")

	// the column claims are documented where the seat serves it — and
	// claim no more than is true. The daemon passes whatever integer the
	// board reports (the RECORD stores 24 bits; nothing here checks a
	// ceiling), and a model absent under model_source "efuse" means the
	// daemon's model table has no entry for that id — the production
	// table is empty by design, so nothing "predates" anything today.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lr, err := e.cl.ListTools(ctx, &mcpsdk.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	descs := map[string]string{}
	for _, tool := range lr.Tools {
		descs[tool.Name] = tool.Description
	}
	for _, name := range []string{"xuansi_list_boards", "xuansi_board_status"} {
		for _, want := range []string{"model_source", "model=", "model_id", "mfg_date", "the daemon's model table has no entry for this id"} {
			if !strings.Contains(descs[name], want) {
				t.Errorf("%s Desc lacks %q (the model columns, the raw record, the conf override's spelling, the table-miss coach)", name, want)
			}
		}
		if strings.Contains(descs[name], "predates") {
			t.Errorf("%s Desc still says \"predates\": the production model table is empty by design — a miss is a missing entry, not an old table", name)
		}
	}
	for field, want := range map[string]string{
		"ModelID": "the integer the board reports (the record stores 24 bits)",
		"Model":   "the daemon's model table has no entry for this id",
	} {
		f, ok := reflect.TypeOf(boardInfo{}).FieldByName(field)
		if !ok {
			t.Fatalf("boardInfo lost its %s field", field)
		}
		tag := f.Tag.Get("jsonschema")
		if !strings.Contains(tag, want) {
			t.Errorf("boardInfo.%s schema text lacks %q: %q", field, want, tag)
		}
		for _, overClaim := range []string{"a 24-bit integer", "predates"} {
			if strings.Contains(tag, overClaim) {
				t.Errorf("boardInfo.%s schema text over-claims %q: %q", field, overClaim, tag)
			}
		}
	}
}

// checkRecordColumn asserts one MCP board row's raw eFuse record
// columns: absent (neither key), or present together with exactly this
// id (a JSON number) and date — presence is a fact of its own, so a
// zero id with an empty date is a PRESENT record, not an absent one.
func checkRecordColumn(t *testing.T, b map[string]any, where string, present bool, wantID int, wantDate string) {
	t.Helper()
	id, hasID := b["model_id"]
	date, hasDate := b["mfg_date"]
	if !present {
		if hasID || hasDate {
			t.Errorf("%s carries the record columns model_id=%v / mfg_date=%#v, want both keys absent", where, id, date)
		}
		return
	}
	if !hasID || !hasDate {
		t.Errorf("%s record columns = model_id present=%v / mfg_date present=%v, want both present", where, hasID, hasDate)
		return
	}
	if id != float64(wantID) || date != wantDate {
		t.Errorf("%s record columns = model_id %v / mfg_date %v, want %d / %q", where, id, date, wantID, wantDate)
	}
}

// TestBoardStatusModelPassesThrough: board_status's board view is the
// daemon's map verbatim — the model pair and the raw eFuse record ride
// it untouched: the conf verdict, the table miss and the honest unknown
// alike, the record a JSON number.
func TestBoardStatusModelPassesThrough(t *testing.T) {
	e, _ := newEnv(t, []step{
		{result: map[string]any{"connected": false, "board": map[string]any{
			"mac6": "d75884", "model": "conf-1", "model_source": "conf",
			"model_id": 683, "mfg_date": "2026-11-20"}}},
		{result: map[string]any{"connected": false, "board": map[string]any{
			"mac6": "aabbcc", "model_source": "unknown"}}},
		{result: map[string]any{"connected": false, "board": map[string]any{
			"mac6": "bb77cc", "model_source": "efuse", "model_id": 685, "mfg_date": "2026-11-22"}}},
	}, Options{Holder: "mcp-fixed01"})
	res := e.call("xuansi_board_status", map[string]any{"board": "d75884"})
	if res.IsError {
		t.Fatalf("board_status failed: %s", resultText(t, res))
	}
	if bv := structured(t, res)["board"]; !reflect.DeepEqual(bv, map[string]any{
		"mac6": "d75884", "model": "conf-1", "model_source": "conf",
		"model_id": float64(683), "mfg_date": "2026-11-20"}) {
		t.Errorf("conf board view = %#v, want the daemon's map verbatim", bv)
	}
	res = e.call("xuansi_board_status", map[string]any{"board": "aabbcc"})
	if res.IsError {
		t.Fatalf("board_status failed: %s", resultText(t, res))
	}
	if bv := structured(t, res)["board"]; !reflect.DeepEqual(bv, map[string]any{
		"mac6": "aabbcc", "model_source": "unknown"}) {
		t.Errorf("unknown board view = %#v, want the daemon's map verbatim (no model, no record)", bv)
	}
	res = e.call("xuansi_board_status", map[string]any{"board": "bb77cc"})
	if res.IsError {
		t.Fatalf("board_status failed: %s", resultText(t, res))
	}
	if bv := structured(t, res)["board"]; !reflect.DeepEqual(bv, map[string]any{
		"mac6": "bb77cc", "model_source": "efuse", "model_id": float64(685), "mfg_date": "2026-11-22"}) {
		t.Errorf("table-miss board view = %#v, want the daemon's map verbatim (no model, the record shown)", bv)
	}
}

// TestDefaultHolderFormat: a zero Options generates a per-process
// holder "mcp-<8 hex>" — short, unique per process.
func TestDefaultHolderFormat(t *testing.T) {
	re := regexp.MustCompile(`^mcp-[0-9a-f]{8}$`)
	h1 := newHolderState("")
	if !re.MatchString(h1.def) {
		t.Errorf("generated holder %q does not match mcp-<8 hex>", h1.def)
	}
	h2 := newHolderState("")
	if h1.def == h2.def {
		t.Errorf("two generated holders collided: %s", h1.def)
	}
	if got := (newHolderState("pinned")).def; got != "pinned" {
		t.Errorf("pinned holder = %q, want \"pinned\"", got)
	}
}

// TestHolderEffectiveAndSettle: the effective-holder ladder (explicit
// > bound > default) and the settle mirror of the daemon's per-
// connection binding (first holder binds; a refused conflicting holder
// leaves it untouched).
func TestHolderEffectiveAndSettle(t *testing.T) {
	h := newHolderState("mcp-dflt")
	if got := h.effective(""); got != "mcp-dflt" {
		t.Errorf("effective(empty) = %q, want the default", got)
	}
	if got := h.effective("agent-1"); got != "agent-1" {
		t.Errorf("effective(explicit) = %q, want the explicit holder", got)
	}
	h.settle("mcp-dflt") // first reply binds the default
	if got := h.effective(""); got != "mcp-dflt" {
		t.Errorf("effective after settle = %q, want mcp-dflt", got)
	}
	h.settle("agent-1") // a conflicting holder was refused daemon-side: binding unchanged
	if got := h.effective(""); got != "mcp-dflt" {
		t.Errorf("effective after conflicting settle = %q, want the unchanged binding mcp-dflt", got)
	}

	fresh := newHolderState("mcp-dflt")
	fresh.settle("agent-1") // the FIRST holder the daemon saw binds
	if got := fresh.effective(""); got != "agent-1" {
		t.Errorf("effective after first-settle = %q, want agent-1", got)
	}
}

// TestHolderRefusalNeverSettles: a
// class-"holder" refusal means the daemon ALREADY had a different
// binding and never bound the sent holder — callHeld must not settle
// the mirror on it. Pre-fix, this pins the loser as the process
// identity while the mirror is still empty.
func TestHolderRefusalNeverSettles(t *testing.T) {
	fd := newFakeDaemon(t)
	fd.serveScript(t, []step{{rerr: &server.RPCError{
		Class: "holder",
		Msg:   `connection bound to holder "agent-x", request says "agent-y"`,
	}}})
	c, err := apiclient.Dial(fd.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ts := &toolset{c: c, holders: newHolderState("mcp-dflt")}
	_, callErr := ts.callHeld(context.Background(), server.Request{Type: "lease", Board: "d75884", Holder: "agent-y"})
	var rerr *server.RPCError
	if !errors.As(callErr, &rerr) || rerr.Class != "holder" {
		t.Fatalf("callHeld error = %v, want the holder-class refusal", callErr)
	}
	if got := ts.holders.effective(""); got != "mcp-dflt" {
		t.Errorf("effective after a holder refusal = %q, want the untouched default mcp-dflt (refused holders never settle)", got)
	}
}

// TestConcurrentFirstHoldersRideTheWinner (the race
// driven end-to-end): two concurrent first calls with different
// holders — the daemon binds whichever lands first (mirroring its
// bindHolder: first holder binds, different ones refused) and refuses
// the other. Whatever order the replies PROCESS client-side, a later
// default-holder call must ride the WINNER — the daemon's actual
// binding. Pre-fix, the loser's refusal processing before the
// winner's success poisoned the mirror with the loser's holder, and
// every subsequent default call failed with class "holder" until
// process restart; post-fix every interleaving converges on the
// winner, so this test is deterministic.
func TestConcurrentFirstHoldersRideTheWinner(t *testing.T) {
	fd := newFakeDaemon(t)
	reqs := make(chan server.Request, 8)
	fd.serve(t, func(conn net.Conn) {
		var bound string // the daemon's binding: the first holder it saw
		for {
			var req server.Request
			if err := server.ReadMsg(conn, &req); err != nil {
				return // client close: expected shutdown path
			}
			select {
			case reqs <- req:
			default:
				t.Errorf("fake daemon: unexpected extra request %+v", req)
			}
			var rep *server.Reply
			switch {
			case bound == "":
				bound = req.Holder // bindHolder: the first holder binds
				rep = &server.Reply{Type: "reply", ID: req.ID,
					Result: map[string]any{"board": "d75884", "holder": bound, "session": 1.0}}
			case req.Holder != bound:
				rep = &server.Reply{Type: "reply", ID: req.ID,
					Error: &server.RPCError{Class: "holder",
						Msg: fmt.Sprintf("connection bound to holder %q, request says %q", bound, req.Holder)}}
			default:
				rep = &server.Reply{Type: "reply", ID: req.ID,
					Result: map[string]any{"board": "d75884", "holder": bound}}
			}
			if err := server.WriteMsg(conn, rep); err != nil {
				t.Errorf("fake daemon reply: %v", err)
				return
			}
		}
	})
	e := wireMCP(t, fd, Options{Holder: "mcp-dflt"})

	outX := e.callAsync("xuansi_lease", map[string]any{"board": "d75884", "holder": "agent-x"})
	outY := e.callAsync("xuansi_lease", map[string]any{"board": "d75884", "holder": "agent-y"})
	resX := waitResult(t, outX, "the agent-x lease result")
	resY := waitResult(t, outY, "the agent-y lease result")

	winner, refusals := "", 0
	for _, res := range []*mcpsdk.CallToolResult{resX, resY} {
		if res.IsError {
			refusals++
			if got := resultText(t, res); !strings.HasPrefix(got, "holder: connection bound to holder") {
				t.Errorf("refusal text = %q, want the daemon's holder-class refusal", got)
			}
			continue
		}
		if h, _ := structured(t, res)["holder"].(string); h != "" {
			winner = h
		}
	}
	if refusals != 1 || winner == "" {
		t.Fatalf("want exactly one lease success + one holder refusal, got winner=%q refusals=%d", winner, refusals)
	}

	// the regression pin: the later DEFAULT-holder call rides the
	// winner (the daemon's actual binding) — under the poisoned mirror
	// it carried the refused loser and drew a second holder-class
	// refusal
	res := e.call("xuansi_release", map[string]any{"board": "d75884"})
	if res.IsError {
		t.Fatalf("post-race release failed (mirror poisoned?): %s", resultText(t, res))
	}
	wantReq(t, reqs) // lease winner
	wantReq(t, reqs) // lease loser
	if req := wantReq(t, reqs); req.Holder != winner {
		t.Errorf("post-race release holder = %q, want the winner %q", req.Holder, winner)
	}
}

// TestLeaseUSBWarningVerbatim: the USB-transport lease's DEGRADED state
// (the board was unresponsive and the one-shot reset fallback
// rebooted it) crosses into the result verbatim: transport, the honest
// rebooted:true, and the daemon's reboot disclosure.
func TestLeaseUSBWarningVerbatim(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{
		"board": "d75884", "holder": "mcp-fixed01", "session": 7.0,
		"transport": "usb", "rebooted": true, "transport_note": server.USBTransportNote,
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_lease", map[string]any{"board": "d75884", "transport": "usb"})
	if res.IsError {
		t.Fatalf("lease failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "lease" || req.Board != "d75884" || req.Transport != "usb" || req.Holder != "mcp-fixed01" {
		t.Errorf("lease request = %+v, want lease/d75884/usb/mcp-fixed01", req)
	}
	m := structured(t, res)
	if m["transport_note"] != server.USBTransportNote {
		t.Errorf("transport_note = %v, want the daemon's verbatim reboot disclosure", m["transport_note"])
	}
	if m["rebooted"] != true {
		t.Errorf("rebooted = %v, want true (the one-shot reset fallback state)", m["rebooted"])
	}
	if m["transport"] != "usb" || m["session"] != 7.0 {
		t.Errorf("lease result = %v, want transport usb session 7", m)
	}
}

// TestLeaseUSBNoResetFieldsVerbatim: the USB-transport lease's DEFAULT
// state (no-reset open — the board kept running) crosses just as
// verbatim: rebooted:false and the daemon's no-reset note. The two
// states together are the honest-rebooted contract the seat reads.
func TestLeaseUSBNoResetFieldsVerbatim(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{
		"board": "d75884", "holder": "mcp-fixed01", "session": 7.0,
		"transport": "usb", "rebooted": false, "transport_note": server.USBNoResetNote,
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_lease", map[string]any{"board": "d75884", "transport": "usb"})
	if res.IsError {
		t.Fatalf("lease failed: %s", resultText(t, res))
	}
	wantReq(t, reqs)
	m := structured(t, res)
	if m["rebooted"] != false {
		t.Errorf("rebooted = %v, want false (the no-reset default state)", m["rebooted"])
	}
	if m["transport_note"] != server.USBNoResetNote {
		t.Errorf("transport_note = %v, want the daemon's verbatim no-reset disclosure", m["transport_note"])
	}
	if m["transport"] != "usb" {
		t.Errorf("transport = %v, want usb", m["transport"])
	}
}

// TestLeaseDescriptionReflectsNoResetDefault: the seat's guidance must
// not claim a USB lease reboots by default — the tool description, the
// transport override's schema, and the result fields' schemas all say
// the no-reset default (state preserved) with the one-shot reset
// fallback as the ONLY reboot path, disclosed as rebooted:true.
func TestLeaseDescriptionReflectsNoResetDefault(t *testing.T) {
	e, _ := newEnv(t, nil, Options{Holder: "mcp-fixed01"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lr, err := e.cl.ListTools(ctx, &mcpsdk.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	var leaseDesc string
	var transportSchema map[string]any
	for _, tool := range lr.Tools {
		if tool.Name != "xuansi_lease" {
			continue
		}
		leaseDesc = tool.Description
		m, ok := tool.InputSchema.(map[string]any)
		if !ok {
			t.Fatalf("lease input schema = %#v, want a JSON object", tool.InputSchema)
		}
		props, _ := m["properties"].(map[string]any)
		transportSchema, _ = props["transport"].(map[string]any)
	}
	if leaseDesc == "" {
		t.Fatal("xuansi_lease tool not found")
	}
	for _, want := range []string{
		"does NOT reboot the board",
		"ONE-SHOT reset fallback",
		"rebooted",
	} {
		if !strings.Contains(leaseDesc, want) {
			t.Errorf("xuansi_lease description missing %q (no-reset semantics):\n%s", want, leaseDesc)
		}
	}
	if transportSchema == nil {
		t.Fatal("lease transport property schema not found")
	}
	desc, _ := transportSchema["description"].(string)
	for _, want := range []string{"NO RESET", "one-shot reset fallback"} {
		if !strings.Contains(desc, want) {
			t.Errorf("transport schema description missing %q:\n%s", want, desc)
		}
	}
}

// TestLeaseHolderOverrideReachesDaemon: an explicit holder input wins
// over the process default; omitted fields (transport) stay empty.
func TestLeaseHolderOverrideReachesDaemon(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{
		"board": "d75884", "holder": "agent-s1", "session": 2.0,
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_lease", map[string]any{"board": "d75884", "holder": "agent-s1"})
	if res.IsError {
		t.Fatalf("lease failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Holder != "agent-s1" {
		t.Errorf("holder reached daemon as %q, want the explicit agent-s1", req.Holder)
	}
	if req.Transport != "" {
		t.Errorf("transport = %q, want empty when omitted", req.Transport)
	}
	if m := structured(t, res); m["holder"] != "agent-s1" {
		t.Errorf("holder in result = %v, want agent-s1", m["holder"])
	}
}

// TestHolderOverrideSticksForLaterCalls: after an explicit holder
// binds the connection (the grace-adopt entry move), plain later calls
// ride the BOUND holder — not the process default, which the daemon
// would refuse with class "holder".
func TestHolderOverrideSticksForLaterCalls(t *testing.T) {
	e, reqs := newEnv(t, []step{
		{result: map[string]any{"board": "d75884", "holder": "agent-s1", "session": 2.0}},
		{result: map[string]any{"out": "ok"}},
	}, Options{Holder: "mcp-fixed01"})

	if res := e.call("xuansi_lease", map[string]any{"board": "d75884", "holder": "agent-s1"}); res.IsError {
		t.Fatalf("lease failed: %s", resultText(t, res))
	}
	wantReq(t, reqs) // the lease

	if res := e.call("xuansi_run_lua", map[string]any{"board": "d75884", "code": "return 1"}); res.IsError {
		t.Fatalf("run_lua after holder override failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "eval" || req.Holder != "agent-s1" {
		t.Errorf("post-override eval request = %+v, want holder agent-s1 (the bound holder)", req)
	}
}

// TestHeldErrorTextVerbatim: a daemon refusal crosses as a tool error
// whose text is EXACTLY "<class>: <msg>" — no wrapping, class intact.
func TestHeldErrorTextVerbatim(t *testing.T) {
	msg := "board d75884 leased by e1 since 2026-11-05T00:00:00Z (grace until 00:02:00Z; re-supply holder e1 to adopt)"
	e, _ := newEnv(t, []step{{rerr: &server.RPCError{Class: "held", Msg: msg, Holder: "e1"}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_lease", map[string]any{"board": "d75884"})
	if !res.IsError {
		t.Fatalf("held lease did not surface as a tool error: %+v", res)
	}
	if got := resultText(t, res); got != "held: "+msg {
		t.Errorf("error text = %q, want exactly %q", got, "held: "+msg)
	}
}

// TestBoardErrorTextVerbatim: a board-side class (with its byte
// suffix) crosses verbatim too — the class-transparent promise.
func TestBoardErrorTextVerbatim(t *testing.T) {
	e, _ := newEnv(t, []step{{rerr: &server.RPCError{
		Class: "rt", Msg: "attempt to index a nil value at byte 42",
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_run_lua", map[string]any{"board": "d75884", "code": "x()"})
	if !res.IsError {
		t.Fatalf("board rt error did not surface as a tool error: %+v", res)
	}
	if got := resultText(t, res); got != "rt: attempt to index a nil value at byte 42" {
		t.Errorf("error text = %q, want the verbatim board line", got)
	}
}

// TestInvokeRendersRebootBracket: the seat rendering pin — the
// agent-facing failure fields (the lease word + the classified reboot
// triple) ride invoke's as-is RPCError crossing, so the MCP tool error
// text is exactly "<class>: <agent sentence> [cause: …] [lease: …]
// [rebooted: true reset: task-wdt boot_epoch: 916]" — no rewording,
// no Go-chain vocabulary from a wrapped transport error. The control
// drops the new fields: no lease/reboot brackets may render. The
// daemon dispatches on the request's code (not a positional script),
// so each call's reply follows its own request — the test holds
// whichever call the client lands first, no script-order dependency.
func TestInvokeRendersRebootBracket(t *testing.T) {
	rb, ep := true, int64(916)
	const msg = "eval d75884: the op could not complete over the warm link"
	bracketErr := &server.RPCError{
		Class: "server", Msg: msg,
		Cause: "link dead", LeaseState: "held",
		Rebooted: &rb, ResetReason: "task-wdt", BootEpoch: &ep,
	}
	controlErr := &server.RPCError{Class: "server", Msg: msg, Cause: "link dead"}
	fd := newFakeDaemon(t)
	fd.serve(t, func(conn net.Conn) {
		for {
			var req server.Request
			if err := server.ReadMsg(conn, &req); err != nil {
				return
			}
			rerr := controlErr
			switch req.Code {
			case "boom()": // the failure carrying the reboot triple
				rerr = bracketErr
			case "ctl()": // the control: the same failure, fields dropped
			default:
				t.Errorf("fake daemon: unexpected code %q", req.Code)
			}
			if err := server.WriteMsg(conn, &server.Reply{Type: "reply", ID: req.ID, Error: rerr}); err != nil {
				t.Errorf("fake daemon reply: %v", err)
				return
			}
		}
	})
	e := wireMCP(t, fd, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_run_lua", map[string]any{"board": "d75884", "code": "boom()"})
	if !res.IsError {
		t.Fatalf("failed eval did not surface as a tool error: %+v", res)
	}
	got := resultText(t, res) // fetched once, reused below (the leak loop reads the same text)
	want := "server: " + msg + " [cause: link dead] [lease: held] [rebooted: true reset: task-wdt boot_epoch: 916]"
	if got != want {
		t.Errorf("reboot-bracket error text = %q, want %q", got, want)
	}
	for _, bad := range []string{"replclient:", "read tcp"} {
		if strings.Contains(got, bad) {
			t.Errorf("reboot-bracket error text leaks Go-chain vocabulary %q: %q", bad, got)
		}
	}

	res = e.call("xuansi_run_lua", map[string]any{"board": "d75884", "code": "ctl()"})
	if !res.IsError {
		t.Fatalf("control eval did not surface as a tool error: %+v", res)
	}
	got = resultText(t, res)
	wantCtl := "server: " + msg + " [cause: link dead]"
	if got != wantCtl {
		t.Errorf("control error text = %q, want %q (no empty lease/reboot brackets)", got, wantCtl)
	}
}

// TestDaemonDeathIsToolErrorNamingConnectionLoss: a dead daemon
// (transport-level failure, not a refusal) still surfaces as a tool
// error, worded so an agent can tell connection loss from refusal.
func TestDaemonDeathIsToolErrorNamingConnectionLoss(t *testing.T) {
	e, _ := newEnv(t, []step{{death: true}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_list_boards", nil)
	if !res.IsError {
		t.Fatalf("daemon death did not surface as a tool error: %+v", res)
	}
	if got := resultText(t, res); !strings.Contains(got, "daemon connection lost") {
		t.Errorf("error text = %q, want it to name daemon connection loss", got)
	}
}

// TestFsWriteAboveCapNowCrosses: a decoded payload above the board's
// 16384B single-op cap CROSSES to the daemon whole (the former
// client-side refusal is gone — the daemon chunks it onto the board);
// exactly 16384B still crosses too.
func TestFsWriteAboveCapNowCrosses(t *testing.T) {
	for _, n := range []int{16384, 16385, 40000} {
		data := make([]byte, n)
		for i := range data {
			data[i] = byte('a' + i%26)
		}
		e, reqs := newEnv(t, []step{{result: map[string]any{"size": float64(n)}}}, Options{Holder: "mcp-fixed01"})

		res := e.call("xuansi_fs_write", map[string]any{
			"board": "d75884", "path": "/big.bin",
			"data_b64": base64Std(t, data),
		})
		if res.IsError {
			t.Fatalf("n=%d: fs_write failed: %s", n, resultText(t, res))
		}
		req := wantReq(t, reqs)
		if req.Type != "fs_write" || len(req.Data) != n {
			t.Fatalf("n=%d: daemon saw %d bytes (type %s), want the whole payload", n, len(req.Data), req.Type)
		}
	}
}

// TestFsWriteInvalidBase64RefusedLocally: a data_b64 that does not
// decode is a local api-class refusal — no daemon contact.
func TestFsWriteInvalidBase64RefusedLocally(t *testing.T) {
	e, reqs := newEnv(t, nil, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_fs_write", map[string]any{
		"board": "d75884", "path": "/f.txt", "data_b64": "!!not-base64!!",
	})
	if !res.IsError {
		t.Fatalf("undecodable fs_write did not surface as a tool error: %+v", res)
	}
	got := resultText(t, res)
	for _, want := range []string{"api: fs_write /f.txt", "base64"} {
		if !strings.Contains(got, want) {
			t.Errorf("error text = %q, want it to contain %q", got, want)
		}
	}
	noContact(t, reqs)
}

// ---------------------------------------------------------------------------
// budget_ms domain validation + frames decode on the static eval
// face: out-of-domain budgets are refused client-side with zero
// daemon contact; valid budgets forward on server.Request.BudgetMs;
// eval replies' frames/frames_dropped decode into the typed out.
// ---------------------------------------------------------------------------

// TestRunLuaBudgetMsDomainAndForward: budget_ms is validated on the MCP
// face (1..30000, the board's own wire domain; anything else —
// negative, over-domain — is refused BEFORE any daemon contact, so the
// int-wrap corner a review flagged can never reach the wire); valid
// budgets forward on the request; omitted/0 rides as 0 (the session
// budget, key absent).
func TestRunLuaBudgetMsDomainAndForward(t *testing.T) {
	e, reqs := newEnv(t, []step{
		{result: map[string]any{"out": "ok"}}, // budget_ms 8000
		{result: map[string]any{"out": "ok"}}, // budget_ms 30000 (domain edge)
		{result: map[string]any{"out": "ok"}}, // omitted
		{result: map[string]any{"out": "ok"}}, // budget_ms 0 (rides omitted)
	}, Options{})

	for _, bad := range []float64{-1, 30001, 1 << 40} {
		res := e.call("xuansi_run_lua", map[string]any{"board": "d75884", "code": "return 1", "budget_ms": bad})
		if !res.IsError {
			t.Fatalf("budget_ms %v: accepted, want a refusal", bad)
		}
		if txt := resultText(t, res); !strings.Contains(txt, "budget_ms") || !strings.Contains(txt, "1..30000") {
			t.Fatalf("budget_ms %v refusal = %q, want it naming budget_ms and the 1..30000 domain", bad, txt)
		}
	}
	select {
	case r := <-reqs:
		t.Fatalf("an out-of-domain budget reached the daemon: %+v", r)
	case <-time.After(150 * time.Millisecond):
	}

	for _, ms := range []int64{8000, 30000, 0, 0} {
		args := map[string]any{"board": "d75884", "code": "return 1"}
		if ms != 0 {
			args["budget_ms"] = float64(ms)
		}
		res := e.call("xuansi_run_lua", args)
		if res.IsError {
			t.Fatalf("budget_ms %d: %s", ms, resultText(t, res))
		}
		req := wantReq(t, reqs)
		if req.Type != "eval" || req.BudgetMs != ms {
			t.Fatalf("daemon request = %s budget %d, want eval budget %d", req.Type, req.BudgetMs, ms)
		}
	}
}

// TestSubmitBudgetMsDomainAndForward: the same MCP-face domain gate and
// forwarding on the async half.
func TestSubmitBudgetMsDomainAndForward(t *testing.T) {
	e, reqs := newEnv(t, []step{
		{result: map[string]any{"tag": "j1", "queued": true}},
	}, Options{})

	res := e.call("xuansi_submit", map[string]any{"board": "d75884", "code": "shot()", "tag": "j1", "budget_ms": float64(-5)})
	if !res.IsError || !strings.Contains(resultText(t, res), "budget_ms") {
		t.Fatalf("negative budget on submit = %+v, want a refusal naming budget_ms", res)
	}
	select {
	case r := <-reqs:
		t.Fatalf("out-of-domain submit budget reached the daemon: %+v", r)
	case <-time.After(150 * time.Millisecond):
	}

	res = e.call("xuansi_submit", map[string]any{"board": "d75884", "code": "shot()", "tag": "j1", "budget_ms": float64(12000)})
	if res.IsError {
		t.Fatalf("valid submit budget: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "submit" || req.BudgetMs != 12000 {
		t.Fatalf("daemon request = %s budget %d, want submit budget 12000", req.Type, req.BudgetMs)
	}
}

// TestRunLuaDecodesFrames: the eval reply's frames array and drop count
// decode into the typed out (ch/name/data_b64 per frame).
func TestRunLuaDecodesFrames(t *testing.T) {
	jpeg := []byte{0xFF, 0xD8, 7, 7, 0xFF, 0xD9}
	e, _ := newEnv(t, []step{{result: map[string]any{
		"out":            "ok",
		"frames":         []any{map[string]any{"ch": float64(2), "name": "jpge", "data_b64": base64.StdEncoding.EncodeToString(jpeg)}},
		"frames_dropped": float64(3),
	}}}, Options{})

	res := e.call("xuansi_run_lua", map[string]any{"board": "d75884", "code": "shot()"})
	if res.IsError {
		t.Fatalf("run_lua: %s", resultText(t, res))
	}
	m := structured(t, res)
	frames, ok := m["frames"].([]any)
	if !ok || len(frames) != 1 {
		t.Fatalf("frames = %#v, want one entry", m["frames"])
	}
	fm, _ := frames[0].(map[string]any)
	if fm["ch"] != float64(2) || fm["name"] != "jpge" {
		t.Fatalf("frame meta = %#v, want ch=2 name=jpge", fm)
	}
	got, err := base64.StdEncoding.DecodeString(fmt.Sprint(fm["data_b64"]))
	if err != nil || !bytes.Equal(got, jpeg) {
		t.Fatalf("data_b64 decode = %x (err %v), want %x", got, err, jpeg)
	}
	if m["frames_dropped"] != float64(3) {
		t.Fatalf("frames_dropped = %#v, want 3", m["frames_dropped"])
	}
}
