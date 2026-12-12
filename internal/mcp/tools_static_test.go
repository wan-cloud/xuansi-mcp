package mcp

// tools_static_test.go — per-tool request-shape and result-mapping
// tests: the fake daemon asserts the server.Request each tool sends
// (type, board, holder, code/args/path/data fields) and the typed
// structured content each reply maps to.

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"xuansi/internal/server"
)

// base64Std encodes data with the standard alphabet (the data_b64
// convention the tools document).
func base64Std(t *testing.T, data []byte) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(data)
}

// TestListBoardsShapeAndMapping: empty input, a bare list_boards
// request (no holder — the proto types it holder-less), and the boards
// face mapping (mac6/alias/sources/host/fw, mdns_error).
func TestListBoardsShapeAndMapping(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{
		"boards": []any{
			map[string]any{
				"mac6": "d75884", "alias": "bench1",
				"sources": []any{"usb", "mdns"},
				"host":    "xuansi-d75884.local", "port": 8266.0,
				"usb_path": "/dev/serial/by-id/usb-1", "fw": "fw-2026-10-01",
				"fw_version": "0.2.0",
			},
			map[string]any{"mac6": "aabbcc", "sources": []any{"mdns"}},
		},
		"mdns_error": "",
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_list_boards", nil)
	if res.IsError {
		t.Fatalf("list_boards failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "list_boards" || req.Board != "" || req.Holder != "" {
		t.Errorf("list_boards request = %+v, want a bare list_boards (no board, no holder)", req)
	}

	m := structured(t, res)
	boards, ok := m["boards"].([]any)
	if !ok || len(boards) != 2 {
		t.Fatalf("boards = %#v, want the two-board list", m["boards"])
	}
	b0, _ := boards[0].(map[string]any)
	if b0["mac6"] != "d75884" || b0["alias"] != "bench1" || b0["fw"] != "fw-2026-10-01" || b0["fw_version"] != "0.2.0" {
		t.Errorf("board[0] = %v, want identity fields mapped (incl. fw_version)", b0)
	}
	if src, _ := b0["sources"].([]any); !reflect.DeepEqual(src, []any{"usb", "mdns"}) {
		t.Errorf("board[0].sources = %v, want [usb mdns]", b0["sources"])
	}
}

// TestListBoardsFreshnessFields (B15 §4.1⑥): the freshness face
// crosses to the MCP seat — transport, last_seen_age_ms (-1 default
// honest), stale — including the daemon-drift default (key absent →
// never-crossed, not a silent 0).
func TestListBoardsFreshnessFields(t *testing.T) {
	e, _ := newEnv(t, []step{{result: map[string]any{
		"boards": []any{
			map[string]any{
				"mac6": "d75884", "sources": []any{"mdns"},
				"transport": "tcp", "last_seen_age_ms": 4123.0, "stale": false,
			},
			map[string]any{"mac6": "aabbcc"}, // key-absent drift: -1/stale-absent
		},
	}}}, Options{Holder: "mcp-fixed01"})
	res := e.call("xuansi_list_boards", nil)
	if res.IsError {
		t.Fatalf("list_boards failed: %s", resultText(t, res))
	}
	m := structured(t, res)
	boards, _ := m["boards"].([]any)
	b0, _ := boards[0].(map[string]any)
	if b0["transport"] != "tcp" || b0["last_seen_age_ms"] != float64(4123) || b0["stale"] != false {
		t.Errorf("board[0] freshness = %v/%v/%v, want tcp/4123/false", b0["transport"], b0["last_seen_age_ms"], b0["stale"])
	}
	b1, _ := boards[1].(map[string]any)
	if b1["last_seen_age_ms"] != float64(-1) {
		t.Errorf("board[1].last_seen_age_ms = %v, want -1 (absent key = never crossed)", b1["last_seen_age_ms"])
	}
}

// TestBoardStatusShapeAndMapping: {board} in, status+lease+scripts
// out; the request carries no holder (proto: board_status is
// holder-less — reads act as the connection's binding daemon-side).
func TestBoardStatusShapeAndMapping(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{
		"board":     map[string]any{"mac6": "d75884", "alias": "bench1"},
		"connected": true,
		"lease": map[string]any{
			"holder": "e1", "session": 3.0,
			"since": "2026-11-05T00:00:00Z", "grace_deadline": "2026-11-05T00:02:00Z",
		},
		"scripts": []any{map[string]any{"name": "watchdog"}},
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_board_status", map[string]any{"board": "d758"})
	if res.IsError {
		t.Fatalf("board_status failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "board_status" || req.Board != "d758" || req.Holder != "" {
		t.Errorf("board_status request = %+v, want board_status/d758 without holder", req)
	}

	m := structured(t, res)
	if m["connected"] != true {
		t.Errorf("connected = %v, want true", m["connected"])
	}
	if b, _ := m["board"].(map[string]any); b["mac6"] != "d75884" {
		t.Errorf("board view = %v, want the mac6 carried through", m["board"])
	}
	lease, _ := m["lease"].(map[string]any)
	if lease == nil || lease["holder"] != "e1" || lease["session"] != 3.0 || lease["grace_deadline"] != "2026-11-05T00:02:00Z" {
		t.Errorf("lease = %v, want holder e1 session 3 with grace deadline", m["lease"])
	}
	if sc, _ := m["scripts"].([]any); len(sc) != 1 {
		t.Errorf("scripts = %v, want the one-script list", m["scripts"])
	}
}

// TestBoardStatusFreeBoardOmitsLease: a board nobody leases maps to a
// result with no lease field (not a null).
func TestBoardStatusFreeBoardOmitsLease(t *testing.T) {
	e, _ := newEnv(t, []step{{result: map[string]any{
		"board": map[string]any{"mac6": "d75884"}, "connected": false, "lease": nil,
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_board_status", map[string]any{"board": "d75884"})
	if res.IsError {
		t.Fatalf("board_status failed: %s", resultText(t, res))
	}
	m := structured(t, res)
	if _, has := m["lease"]; has {
		t.Errorf("free board result = %v, want no lease field", m)
	}
}

// TestReleaseShape: release sends the effective holder; the reply's
// board/holder map through.
func TestReleaseShape(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{
		"board": "d75884", "holder": "mcp-fixed01",
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_release", map[string]any{"board": "d75884"})
	if res.IsError {
		t.Fatalf("release failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "release" || req.Board != "d75884" || req.Holder != "mcp-fixed01" {
		t.Errorf("release request = %+v, want release/d75884/mcp-fixed01", req)
	}
	if m := structured(t, res); m["holder"] != "mcp-fixed01" || m["board"] != "d75884" {
		t.Errorf("release result = %v, want board+holder", m)
	}
}

// TestRunLuaShapeArgsAndValue: run_lua sends eval with code, args
// (array form crosses as a JSON array), and the effective holder; the
// reply's out/value map through with value passed as-is.
func TestRunLuaShapeArgsAndValue(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{
		"out": "working\n", "value": map[string]any{"sum": 3.0, "ok": false},
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_run_lua", map[string]any{
		"board": "d75884", "code": "return {sum=ARGS[1]+ARGS[2], ok=false}",
		"args": []any{1.0, 2.0},
	})
	if res.IsError {
		t.Fatalf("run_lua failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "eval" || req.Board != "d75884" || req.Code != "return {sum=ARGS[1]+ARGS[2], ok=false}" {
		t.Errorf("eval request = %+v, want the code carried verbatim", req)
	}
	if req.Holder != "mcp-fixed01" {
		t.Errorf("eval holder = %q, want the process default", req.Holder)
	}
	if want := []any{1.0, 2.0}; !reflect.DeepEqual(req.Args, want) {
		t.Errorf("eval args = %#v, want the array %v verbatim", req.Args, want)
	}

	m := structured(t, res)
	if m["out"] != "working\n" {
		t.Errorf("out = %q, want the captured stdout", m["out"])
	}
	if v, _ := m["value"].(map[string]any); v == nil || v["sum"] != 3.0 || v["ok"] != false {
		t.Errorf("value = %v, want the bridged table passed through (false included)", m["value"])
	}
}

// TestSubmitShapeTagQueued: submit sends code+tag+args; the ack's
// tag/queued map through. Args omitted → the request carries none.
func TestSubmitShapeTagQueued(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{
		"tag": "job-1", "queued": true,
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_submit", map[string]any{
		"board": "d75884", "code": "slow()", "tag": "job-1",
	})
	if res.IsError {
		t.Fatalf("submit failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "submit" || req.Tag != "job-1" || req.Code != "slow()" || req.Args != nil {
		t.Errorf("submit request = %+v, want submit/job-1 with code and no args", req)
	}
	if m := structured(t, res); m["tag"] != "job-1" || m["queued"] != true {
		t.Errorf("submit ack = %v, want tag job-1 queued", m)
	}
}

// TestScriptStartStopShapes: script_start carries name+code, script_stop
// just name — both under the effective holder; the board's own ack
// passes through verbatim.
func TestScriptStartStopShapes(t *testing.T) {
	e, reqs := newEnv(t, []step{
		{result: map[string]any{"ok": true, "id": 11.0}},
		{result: map[string]any{"ok": true}},
	}, Options{Holder: "mcp-fixed01"})

	if res := e.call("xuansi_script_start", map[string]any{
		"board": "d75884", "name": "watchdog", "code": "while true do sleep(1) end",
	}); res.IsError {
		t.Fatalf("script_start failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "script_start" || req.Name != "watchdog" || req.Holder != "mcp-fixed01" {
		t.Errorf("script_start request = %+v, want name watchdog under the default holder", req)
	}
	if req.Code != "while true do sleep(1) end" {
		t.Errorf("script_start code = %q, want it carried verbatim", req.Code)
	}

	if res := e.call("xuansi_script_stop", map[string]any{"board": "d75884", "name": "watchdog"}); res.IsError {
		t.Fatalf("script_stop failed: %s", resultText(t, res))
	}
	req = wantReq(t, reqs)
	if req.Type != "script_stop" || req.Name != "watchdog" || req.Code != "" {
		t.Errorf("script_stop request = %+v, want just the name", req)
	}
}

// TestFsWriteDecodesBase64: data_b64 is decoded client-side — the
// daemon sees raw bytes in the data field; the board ack passes
// through.
func TestFsWriteDecodesBase64(t *testing.T) {
	payload := []byte("hello 板上檔案") // multi-byte on purpose
	e, reqs := newEnv(t, []step{{result: map[string]any{"ok": true}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_fs_write", map[string]any{
		"board": "d75884", "path": "/data/hello.txt", "data_b64": base64Std(t, payload),
	})
	if res.IsError {
		t.Fatalf("fs_write failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "fs_write" || req.Path != "/data/hello.txt" || req.Holder != "mcp-fixed01" {
		t.Errorf("fs_write request = %+v, want fs_write at /data/hello.txt under the default holder", req)
	}
	if !reflect.DeepEqual(req.Data, payload) {
		t.Errorf("fs_write data = %v (%d bytes), want the decoded %d-byte payload", req.Data, len(req.Data), len(payload))
	}
	if m := structured(t, res); m["ok"] != true {
		t.Errorf("fs_write ack = %v, want the board ack verbatim", m)
	}
}

// TestFsReadReturnsBase64: fs_read sends board+path with NO holder
// (proto: read-only, lease-less); the daemon's base64 data re-exposes
// as data_b64.
func TestFsReadReturnsBase64(t *testing.T) {
	want := []byte("read back")
	e, reqs := newEnv(t, []step{{result: map[string]any{
		"data": base64Std(t, want),
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_fs_read", map[string]any{"board": "d75884", "path": "/data/hello.txt"})
	if res.IsError {
		t.Fatalf("fs_read failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "fs_read" || req.Path != "/data/hello.txt" || req.Holder != "" {
		t.Errorf("fs_read request = %+v, want fs_read at the path with no holder", req)
	}
	if m := structured(t, res); m["data_b64"] != base64Std(t, want) {
		t.Errorf("data_b64 = %v, want the daemon's base64 verbatim", m["data_b64"])
	}
}

// TestBoardOpShapeAndPassthrough: board_op forwards op+args under the
// effective holder; the board's reply result passes through verbatim.
func TestBoardOpShapeAndPassthrough(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{
		"ssid": "lab", "ip": "10.0.0.5",
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_board_op", map[string]any{
		"board": "d75884", "op": "wifi.status",
	})
	if res.IsError {
		t.Fatalf("board_op failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "op" || req.Op != "wifi.status" || req.Holder != "mcp-fixed01" {
		t.Errorf("op request = %+v, want op wifi.status under the default holder", req)
	}
	m := structured(t, res)
	if m["ssid"] != "lab" || m["ip"] != "10.0.0.5" {
		t.Errorf("op result = %v, want the board's reply verbatim", m)
	}
}

// TestBoardOpArgsCrossThrough: the op's args object crosses verbatim
// (strings included — the board is the authority).
func TestBoardOpArgsCrossThrough(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{"ok": true}}}, Options{Holder: "mcp-fixed01"})

	if res := e.call("xuansi_board_op", map[string]any{
		"board": "d75884", "op": "wifi.setup",
		"args": map[string]any{"ssid": "lab", "password": "s3cret", "channel": 6.0},
	}); res.IsError {
		t.Fatalf("board_op failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	want := map[string]any{"ssid": "lab", "password": "s3cret", "channel": 6.0}
	if !reflect.DeepEqual(req.Args, want) {
		t.Errorf("op args = %#v, want the object verbatim", req.Args)
	}
}

// TestFsWriteBase64PaddingStrictness (B7 minors item 4): non-canonical
// and whitespace-padded data_b64 is a structured api-class refusal
// (strict StdEncoding.DecodeString — pinned here; already the
// behavior). Two tolerant corners are pinned as ACCEPTED so the
// contract is explicit either way: Go's decoder ignores embedded
// \r/\n, and non-canonical trailing bits ("QR==") decode to the same
// bytes as their canonical form — neither can change the decoded
// payload, so tolerance is harmless.
func TestFsWriteBase64PaddingStrictness(t *testing.T) {
	// the tolerant corners cross to the daemon (script one ack each):
	// newline-wrapped and non-canonical-padding input decodes to the
	// SAME bytes as canonical "QQ==" ("A")
	tolerant := []string{"QQ==", "QQ==\n", "QQ==\r\n", "QR=="}
	script := make([]step, len(tolerant))
	for i := range script {
		script[i] = step{result: map[string]any{"ok": true}}
	}
	e, reqs := newEnv(t, script, Options{Holder: "mcp-fixed01"})

	// the malformed half: refused client-side, api class, zero crossings
	for _, bad := range []string{"QQ=", "QUJD=", "QUJD==", "QQ=A", " QQ==", "QQ== ", "===="} {
		res := e.call("xuansi_fs_write", map[string]any{
			"board": "d75884", "path": "/data/x", "data_b64": bad,
		})
		if !res.IsError {
			t.Errorf("data_b64 %q accepted, want the strict-decoder refusal", bad)
			continue
		}
		got := resultText(t, res)
		if !strings.HasPrefix(got, "api:") || !strings.Contains(got, "not valid base64") {
			t.Errorf("data_b64 %q error = %q, want an api-class \"not valid base64\" refusal", bad, got)
		}
	}
	noContact(t, reqs) // every malformed one was refused client-side

	for _, okIn := range tolerant {
		res := e.call("xuansi_fs_write", map[string]any{
			"board": "d75884", "path": "/data/x", "data_b64": okIn,
		})
		if res.IsError {
			t.Errorf("data_b64 %q refused (%s), want the pinned tolerance", okIn, resultText(t, res))
		}
	}
	for range tolerant { // each tolerant write crossed, each carrying "A"
		if req := wantReq(t, reqs); string(req.Data) != "A" {
			t.Errorf("tolerated write carried %q, want the decoded \"A\"", req.Data)
		}
	}
	noContact(t, reqs)
}

// TestFsRmWhitelistRefusedLocally (B8 task 1): fs_rm is the
// destructive fs face, so it carries a client-side path whitelist
// mirroring the fw's own fs gate (frozen op table 8: NAMED FILES under
// /lua/ or /drv/ only). The exhaustive rejection set: traversal, the bare
// roots, trailing slashes, empty "//" segments, subdirectories, the
// cwd/parent references, non-absolute paths, other prefixes, and the
// empty path - every one refused client-side, zero crossings.
func TestFsRmWhitelistRefusedLocally(t *testing.T) {
	e, reqs := newEnv(t, nil, Options{Holder: "mcp-fixed01"})
	for _, path := range []string{
		"",                  // empty
		"/drv",              // the root dir itself, not a named file
		"/lua",              // ditto
		"/drv/",             // trailing slash = not a file name
		"/lua/",             // ditto
		"/drv/../x.lua",     // traversal
		"/lua/../drv/x.lua", // traversal out of the whitelisted root
		"/drv//x.lua",       // empty segment
		"/lua//x.lua",       // ditto
		"/etc/passwd",       // non-whitelisted prefix
		"drv/x.lua",         // not absolute
		"/lua/sub/x.lua",    // subdirectory: named files only
		"/drv/.",            // cwd reference
		"/drv/..",           // parent reference
	} {
		res := e.call("xuansi_fs_rm", map[string]any{"board": "d75884", "path": path})
		if !res.IsError {
			t.Errorf("fs_rm %q succeeded, want a local refusal", path)
			continue
		}
		if got := resultText(t, res); !strings.HasPrefix(got, "api:") {
			t.Errorf("fs_rm %q error = %q, want the api-class refusal", path, got)
		}
	}
	noContact(t, reqs) // every bad path was refused before any crossing
}

// TestFsRmCrossesWithHolder: a whitelisted path crosses as the fs_rm
// request under the effective holder, and the daemon's ack result
// passes back verbatim.
func TestFsRmCrossesWithHolder(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{"ok": true}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_fs_rm", map[string]any{"board": "d75884", "path": "/drv/gone.lua"})
	if res.IsError {
		t.Fatalf("fs_rm failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "fs_rm" || req.Board != "d75884" || req.Path != "/drv/gone.lua" || req.Holder != "mcp-fixed01" {
		t.Errorf("fs_rm request = %+v, want the held removal at /drv/gone.lua", req)
	}
	if m := structured(t, res); m["ok"] != true {
		t.Errorf("fs_rm result = %v, want the daemon ack verbatim", m)
	}
}

// TestFsRmErrorPassthrough: the daemon's structured refusal (the
// board's api not-found riding fs_rm) crosses to the tool error text
// exactly - class and msg, no rewording.
func TestFsRmErrorPassthrough(t *testing.T) {
	e, _ := newEnv(t, []step{{rerr: &server.RPCError{
		Class: "api", Msg: "rm '/drv/miss.lua' failed (No such file or directory)",
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_fs_rm", map[string]any{"board": "d75884", "path": "/drv/miss.lua"})
	if !res.IsError {
		t.Fatalf("fs_rm on a missing file succeeded: %+v", res)
	}
	want := "api: rm '/drv/miss.lua' failed (No such file or directory)"
	if got := resultText(t, res); got != want {
		t.Errorf("error text = %q, want exactly %q", got, want)
	}
}

// TestSessionResetOmittedSessionCrossesAsZero (B8 task 2): the tool's
// optional session defaults to namespace 0 - the bare-eval membership -
// and the request crosses held; the board's {stopped:n} reply maps back
// verbatim (n counts SCRIPTS: a pins-only ns-0 reset answers 0).
func TestSessionResetOmittedSessionCrossesAsZero(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{"stopped": 0.0}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_session_reset", map[string]any{"board": "d75884"})
	if res.IsError {
		t.Fatalf("session_reset failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "session_reset" || req.Board != "d75884" || req.Session != 0 || req.Holder != "mcp-fixed01" {
		t.Errorf("session_reset request = %+v, want session_reset/d75884/session 0 under the process holder", req)
	}
	if m := structured(t, res); m["stopped"] != 0.0 {
		t.Errorf("session_reset result = %v, want the board's {stopped:0} verbatim", m)
	}
}

// TestSessionResetExplicitSession: an explicit session number (a lease
// namespace whose scripts the reset stops) crosses as itself.
func TestSessionResetExplicitSession(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{"stopped": 2.0}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_session_reset", map[string]any{"board": "d75884", "session": 7.0})
	if res.IsError {
		t.Fatalf("session_reset failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "session_reset" || req.Board != "d75884" || req.Session != 7 || req.Holder != "mcp-fixed01" {
		t.Errorf("session_reset request = %+v, want session_reset/d75884/session 7 under the process holder", req)
	}
	if m := structured(t, res); m["stopped"] != 2.0 {
		t.Errorf("session_reset result = %v, want the board's {stopped:2} verbatim", m)
	}
}

// TestSessionResetErrorPassthrough: the daemon's structured refusal
// (a board error riding session_reset) crosses to the tool error text
// exactly - class and msg, no rewording.
func TestSessionResetErrorPassthrough(t *testing.T) {
	e, _ := newEnv(t, []step{{rerr: &server.RPCError{
		Class: "api", Msg: "session 99 out of range",
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_session_reset", map[string]any{"board": "d75884", "session": 99.0})
	if !res.IsError {
		t.Fatalf("session_reset on a bad session succeeded: %+v", res)
	}
	want := "api: session 99 out of range"
	if got := resultText(t, res); got != want {
		t.Errorf("error text = %q, want exactly %q", got, want)
	}
}

// TestSessionResetHolderLadder: session_reset is lease-gated, so the
// holder ladder applies in full - explicit tool input > the bound
// mirror > the generated default (the same ladder the lease-gated
// tools pin).
func TestSessionResetHolderLadder(t *testing.T) {
	// explicit input wins, and settles as the connection's binding
	e, reqs := newEnv(t, []step{
		{result: map[string]any{"stopped": 0.0}},
		{result: map[string]any{"stopped": 0.0}},
	}, Options{Holder: "mcp-fixed01"})
	if res := e.call("xuansi_session_reset", map[string]any{"board": "d75884", "holder": "agent-s1"}); res.IsError {
		t.Fatalf("explicit-holder session_reset failed: %s", resultText(t, res))
	}
	if req := wantReq(t, reqs); req.Holder != "agent-s1" {
		t.Errorf("explicit rung: holder = %q, want agent-s1 (explicit input wins)", req.Holder)
	}
	// the plain follow-up rides the BOUND mirror, not the default
	if res := e.call("xuansi_session_reset", map[string]any{"board": "d75884"}); res.IsError {
		t.Fatalf("mirror-holder session_reset failed: %s", resultText(t, res))
	}
	if req := wantReq(t, reqs); req.Holder != "agent-s1" {
		t.Errorf("mirror rung: holder = %q, want the bound agent-s1 (bound beats the default)", req.Holder)
	}

	// no explicit anything: the generated per-process default carries
	e2, reqs2 := newEnv(t, []step{{result: map[string]any{"stopped": 0.0}}}, Options{})
	if res := e2.call("xuansi_session_reset", map[string]any{"board": "d75884"}); res.IsError {
		t.Fatalf("default-holder session_reset failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs2)
	if !regexp.MustCompile(`^mcp-[0-9a-f]{8}$`).MatchString(req.Holder) {
		t.Errorf("default rung: holder = %q, want the generated mcp-<8 hex> default", req.Holder)
	}
}

// opsFaceAllowlistPinned mirrors the ops face's frozen allowlist
// (transcribed independently of the daemon's table — server_test.go
// holds the table-side pin; a shared typo survives only if both copies
// are wrong the same way). The camera trio left with the camera face's
// retirement (B12-P2 T6); lua.check joined with the W2-T4 fix1
// ruling (the lint Desc's named ground truth needed a real seat path).
var opsFaceAllowlistPinned = []string{
	"budget.get", "budget.set",
	"caps", "diag.heapinfo", "diag.i2cslave",
	"diag.pins", "diag.stats", "diag.streamtest",
	"la.disarm", "la.edge_arm", "la.info", "la.listen_arm", "la.read",
	"la.sample_arm", "la.stop", "log.read", "lua.check",
	"ota.abort", "ota.activate", "ota.begin", "ota.confirm", "ota.status",
	"wifi.off", "wifi.setup", "wifi.status",
}

// spanList extracts the comma-separated op list between two anchors —
// the single-source test's only parsing.
//
// B8 anchor-brittleness ruling (batch-7 T1 review wave): the anchors
// are prose fragments, so rewording the surrounding schema/description
// text fails here loudly ("anchor not found" with the full string
// inline). That brittleness is accepted as-is: every alternative
// surveyed weakens or complicates — substring containment of the
// joined list would let an extra op appended before the end anchor
// slip through, and a regex/parser adds machinery for zero strength
// gain. If a reword trips this, update the anchor strings here, not
// the check.
func spanList(t *testing.T, s, from, to string) []string {
	t.Helper()
	i := strings.Index(s, from)
	if i < 0 {
		t.Fatalf("anchor %q not found in %q", from, s)
	}
	rest := s[i+len(from):]
	j := strings.Index(rest, to)
	if j < 0 {
		t.Fatalf("end anchor %q not found in %q", to, s)
	}
	return strings.Split(rest[:j], ", ")
}

// TestStaticToolNamesSingleSource (B7 minors item 8): the static face's
// name list (staticToolNames — the dynamic face's claim seed) and the
// register calls' string literals are one set — a tool added to
// register() without the list (or vice versa) fails here, the same
// lockstep pattern TestBoardOpAllowlistSingleSource pins for the ops
// allowlist.
func TestStaticToolNamesSingleSource(t *testing.T) {
	e, _ := newEnv(t, nil, Options{Holder: "mcp-fixed01"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lr, err := e.cl.ListTools(ctx, &mcpsdk.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(lr.Tools))
	for _, tool := range lr.Tools {
		got = append(got, tool.Name)
	}
	sort.Strings(got)
	want := append([]string(nil), staticToolNames...)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("served static tools = %v, want exactly staticToolNames %v — keep the list and the register calls in lockstep", got, want)
	}
}

// staticToolsRequiredAudit is the B7 item-9 audit table: for EVERY
// static tool, the exact required-property set its served schema must
// carry — each entry cross-checked against what the handler actually
// needs (a field with a defaulting path is optional; one whose absence
// errors daemon-side or client-side is required). The SDK infers
// required-ness from the json tag's omitempty, so this table pins that
// every input struct's omitempty split matches handler behavior.
var staticToolsRequiredAudit = map[string][]string{
	"xuansi_list_boards":   {},
	"xuansi_board_status":  {"board"},
	"xuansi_lease":         {"board"},
	"xuansi_release":       {"board"},
	"xuansi_run_lua":       {"board", "code"},
	"xuansi_submit":        {"board", "code", "tag"},
	"xuansi_script_start":  {"board", "name", "code"},
	"xuansi_script_stop":   {"board", "name"},
	"xuansi_fs_write":      {"board", "path", "data_b64"},
	"xuansi_fs_read":       {"board", "path"},
	"xuansi_board_op":      {"board", "op"},
	"xuansi_events_recent": {"board"},
	"xuansi_ws_put":        {"name", "version", "content"},
	"xuansi_ws_list":       {},
	"xuansi_ws_get":        {"name", "version"},
	"xuansi_driver_push":   {"board", "name"},
	"xuansi_capture":       {"board", "source"},
	"xuansi_fs_rm":         {"board", "path"},
	"xuansi_driver_pull":   {"board", "name"},
	"xuansi_session_reset": {"board"},
	"xuansi_driver_fetch":  {"name"},
	// B11 task 2: status's only input is the omitempty index_url —
	// nothing required (the whole point: a bare call just answers).
	"xuansi_toolchain_status": {},
	// B11 task 3: fetch's inputs are all omitempty (generation =
	// latest, index_url = default, timeout_sec = 600) — a bare call
	// installs the latest generation for this host.
	"xuansi_toolchain_fetch": {},
	// B11 task 5: build needs the module's identity and its source;
	// everything else defaults (version = 0.0.1, initial_memory =
	// 262144, fw/wamrc_path/wasi_sdk_path = unset lanes).
	"xuansi_wasm_build": {"name", "source"},

	// ⑨ (B15 W1.T2): the pin pair — mac6/ip/port on pin, mac6 alone on
	// unpin.
	"xuansi_boards_pin":   {"mac6", "ip", "port"},
	"xuansi_boards_unpin": {"mac6"},

	// 板身分波 (2026-11-23): the alias pair — a board selector plus
	// the name on alias (nothing defaults: an empty alias is refused
	// daemon-side, so the field is load-bearing), the selector alone
	// on unalias.
	"xuansi_boards_alias":   {"board", "alias"},
	"xuansi_boards_unalias": {"board"},

	// §4.3 (B15 W1.T4): the long-poll face — the tag and the bounded
	// timeout are both load-bearing (no defaults to ride).
	"xuansi_job_wait": {"board", "job", "timeout_ms"},

	// §4.14 (B15 W2.T4): the reference face — everything optional
	// (the section filter defaults to the whole document).
	"xuansi_abi_reference": {},

	// §4.15/§4.18 (B15 W2.T4): the lint needs its source; the doc
	// needs its module name (the version resolves workspace-first).
	"xuansi_lua_lint":   {"source"},
	"xuansi_module_doc": {"name"},
	// B16-T6: the stream/receipts pair (ch is stream_read's one
	// required input — max/holder optional; boot_receipts needs only
	// board, same as every board-addressed read).
	"xuansi_stream_read":   {"board", "ch"},
	"xuansi_boot_receipts": {"board"},

	// The per-board log history seat: board alone is load-bearing
	// (limit/boot_epoch/query/sync all default; an exact mac6 rides the
	// offline post-mortem path).
	"xuansi_board_logs": {"board"},

	// T7 (LA wave): the la_* first batch — capture needs the wire's
	// identity (board + the arm trio; mode/ring_kb/seconds/holder
	// optional), the object reads need the id, list needs nothing.
	// T11: mode "edge" arms on pins[] alone — port/pin/baud became
	// listen-mode columns (optional; the daemon refuses a mode-mixed
	// arm), and the six edge seats append (their ids required, the
	// windows/kinds optional).
	"xuansi_la_capture":     {"board"},
	"xuansi_la_list":        {},
	"xuansi_la_info":        {"capture_id"},
	"xuansi_la_frames":      {"capture_id"},
	"xuansi_la_repeat":      {"capture_id"},
	"xuansi_la_decode_uart": {"capture_id"},
	"xuansi_la_edges":       {"capture_id"},
	"xuansi_la_runs":        {"capture_id"},
	"xuansi_la_hist":        {"capture_id", "kind"},
	"xuansi_la_measure":     {"capture_id", "a", "b"},
	"xuansi_la_diff":        {"capture_a", "capture_b"},
	"xuansi_la_decode_wire": {"capture_id", "proto"},
	"xuansi_la_decode_bus":  {"capture_id", "proto"},
	// T7 (OTA ops wave): boards+path required (the daemon refuses an
	// empty fleet / a pathless push); every knob optional (activate's
	// omission IS the wire default true; sha256/confirm/force are
	// opt-in).
	"xuansi_ota_push":   {"boards", "path"},
	"xuansi_ota_status": {"board"},
	// dist wave D6: the fw pair — both fully optional (ro faces).
	"xuansi_fw_versions": {},
	"xuansi_fw_fetch":    {},
	// LA 增強波 A (2026-11-17): the wave-2 octet. search names its
	// kind (the pattern rides the kind); adjacent names its SUBJECT
	// channel (the account speaks its side); align names both
	// captures; export names its fmt ("vcd" — the domain check sits
	// daemon-side, but the field is part of the frozen ask).
	"xuansi_la_search":   {"capture_id", "kind"},
	"xuansi_la_activity": {"capture_id"},
	"xuansi_la_bits":     {"capture_id"},
	"xuansi_la_adjacent": {"capture_id", "ch"},
	"xuansi_la_glitch":   {"capture_id"},
	"xuansi_la_eye":      {"capture_id"},
	"xuansi_la_align":    {"capture_a", "capture_b"},
	"xuansi_la_export":   {"capture_id", "fmt"},
	// 板身分波 (2026-11-23): the alias pair — covered above.
	// v0.8.1: the daemon identity seat — no inputs at all (the whole
	// point: a bare call answers the identity).
	"xuansi_daemon_info": {},
}

// TestStaticToolsRequiredCoverage (B7 minors item 9): every static
// tool's served schema carries exactly the audited required set — a
// tag whose omitempty drifts from handler reality fails here. (Audit
// finding at the time of writing: the omitempty split was already
// handler-true for all 17 tools; this table is the executable form of
// the audit, closing the coverage gap — no tag changes were needed.)
// staticServedRequired builds the audit's served set from a live
// ListTools answer: every STATIC tool served, mapped to its schema's
// sorted required list. B8 item 3: membership keys off staticToolNames
// — the lockstep-pinned production list (TestStaticToolNamesSingleSource
// pins it against the register calls) — NOT off
// staticToolsRequiredAudit: filtering by the audit table itself skipped
// exactly the tools the table forgot, and the count guard then
// balanced (the slip-through a new static tool could ride forever).
func staticServedRequired(t *testing.T, lr *mcpsdk.ListToolsResult) map[string][]string {
	t.Helper()
	static := map[string]bool{}
	for _, name := range staticToolNames {
		static[name] = true
	}
	served := map[string][]string{}
	for _, tool := range lr.Tools {
		if !static[tool.Name] {
			continue // the bench dynamic retirement (2026-11-23) left no non-static tools; defensive skip
		}
		m, ok := tool.InputSchema.(map[string]any)
		if !ok {
			t.Fatalf("tool %s input schema = %#v, want a JSON object", tool.Name, tool.InputSchema)
		}
		var req []string
		if r, ok := m["required"].([]any); ok {
			for _, x := range r {
				if s, ok := x.(string); ok {
					req = append(req, s)
				}
			}
		}
		sort.Strings(req)
		served[tool.Name] = req
	}
	return served
}

// staticAuditProblems returns the audit's failure list: per-name
// required-set mismatches, audited-but-not-served names, and the count
// guard — a served set larger than the audit table is the loud signal
// that a static tool is missing its audit entry.
func staticAuditProblems(served, audit map[string][]string) []string {
	var probs []string
	for name, want := range audit {
		want = append([]string(nil), want...)
		sort.Strings(want)
		got, ok := served[name]
		if !ok {
			probs = append(probs, fmt.Sprintf("static tool %s not served", name))
			continue
		}
		if !reflect.DeepEqual(got, want) {
			probs = append(probs, fmt.Sprintf("%s required = %v, want the audited %v", name, got, want))
		}
	}
	if len(served) != len(audit) {
		probs = append(probs, fmt.Sprintf("audited %d tools but %d served — a served static tool is missing from the audit table (or the table names a non-static tool)", len(audit), len(served)))
	}
	return probs
}

func TestStaticToolsRequiredCoverage(t *testing.T) {
	e, _ := newEnv(t, nil, Options{Holder: "mcp-fixed01"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lr, err := e.cl.ListTools(ctx, &mcpsdk.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range staticAuditProblems(staticServedRequired(t, lr), staticToolsRequiredAudit) {
		t.Error(p)
	}
}

// TestStaticToolsRequiredAuditFailsLoudlyWhenForgotten (B8 item 3 red
// unit): simulate the slip-through — drop one entry from the audit
// table and rerun the production audit path; it MUST report a problem.
// Against the pre-B8 audit (served built by audit-table membership)
// the dropped entry shrank both sides by one, the count guard
// balanced, and NOTHING fired — exactly how a tool added to register +
// staticToolNames but forgotten here would slip through forever.
func TestStaticToolsRequiredAuditFailsLoudlyWhenForgotten(t *testing.T) {
	const forgotten = "xuansi_capture"
	saved, had := staticToolsRequiredAudit[forgotten]
	if !had {
		t.Fatalf("precondition: %s is in the audit table", forgotten)
	}
	delete(staticToolsRequiredAudit, forgotten)
	defer func() { staticToolsRequiredAudit[forgotten] = saved }()

	e, _ := newEnv(t, nil, Options{Holder: "mcp-fixed01"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lr, err := e.cl.ListTools(ctx, &mcpsdk.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	if probs := staticAuditProblems(staticServedRequired(t, lr), staticToolsRequiredAudit); len(probs) == 0 {
		t.Fatalf("audit stayed silent with %q missing from the table — the slip-through is back (served=%d audit=%d)",
			forgotten, len(staticServedRequired(t, lr)), len(staticToolsRequiredAudit))
	}
}

// TestBoardOpAllowlistSingleSource: xuansi_board_op's two allowlist
// listings — the Op schema tag (a struct tag cannot render from the
// daemon's table, so it is hand-maintained) and the tool Description
// (rendered from server.AllowlistedOps()) — carry exactly the ops
// face's frozen allowlist. An op added to the table without the tag
// (or vice versa) fails here.
func TestBoardOpAllowlistSingleSource(t *testing.T) {
	f, ok := reflect.TypeOf(boardOpIn{}).FieldByName("Op")
	if !ok {
		t.Fatal("boardOpIn has no Op field")
	}
	gotTag := spanList(t, f.Tag.Get("jsonschema"), "one board op: ", " (the daemon")
	if !reflect.DeepEqual(gotTag, opsFaceAllowlistPinned) {
		t.Errorf("Op schema tag lists %v, want the allowlist %v", gotTag, opsFaceAllowlistPinned)
	}

	e, _ := newEnv(t, nil, Options{Holder: "mcp-fixed01"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lr, err := e.cl.ListTools(ctx, &mcpsdk.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range lr.Tools {
		if tool.Name != "xuansi_board_op" {
			continue
		}
		gotDesc := spanList(t, tool.Description, "under the lease: ", " — every op requires")
		if !reflect.DeepEqual(gotDesc, opsFaceAllowlistPinned) {
			t.Errorf("tool Description lists %v, want the allowlist %v", gotDesc, opsFaceAllowlistPinned)
		}
		return
	}
	t.Fatal("xuansi_board_op not served")
}

// ---------------------------------------------------------------------------
// xuansi_job_wait (B15 §4.3 — the daemon-side long-poll primitive)

// TestJobWaitToolShapes: the tool crosses holder-less as a job_wait
// request (board + tag + timeout_ms), and the daemon's reply maps
// cleanly in all three shapes — delivered (done + value), timeout
// (done:false — a RESULT, never an error), and dead job (error with
// the board's class/msg plus the cleanup-ritual hint).
func TestJobWaitToolShapes(t *testing.T) {
	// delivered
	e, reqs := newEnv(t, []step{{result: map[string]any{
		"done": true, "value": float64(42), "elapsed_ms": float64(17),
	}}}, Options{Holder: "mcp-fixed01"})
	res := e.call("xuansi_job_wait", map[string]any{
		"board": "d75884", "job": "j1", "timeout_ms": 5000,
	})
	if res.IsError {
		t.Fatalf("job_wait failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "job_wait" || req.Board != "d75884" || req.Tag != "j1" || req.TimeoutMS != 5000 || req.Holder != "" {
		t.Errorf("job_wait request = %+v, want a holder-less job_wait board/tag/timeout", req)
	}
	m := structured(t, res)
	if m["done"] != true || m["value"] != float64(42) || m["elapsed_ms"] != float64(17) {
		t.Errorf("delivered reply = %v, want done/value/elapsed_ms mapped", m)
	}

	// timeout: done:false crosses as a result, not a tool error
	e2, _ := newEnv(t, []step{{result: map[string]any{
		"done": false, "elapsed_ms": float64(501),
	}}}, Options{Holder: "mcp-fixed01"})
	res = e2.call("xuansi_job_wait", map[string]any{
		"board": "d75884", "job": "slow", "timeout_ms": 500,
	})
	if res.IsError {
		t.Fatalf("a job_wait timeout must not be a tool error: %s", resultText(t, res))
	}
	if m = structured(t, res); m["done"] != false || m["elapsed_ms"] != float64(501) {
		t.Errorf("timeout reply = %v, want done:false + the elapsed window", m)
	}

	// dead job: error {class, msg, hint} crosses whole
	e3, _ := newEnv(t, []step{{result: map[string]any{
		"done": true, "elapsed_ms": float64(3),
		"error": map[string]any{"class": "budget", "msg": "cpu budget exceeded (budget 500 ms)",
			"hint": "unload, then session_reset"},
	}}}, Options{Holder: "mcp-fixed01"})
	res = e3.call("xuansi_job_wait", map[string]any{
		"board": "d75884", "job": "dead", "timeout_ms": 1000,
	})
	if res.IsError {
		t.Fatalf("a dead job is a done answer: %s", resultText(t, res))
	}
	m = structured(t, res)
	jer, _ := m["error"].(map[string]any)
	if jer == nil || jer["class"] != "budget" || jer["msg"] != "cpu budget exceeded (budget 500 ms)" {
		t.Fatalf("dead-job error = %v, want the board's class/msg verbatim", m["error"])
	}
	if jer["hint"] != "unload, then session_reset" {
		t.Errorf("dead-job hint = %v, want the daemon's cleanup ritual verbatim", jer["hint"])
	}
}

// TestJobWaitTimeoutDomainClientSide: timeout_ms outside 1..55000 is a
// local api refusal with ZERO daemon contact (the wait must always
// answer inside the daemon's 60s per-request ceiling).
func TestJobWaitTimeoutDomainClientSide(t *testing.T) {
	e, reqs := newEnv(t, nil, Options{Holder: "mcp-fixed01"})
	for _, bad := range []int{0, -1, 55001, 120000} {
		res := e.call("xuansi_job_wait", map[string]any{
			"board": "d75884", "job": "j1", "timeout_ms": bad,
		})
		if !res.IsError {
			t.Fatalf("timeout_ms=%d crossed anyway: %+v", bad, res)
		}
		if got := resultText(t, res); !strings.Contains(got, "1..55000") {
			t.Errorf("timeout_ms=%d error = %q, want the domain named", bad, got)
		}
	}
	noContact(t, reqs)
}

// TestJobWaitUnknownJobIsToolError: the daemon's unknown-tag api
// refusal crosses as the tool error (class api, the tag named).
func TestJobWaitUnknownJobIsToolError(t *testing.T) {
	e, _ := newEnv(t, []step{{rerr: &server.RPCError{
		Class: "api",
		Msg:   `job_wait: no job tagged "ghost" is known to this daemon`,
	}}}, Options{Holder: "mcp-fixed01"})
	res := e.call("xuansi_job_wait", map[string]any{
		"board": "d75884", "job": "ghost", "timeout_ms": 100,
	})
	if !res.IsError {
		t.Fatalf("unknown-tag wait succeeded: %+v", res)
	}
	if got := resultText(t, res); !strings.HasPrefix(got, "api: job_wait:") || !strings.Contains(got, "ghost") {
		t.Errorf("error text = %q, want the daemon's unknown-tag refusal verbatim", got)
	}
}

// TestCoachingDescs (B15 §5 教練 rows): the coaching wave the seat
// actually reads — session_reset's claims≠instances contract, the
// budget coaching on eval/submit, fs_write's 64KB chunk, driver_push's
// commit-sha verification + kind, and job_wait's own contract.
func TestCoachingDescs(t *testing.T) {
	e, _ := newEnv(t, nil, Options{Holder: "mcp-fixed01"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lr, err := e.cl.ListTools(ctx, &mcpsdk.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	desc := map[string]string{}
	for _, tool := range lr.Tools {
		desc[tool.Name] = tool.Description
	}
	for _, name := range []string{"xuansi_session_reset", "xuansi_run_lua", "xuansi_submit", "xuansi_fs_write", "xuansi_driver_push", "xuansi_job_wait"} {
		if desc[name] == "" {
			t.Fatalf("tool %s not served", name)
		}
	}
	// session_reset: claims ≠ instances — the unload verb is named
	sr := desc["xuansi_session_reset"]
	for _, want := range []string{"bench.wasm.unload", "does NOT unload"} {
		if !strings.Contains(sr, want) {
			t.Errorf("session_reset Desc lacks %q — the claims≠instances coaching", want)
		}
	}
	// budget coaching on both call faces: the exceeded value is named
	// in the refusal, the per-call override and budget.set exist
	for _, name := range []string{"xuansi_run_lua", "xuansi_submit"} {
		d := desc[name]
		for _, want := range []string{"budget.set", "exceeded"} {
			if !strings.Contains(d, want) {
				t.Errorf("%s Desc lacks %q — the budget coaching", name, want)
			}
		}
	}
	// fs_write: the 64KB chunk (not 16KB)
	fw := desc["xuansi_fs_write"]
	if !strings.Contains(fw, "64KB") || strings.Contains(fw, "16KB") {
		t.Errorf("fs_write Desc = %q, want the 64KB chunk wording", fw)
	}
	// driver_push: the commit-sha verification axis + kind
	dp := desc["xuansi_driver_push"]
	for _, want := range []string{"commit-sha256", "kind"} {
		if !strings.Contains(dp, want) {
			t.Errorf("driver_push Desc lacks %q", want)
		}
	}
	if strings.Contains(dp, "fs_read-back") {
		t.Errorf("driver_push Desc still teaches the fs_read-back verification — the byte read-back is retired")
	}
	// job_wait: the contract lines an agent needs
	jw := desc["xuansi_job_wait"]
	for _, want := range []string{"done", "55000", "timeout"} {
		if !strings.Contains(jw, want) {
			t.Errorf("job_wait Desc lacks %q", want)
		}
	}
}

// --- dist wave Task 2 (D1/D2): index_ver 2 clean cut ---

// TestDriverFetchIndexVer2Gate: a v1 index is refused by name — the
// daemon speaks 2 (the clean-cut ruling: the 47-tool face is
// unpublished, no old daemon carries the path leg).
func TestDriverFetchIndexVer2Gate(t *testing.T) {
	e, _, _ := newWsEnv(t, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"index_ver":1,"modules":[]}`)
	}))
	defer srv.Close()
	res := e.call("xuansi_driver_fetch", map[string]any{"name": "hello", "index_url": srv.URL + "/index.json"})
	if !res.IsError {
		t.Fatalf("v1 index accepted: %+v", res)
	}
	got := resultText(t, res)
	for _, want := range []string{"api:", "index_ver 1 unsupported", "speaks 2"} {
		if !strings.Contains(got, want) {
			t.Errorf("error text %q, want it to contain %q", got, want)
		}
	}
}

// TestDriverFetchMissingShaRefusedZeroDownloads: a v2 entry whose
// sha256 pin is absent/malformed is refused BEFORE any file download
// (the final-review deferred minor — the hostile-index gate family's
// one downloadable-then-refused sub-case, closed).
func TestDriverFetchMissingShaRefusedZeroDownloads(t *testing.T) {
	e, _, _ := newWsEnv(t, nil)
	var hits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/index.json", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"index_ver":2,"modules":[{"name":"nopin","kind":"driver","version":"1.0.0","files":[`+
			`{"url":"`+"https://example.com/nopin.wasm"+`","sha256":"","bytes":8}]}]}`)
	})
	mux.HandleFunc("/nopin.wasm", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "12345678")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	res := e.call("xuansi_driver_fetch", map[string]any{"name": "nopin", "index_url": srv.URL + "/index.json"})
	if !res.IsError {
		t.Fatalf("sha-less entry accepted: %+v", res)
	}
	got := resultText(t, res)
	for _, want := range []string{"api:", "sha256"} {
		if !strings.Contains(got, want) {
			t.Errorf("error text %q, want it to contain %q", got, want)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("HTTP hits = %d, want exactly 1 (the index only — refusal BEFORE any download)", n)
	}
}

// TestDriverFetchURLSchemeGate: an entry url outside http(s) is
// refused client-side before any download — a hostile index must not
// steer other schemes (the toolchain asset-gate precedent, verbatim).
func TestDriverFetchURLSchemeGate(t *testing.T) {
	e, _, _ := newWsEnv(t, nil)
	idx := fmt.Sprintf(`{"index_ver":2,"modules":[{"name":"evil","kind":"driver","version":"1.0.0","files":[`+
		`{"url":"file:///etc/passwd","sha256":%q,"bytes":4}]}]}`, strings.Repeat("a", 64))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, idx)
	}))
	defer srv.Close()
	res := e.call("xuansi_driver_fetch", map[string]any{"name": "evil", "index_url": srv.URL + "/index.json"})
	if !res.IsError {
		t.Fatalf("file:// url accepted: %+v", res)
	}
	got := resultText(t, res)
	for _, want := range []string{"api:", "http(s)"} {
		if !strings.Contains(got, want) {
			t.Errorf("error text %q, want it to contain %q", got, want)
		}
	}
}

// TestDriverFetchMissingURLRefused: a v2 entry without files[].url is
// refused naming the module — url is mandatory in the clean cut.
func TestDriverFetchMissingURLRefused(t *testing.T) {
	e, _, _ := newWsEnv(t, nil)
	idx := fmt.Sprintf(`{"index_ver":2,"modules":[{"name":"nourl","kind":"driver","version":"1.0.0","files":[`+
		`{"sha256":%q,"bytes":4}]}]}`, strings.Repeat("b", 64))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, idx)
	}))
	defer srv.Close()
	res := e.call("xuansi_driver_fetch", map[string]any{"name": "nourl", "index_url": srv.URL + "/index.json"})
	if !res.IsError {
		t.Fatalf("url-less entry accepted: %+v", res)
	}
	got := resultText(t, res)
	for _, want := range []string{"api:", "nourl@1.0.0", "url"} {
		if !strings.Contains(got, want) {
			t.Errorf("error text %q, want it to contain %q", got, want)
		}
	}
}

// TestModuleDocV2MetaLeg: module_doc's GitHub fallback rides the v2
// index — the entry's absolute meta_url answers the ops table, and the
// doc_* pins (present in the entry) are schema-carried, never fetched
// by this face.
func TestModuleDocV2MetaLeg(t *testing.T) {
	e, _, _ := newWsEnv(t, nil)
	meta := `{"name":"metamod","version":"1.0.0","release":"production","doc":{"ops":[` +
		`{"name":"ping","args":"-","result":"-","semantics":"v2 leg"}]}}`
	var hits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/index.json", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, fmt.Sprintf(`{"index_ver":2,"modules":[{"name":"metamod","kind":"driver","version":"1.0.0",`+
			`"doc_url":"https://example.com/doc.md","doc_sha256":%q,"doc_bytes":12,`+
			`"meta_url":"METAURL","files":[{"url":"https://example.com/m.wasm","sha256":%q,"bytes":8}]}]}`,
			strings.Repeat("c", 64), strings.Repeat("d", 64)))
	})
	mux.HandleFunc("/meta.json", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		t.Logf("served /meta.json")
		fmt.Fprint(w, meta)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	// point meta_url at this server via a second index variant
	idx2 := fmt.Sprintf(`{"index_ver":2,"modules":[{"name":"metamod","kind":"driver","version":"1.0.0",`+
		`"doc_url":"https://example.com/doc.md","doc_sha256":%q,"doc_bytes":12,`+
		`"meta_url":%q,"files":[{"url":"https://example.com/m.wasm","sha256":%q,"bytes":8}]}]}`,
		strings.Repeat("c", 64), srv.URL+"/meta.json", strings.Repeat("d", 64))
	mux.HandleFunc("/index2.json", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		t.Logf("served /index2.json")
		fmt.Fprint(w, idx2)
	})
	res := e.call("xuansi_module_doc", map[string]any{"name": "metamod", "index_url": srv.URL + "/index2.json"})
	if res.IsError {
		t.Fatalf("v2 module_doc failed: %s", resultText(t, res))
	}
	out := structured(t, res)
	if out["source"] != "github" || out["version"] != "1.0.0" {
		t.Errorf("out = %v, want github fallback on 1.0.0", out)
	}
	ops, _ := out["ops"].([]any)
	if len(ops) != 1 {
		t.Fatalf("ops = %v, want the v2 meta leg's one row", out["ops"])
	}
	if n := hits.Load(); n != 2 { // index + meta; the doc_url is never fetched
		t.Errorf("HTTP hits = %d, want 2 (index + meta, doc pins untouched)", n)
	}
}
