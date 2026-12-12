package mcp

// seatwindow_test.go — the MCP seat's READ-ONLY seat-window
// visibility: daemon_info's seat_windows column, list_boards/
// board_status's per-board seat_window column, and the frozen tool
// surface — exactly 61 tools, zero xuansi_window_* (window control is
// CLI-only; this face only reads the state).

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestMCPDaemonInfoSurfacesSeatWindows: daemon_info decodes the
// seat_windows column typed (the fleet window and the per-board map),
// the tool's Desc documents it, and the static tool surface stays
// frozen at 61 with no window-control tool registered.
func TestMCPDaemonInfoSurfacesSeatWindows(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{
		"version": "0.8.1-test", "pid": 4242.0, "sock": "/tmp/xuansi-test.sock",
		"started_at": "2026-12-12T00:00:00Z",
		"seat_windows": map[string]any{
			"boards": map[string]any{
				"d75884": map[string]any{
					"scope": "board", "board": "d75884",
					"opened_at": "2026-12-12T09:00:00Z", "expires_at": "2026-12-12T09:30:00Z",
					"remaining_s": 1799.0, "reason": "bench run",
				},
			},
		},
	}}}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_daemon_info", nil)
	if res.IsError {
		t.Fatalf("daemon_info failed: %s", resultText(t, res))
	}
	if req := wantReq(t, reqs); req.Type != "daemon_info" {
		t.Fatalf("request = %s, want daemon_info", req.Type)
	}

	m := structured(t, res)
	sw, ok := m["seat_windows"].(map[string]any)
	if !ok {
		t.Fatalf("seat_windows = %#v, want the decoded map", m["seat_windows"])
	}
	boards, _ := sw["boards"].(map[string]any)
	w, _ := boards["d75884"].(map[string]any)
	if w == nil {
		t.Fatalf("seat_windows.boards[d75884] = %#v, want the window", boards)
	}
	if w["scope"] != "board" || w["board"] != "d75884" || w["reason"] != "bench run" {
		t.Fatalf("window = %#v, want the typed identity fields", w)
	}
	if w["remaining_s"] != float64(1799) {
		t.Errorf("remaining_s = %v, want 1799", w["remaining_s"])
	}
	if w["expires_at"] != "2026-12-12T09:30:00Z" {
		t.Errorf("expires_at = %v, want the deadline", w["expires_at"])
	}

	// the frozen surface: 61 tools, none of them a window control,
	// and the identity seat's Desc documents the column
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lr, err := e.cl.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	if len(lr.Tools) != 61 {
		names := make([]string, 0, len(lr.Tools))
		for _, tool := range lr.Tools {
			names = append(names, tool.Name)
		}
		t.Fatalf("tools/list serves %d tools, want exactly 61: %v", len(lr.Tools), names)
	}
	for _, tool := range lr.Tools {
		if strings.HasPrefix(tool.Name, "xuansi_window") {
			t.Errorf("window control tool %q registered — the MCP face is read-only visibility", tool.Name)
		}
		if tool.Name == "xuansi_daemon_info" && !strings.Contains(tool.Description, "seat_windows") {
			t.Errorf("xuansi_daemon_info Desc lacks the seat_windows note: %q", tool.Description)
		}
	}
}

// TestMCPListBoardsAndStatusSurfaceSeatWindow: the per-board
// seat_window column crosses typed through both read faces — a
// list_boards row (a per-board window) and a board_status reply (the
// fleet window covering the board) — and both tools' Descs document
// the busy-on-window semantics.
func TestMCPListBoardsAndStatusSurfaceSeatWindow(t *testing.T) {
	e, reqs := newEnv(t, []step{
		{result: map[string]any{
			"boards": []any{map[string]any{
				"mac6": "d75884", "sources": []any{"mdns"}, "lease": nil,
				"seat_window": map[string]any{
					"scope": "board", "board": "d75884",
					"opened_at": "2026-12-12T09:00:00Z", "expires_at": "2026-12-12T09:30:00Z",
					"remaining_s": 1799.0, "reason": "bench run",
				},
			}},
		}},
		{result: map[string]any{
			"board": map[string]any{"mac6": "d75884"}, "connected": true, "lease": nil,
			"seat_window": map[string]any{
				"scope":     "all",
				"opened_at": "2026-12-12T09:00:00Z", "expires_at": "2026-12-12T10:00:00Z",
				"remaining_s": 3599.0, "reason": "fleet flash",
			},
		}},
	}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_list_boards", nil)
	if res.IsError {
		t.Fatalf("list_boards failed: %s", resultText(t, res))
	}
	if req := wantReq(t, reqs); req.Type != "list_boards" {
		t.Fatalf("request = %s, want list_boards", req.Type)
	}
	m := structured(t, res)
	boards, _ := m["boards"].([]any)
	if len(boards) != 1 {
		t.Fatalf("boards = %#v, want the one-row list", m["boards"])
	}
	b0, _ := boards[0].(map[string]any)
	w, _ := b0["seat_window"].(map[string]any)
	if w == nil {
		t.Fatalf("list_boards row seat_window = %#v, want the column", b0)
	}
	if w["scope"] != "board" || w["board"] != "d75884" || w["reason"] != "bench run" || w["remaining_s"] != float64(1799) {
		t.Fatalf("list_boards seat_window = %#v, want the typed window", w)
	}

	res = e.call("xuansi_board_status", map[string]any{"board": "d75884"})
	if res.IsError {
		t.Fatalf("board_status failed: %s", resultText(t, res))
	}
	if req := wantReq(t, reqs); req.Type != "board_status" || req.Board != "d75884" {
		t.Fatalf("request = %+v, want board_status for d75884", req)
	}
	m = structured(t, res)
	w, _ = m["seat_window"].(map[string]any)
	if w == nil {
		t.Fatalf("board_status seat_window = %#v, want the column", m)
	}
	if w["scope"] != "all" || w["reason"] != "fleet flash" || w["remaining_s"] != float64(3599) {
		t.Fatalf("board_status seat_window = %#v, want the fleet window typed", w)
	}

	// both Descs document the column and its busy semantics
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lr, err := e.cl.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	descs := map[string]string{}
	for _, tool := range lr.Tools {
		if tool.Name == "xuansi_list_boards" || tool.Name == "xuansi_board_status" {
			descs[tool.Name] = tool.Description
		}
	}
	if len(descs) != 2 {
		t.Fatalf("both read faces not served: %v", descs)
	}
	for name, desc := range descs {
		if !strings.Contains(desc, "seat_window") {
			t.Errorf("%s Desc lacks the seat_window note: %q", name, desc)
		}
		if !strings.Contains(desc, "busy") {
			t.Errorf("%s Desc lacks the busy-on-window semantics: %q", name, desc)
		}
	}
}

// TestMCPDescsExplainSeatWindowWarmLinkLapse: the read faces' Descs
// must explain the warm-link lapse a seat window causes — transport
// ""/connected false while the window holds and until the first
// touching op after it lifts redials, and board_logs' two
// synced-false shapes (window marker vs no warm link).
func TestMCPDescsExplainSeatWindowWarmLinkLapse(t *testing.T) {
	e, _ := newEnv(t, nil, Options{Holder: "mcp-fixed01"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lr, err := e.cl.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	descs := map[string]string{}
	for _, tool := range lr.Tools {
		switch tool.Name {
		case "xuansi_list_boards", "xuansi_board_status", "xuansi_board_logs":
			descs[tool.Name] = tool.Description
		}
	}
	if len(descs) != 3 {
		t.Fatalf("the three read faces not served: %v", descs)
	}
	for _, frag := range []string{
		"until the first touching op after it lifts redials",
		"the no-live-controller verdict, not a fault",
	} {
		if !strings.Contains(descs["xuansi_list_boards"], frag) {
			t.Errorf("xuansi_list_boards Desc lacks %q", frag)
		}
	}
	for _, frag := range []string{
		"connected reads false while the window holds",
		"judge the board's survival from the board view's boot_epoch/last_seen",
	} {
		if !strings.Contains(descs["xuansi_board_status"], frag) {
			t.Errorf("xuansi_board_status Desc lacks %q", frag)
		}
	}
	for _, frag := range []string{
		"sync_error 'seat window active'",
		"no sync_error until a touching op re-warms the link",
	} {
		if !strings.Contains(descs["xuansi_board_logs"], frag) {
			t.Errorf("xuansi_board_logs Desc lacks %q", frag)
		}
	}
}
