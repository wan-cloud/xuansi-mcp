package mcp

// tools_boardlogs_test.go — the per-board log history seat (the
// MCP-seat discipline: the seat's judgment face is what the tool
// ACTUALLY returns): the xuansi_board_logs crossing (typed entries,
// filters, sync tri-state, the offline mac6 selector) and
// xuansi_daemon_info's board_logs_dir column.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// boardLogsScript is one scripted board_logs reply.
func boardLogsScript() map[string]any {
	return map[string]any{
		"board": "d75884",
		"entries": []any{
			map[string]any{"ts": "2026-12-12T05:00:00Z", "boot_epoch": float64(7), "idx": float64(0), "board_ms": float64(10), "text": "boot: reset=software"},
			map[string]any{"ts": "2026-12-12T05:00:01Z", "boot_epoch": float64(7), "idx": float64(1), "board_ms": float64(20), "text": "wifi: connected"},
		},
		"count":         float64(2),
		"total_matched": float64(5),
		"truncated":     true,
		"synced":        true,
		"path":          "/state/xuansi/board-logs/d75884.jsonl",
		"bytes_on_disk": float64(4096),
	}
}

// TestBoardLogsToolCrossing: the tool forwards board/limit/boot_epoch/
// query/sync and decodes the reply typed — entries with their five
// columns, the tail accounting, the sync verdict, the disk footprint.
func TestBoardLogsToolCrossing(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: boardLogsScript()}}, Options{Holder: "mcp-fixed01"})

	sync := true
	epoch := uint64(7)
	res := e.call("xuansi_board_logs", map[string]any{
		"board": "d75884", "limit": 50, "boot_epoch": epoch, "query": "wifi", "sync": sync,
	})
	if res.IsError {
		t.Fatalf("board_logs failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "board_logs" || req.Board != "d75884" || req.Limit != 50 ||
		req.BootEpoch == nil || *req.BootEpoch != 7 || req.Query != "wifi" ||
		req.Sync == nil || *req.Sync != true {
		t.Fatalf("daemon request: %+v", req)
	}
	sc := structured(t, res)
	if sc["board"] != "d75884" || sc["count"] != float64(2) || sc["total_matched"] != float64(5) {
		t.Fatalf("reply tail: %v / %v / %v", sc["board"], sc["count"], sc["total_matched"])
	}
	if sc["truncated"] != true || sc["synced"] != true {
		t.Fatalf("truncated/synced: %v / %v", sc["truncated"], sc["synced"])
	}
	if sc["path"] != "/state/xuansi/board-logs/d75884.jsonl" || sc["bytes_on_disk"] != float64(4096) {
		t.Fatalf("path/bytes_on_disk: %v / %v", sc["path"], sc["bytes_on_disk"])
	}
	if _, has := sc["sync_error"]; has {
		t.Fatalf("sync_error on a healthy reply: %v", sc["sync_error"])
	}
	entries, ok := sc["entries"].([]any)
	if !ok || len(entries) != 2 {
		t.Fatalf("entries: %#v", sc["entries"])
	}
	m0, _ := entries[0].(map[string]any)
	if m0["text"] != "boot: reset=software" || m0["idx"] != float64(0) || m0["board_ms"] != float64(10) {
		t.Fatalf("entry[0]: %#v", m0)
	}
	if m0["boot_epoch"] != float64(7) || m0["ts"] != "2026-12-12T05:00:00Z" {
		t.Fatalf("entry[0] identity: %#v", m0)
	}
	m1, _ := entries[1].(map[string]any)
	if m1["text"] != "wifi: connected" {
		t.Fatalf("entry[1]: %#v", m1)
	}
}

// TestBoardLogsToolOfflineDefaults: sync omitted crosses as the
// daemon's default-true (nil on the wire); sync=false crosses as the
// explicit pure disk read; a sync failure rides sync_error without
// failing the tool; the offline mac6 selector crosses verbatim.
func TestBoardLogsToolOfflineDefaults(t *testing.T) {
	reply := boardLogsScript()
	reply["synced"] = false
	reply["sync_error"] = "log.read timed out after 3s"
	e, reqs := newEnv(t, []step{
		{result: reply},             // the first call: sync failed, disk history answers
		{result: boardLogsScript()}, // the second: sync=false
	}, Options{Holder: "mcp-fixed01"})

	res := e.call("xuansi_board_logs", map[string]any{"board": "d75884"})
	if res.IsError {
		t.Fatalf("board_logs failed: %s", resultText(t, res))
	}
	req := wantReq(t, reqs)
	if req.Type != "board_logs" || req.Board != "d75884" || req.Sync != nil {
		t.Fatalf("default sync request: %+v (Sync must be nil — the wire default)", req)
	}
	sc := structured(t, res)
	if sc["synced"] != false {
		t.Fatalf("synced = %v, want false", sc["synced"])
	}
	if se, _ := sc["sync_error"].(string); !strings.Contains(se, "timed out") {
		t.Fatalf("sync_error: %#v", sc["sync_error"])
	}
	if sc["count"] != float64(2) {
		t.Fatalf("count = %v, want 2 (the disk history still answers)", sc["count"])
	}

	res = e.call("xuansi_board_logs", map[string]any{"board": "a1b2c3", "sync": false})
	if res.IsError {
		t.Fatalf("offline board_logs failed: %s", resultText(t, res))
	}
	req = wantReq(t, reqs)
	if req.Sync == nil || *req.Sync != false {
		t.Fatalf("sync=false must cross explicitly: %+v", req)
	}
}

// TestBoardLogsLimitNegativeRefusalDocumented: the limit knob's
// negative-value refusal is part of the tool's ADVERTISED contract —
// the daemon class-refuses a negative limit, and the vocabulary a
// client reads first (the live tool Description and the limit schema
// property's own description) must say so, so nobody learns the
// refusal by trial.
func TestBoardLogsLimitNegativeRefusalDocumented(t *testing.T) {
	e, _ := newEnv(t, nil, Options{Holder: "mcp-fixed01"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lr, err := e.cl.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	var tool *mcp.Tool
	for _, tl := range lr.Tools {
		if tl.Name == "xuansi_board_logs" {
			tool = tl
		}
	}
	if tool == nil {
		t.Fatal("xuansi_board_logs is not served")
	}
	for _, want := range []string{"negative", "refus"} {
		if !strings.Contains(tool.Description, want) {
			t.Errorf("board_logs tool Description misses %q — the negative-limit refusal is undocumented", want)
		}
	}
	in, ok := tool.InputSchema.(map[string]any)
	if !ok {
		t.Fatalf("board_logs input schema = %#v, want a JSON object", tool.InputSchema)
	}
	props, _ := in["properties"].(map[string]any)
	lim, ok := props["limit"].(map[string]any)
	if !ok {
		t.Fatalf("board_logs input schema: no limit property")
	}
	fd, _ := lim["description"].(string)
	for _, want := range []string{"negative", "refus"} {
		if !strings.Contains(fd, want) {
			t.Errorf("limit schema description misses %q — the negative-limit refusal is undocumented", want)
		}
	}
}

// TestDaemonInfoBoardLogsDir: the identity seat reports the daemon's
// log store root beside the version pair.
func TestDaemonInfoBoardLogsDir(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{
		"version": "v0.8.1", "pid": float64(4242), "sock": "/run/xuansi/daemon.sock",
		"started_at": "2026-12-12T00:00:00Z", "board_logs_dir": "/state/xuansi/board-logs",
	}}}, Options{Holder: "mcp-fixed01", MCPVersion: "0.8.1"})

	res := e.call("xuansi_daemon_info", map[string]any{})
	if res.IsError {
		t.Fatalf("daemon_info failed: %s", resultText(t, res))
	}
	wantReq(t, reqs)
	sc := structured(t, res)
	if sc["board_logs_dir"] != "/state/xuansi/board-logs" {
		t.Fatalf("board_logs_dir = %v", sc["board_logs_dir"])
	}
	if sc["version_match"] != true {
		t.Fatalf("version_match = %v (fixture sanity: the pair agrees, v-prefix tolerated)", sc["version_match"])
	}
}
