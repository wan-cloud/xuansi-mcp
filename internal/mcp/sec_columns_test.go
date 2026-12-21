package mcp

// sec_columns_test.go — the channel-security status columns crossing
// the seat: list_boards' typed decode (both columns present when the
// daemon sends them, honestly absent when it does not) and
// board_status's verbatim board map passthrough.

import (
	"testing"
)

// TestListBoardsSecPskColumns: the daemon board list's channel-security
// pair — sec (noise1 | none | unknown) and psk (ok | mismatch |
// unknown, status words only) — crosses the typed decode; a row the
// daemon sent without the pair keeps both keys honestly absent (an
// older daemon's shape).
func TestListBoardsSecPskColumns(t *testing.T) {
	e, _ := newEnv(t, []step{{result: map[string]any{
		"boards": []any{
			map[string]any{
				"mac6": "445566", "sources": []any{"pin"},
				"sec": "noise1", "psk": "ok",
			},
			map[string]any{
				"mac6": "aabbcc", "sources": []any{"pin"},
				"sec": "none", "psk": "unknown",
			},
			map[string]any{"mac6": "bb77cc", "sources": []any{"usb"}},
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
	b0, _ := boards[0].(map[string]any)
	if b0["sec"] != "noise1" {
		t.Errorf("board[0].sec = %#v, want noise1", b0["sec"])
	}
	if b0["psk"] != "ok" {
		t.Errorf("board[0].psk = %#v, want ok", b0["psk"])
	}
	b1, _ := boards[1].(map[string]any)
	if b1["sec"] != "none" {
		t.Errorf("board[1].sec = %#v, want none", b1["sec"])
	}
	if b1["psk"] != "unknown" {
		t.Errorf("board[1].psk = %#v, want unknown", b1["psk"])
	}
	b2, _ := boards[2].(map[string]any)
	if v, ok := b2["sec"]; ok {
		t.Errorf("board[2].sec = %#v, want honest absence (the daemon sent no pair)", v)
	}
	if v, ok := b2["psk"]; ok {
		t.Errorf("board[2].psk = %#v, want honest absence (the daemon sent no pair)", v)
	}
}

// TestBoardStatusSecPskPassThrough: board_status's board view is the
// daemon's map verbatim — the sec/psk pair rides it unmodified, no
// typed decode in the way.
func TestBoardStatusSecPskPassThrough(t *testing.T) {
	e, _ := newEnv(t, []step{{result: map[string]any{
		"board": map[string]any{
			"mac6": "445566", "sources": []any{"pin"},
			"sec": "noise1", "psk": "mismatch",
		},
		"connected": false,
	}}}, Options{})
	res := e.call("xuansi_board_status", map[string]any{"board": "445566"})
	if res.IsError {
		t.Fatalf("board_status failed: %s", resultText(t, res))
	}
	m := structured(t, res)
	bm, _ := m["board"].(map[string]any)
	if bm == nil {
		t.Fatalf("board view = %#v, want a JSON object", m["board"])
	}
	if bm["sec"] != "noise1" {
		t.Errorf("board.sec = %#v, want noise1 (verbatim passthrough)", bm["sec"])
	}
	if bm["psk"] != "mismatch" {
		t.Errorf("board.psk = %#v, want mismatch (verbatim passthrough)", bm["psk"])
	}
}
