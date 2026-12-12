package mcp

// tools_boardlogs.go — the per-board log history seat: the read-only
// xuansi_board_logs crossing of the daemon's board_logs request. The
// daemon owns the semantics (the warm-controller log.read sync into a
// rotating per-board JSONL store — boardlog.go at the daemon seat);
// this file owns the tool's vocabulary: entries as the matched tail
// (oldest→newest, limit-bounded), the boot_epoch/query filters, and
// the offline post-mortem discipline (an exact 6-hex mac6 works with
// the board powered off; sync=false is the pure disk read).

import (
	"context"
	"math"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"xuansi/internal/server"
)

type boardLogsIn struct {
	Board string `json:"board" jsonschema:"board selector (mac6, alias, or hostname prefix; an exact 6-hex mac6 also works when the board is offline to inspect saved history)"`
	Limit int    `json:"limit,omitempty" jsonschema:"maximum newest entries to return (0 = default 100, max 1000; negative values are refused)"`
	// BootEpoch filters to one boot's entries: the daemon's log lines
	// carry the board's NVS per-boot counter; a reboot resets the ring,
	// so the epoch is the boot boundary of the history.
	BootEpoch *uint64 `json:"boot_epoch,omitempty" jsonschema:"optional filter: only entries from this boot_epoch"`
	// Query is a case-insensitive substring on the entry text.
	Query string `json:"query,omitempty" jsonschema:"optional case-insensitive substring filter on log text"`
	// Sync carries the daemon's default-true as a tri-state: nil (or
	// true) flushes fresh lines off an ALREADY-WARM controller before
	// reading (never a cold dial); false is the pure offline disk read.
	Sync *bool `json:"sync,omitempty" jsonschema:"sync latest entries from an already-connected board before reading (default true; set false for pure offline disk read)"`
}

// boardLogEntry mirrors the daemon's persisted entry (boardlog.go).
type boardLogEntry struct {
	TS        string `json:"ts,omitempty" jsonschema:"RFC3339 UTC of when the daemon persisted this line"`
	BootEpoch uint64 `json:"boot_epoch,omitempty" jsonschema:"the board's NVS boot counter this line belongs to (absent on firmware without it)"`
	Idx       int64  `json:"idx" jsonschema:"the firmware ring's line index within the boot (-1 on legacy unprefixed lines)"`
	BoardMS   int64  `json:"board_ms" jsonschema:"the board-side millisecond clock at log time (-1 on legacy unprefixed lines)"`
	Text      string `json:"text"`
}

type boardLogsOut struct {
	Board        string          `json:"board"`
	Entries      []boardLogEntry `json:"entries"`
	Count        int             `json:"count"`
	TotalMatched int             `json:"total_matched" jsonschema:"total entries matching the filters (before the limit cut)"`
	Truncated    bool            `json:"truncated" jsonschema:"true when total_matched exceeds the returned count (raise limit or filter tighter)"`
	Synced       bool            `json:"synced" jsonschema:"true when fresh lines were flushed off a live board connection before this read (false: no warm connection, sync disabled, or the sync failed — see sync_error)"`
	SyncError    string          `json:"sync_error,omitempty" jsonschema:"non-fatal cause when a live sync was attempted and failed — the disk history still answers"`
	Path         string          `json:"path,omitempty" jsonschema:"the board's active log file on disk"`
	BytesOnDisk  int64           `json:"bytes_on_disk,omitempty" jsonschema:"total size of the board's log files (active + previous rotation generation)"`
}

func (ts *toolset) registerBoardLogs(srv *mcpsdk.Server) {
	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_board_logs",
		Description: "Read a board's persistent log history — the lines the daemon automatically syncs off the board's in-RAM log ring into a rotating on-disk file (one JSONL per board, capped ~8MiB across two generations; sync happens on a cadence and at every board hello the daemon sees). Entries carry ts (persist time), boot_epoch (the boot this line belongs to — a reboot resets the ring, so epoch boundaries are boot boundaries), idx (the ring's line index within the boot), board_ms (the board-side ms clock), and the verbatim text. Filters: boot_epoch (one boot's slice), query (case-insensitive substring on text), limit (newest entries kept, oldest→newest order; default 100, max 1000, negative refused — total_matched + truncated carry the cut). WORKS OFFLINE: the read is off disk, so a powered-off, unreachable, or rebooted-into-corruption board still answers its saved history — an exact 6-hex mac6 needs no discovery at all (post-mortem inspection). sync (default true) flushes fresh lines off an ALREADY-CONNECTED board first (never a cold dial); sync=false is the pure disk read. A sync failure is non-fatal: sync_error carries it and the history still answers. A maintenance seat window skips the sync (synced false with sync_error 'seat window active'), and a board with no warm link — for example right after a window lifted — answers synced false with no sync_error until a touching op re-warms the link. Read-only, no lease, no board contact required. Pair with xuansi_boot_receipts (the boot-banner forensic view) and board.reboot events for the full post-mortem triad.",
	}, ts.boardLogs)
}

func (ts *toolset) boardLogs(ctx context.Context, _ *mcpsdk.CallToolRequest, in boardLogsIn) (*mcpsdk.CallToolResult, boardLogsOut, error) {
	req := server.Request{
		Type:      "board_logs",
		Board:     in.Board,
		Limit:     in.Limit,
		BootEpoch: in.BootEpoch,
		Query:     in.Query,
		Sync:      in.Sync,
	}
	res, err := ts.call(ctx, req)
	if err != nil {
		return nil, boardLogsOut{}, err
	}
	out := boardLogsOut{
		Board:        str(res, "board"),
		Entries:      []boardLogEntry{},
		Count:        num(res, "count"),
		TotalMatched: num(res, "total_matched"),
		Truncated:    bol(res, "truncated"),
		Synced:       bol(res, "synced"),
		SyncError:    str(res, "sync_error"),
		Path:         str(res, "path"),
		BytesOnDisk:  i64(res, "bytes_on_disk"),
	}
	if arr, ok := res["entries"].([]any); ok {
		for _, el := range arr {
			m, ok := el.(map[string]any)
			if !ok {
				continue
			}
			out.Entries = append(out.Entries, boardLogEntry{
				TS:        str(m, "ts"),
				BootEpoch: entryEpoch(m),
				Idx:       i64(m, "idx"),
				BoardMS:   i64(m, "board_ms"),
				Text:      str(m, "text"),
			})
		}
	}
	return nil, out, nil
}

// entryEpoch reads one entry's boot_epoch across the JSON float64
// shape (an epoch is a uint32 on the wire — 0 is the honest legacy
// value, not a parse failure).
func entryEpoch(m map[string]any) uint64 {
	f, ok := m["boot_epoch"].(float64)
	if !ok || f < 0 || f > math.MaxUint32 || f != math.Trunc(f) {
		return 0
	}
	return uint64(f)
}
