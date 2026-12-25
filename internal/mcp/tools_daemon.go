package mcp

// tools_daemon.go — the daemon identity seat (v0.8.1):
// xuansi_daemon_info, the version-match face's MCP half. One
// read-only, holder-less, zero-board-contact crossing of the
// daemon_info RPC: this build's version against the running daemon's
// (version_match), the daemon's pid/sock/started_at, and this
// session's reconnect count. The list_boards face carries the same
// verdict as a lazily-cached warning row (daemonVersionWarning below)
// so an agent that never calls this tool still learns of a mismatch
// from the listing alone.
//
// The pre-0.8.1 graceful shape: a daemon older than daemon_info
// answers the RPC with a structured "unknown request type" refusal.
// That refusal is NOT a tool failure — the tool answers
// daemon_version:"" with version_match:false and a note explaining
// the restart (kill it or wait for its idle exit) that lets a
// matching `xuansi serve` take the socket.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"xuansi/internal/server"
)

type daemonInfoIn struct{}

// daemonInfoOut is the seat's reply: the version pair and its match
// verdict, the daemon's identity columns, and this session's
// reconnect count.
type daemonInfoOut struct {
	MCPVersion       string `json:"mcp_version" jsonschema:"this xuansi mcp build's version (the binary the agent talks to)"`
	DaemonVersion    string `json:"daemon_version" jsonschema:"the running xuansi serve's version — empty when the daemon predates daemon_info (0.8.1)"`
	VersionMatch     bool   `json:"version_match" jsonschema:"true when the pair agrees (an optional leading \"v\" on either side tolerated); false means the faces were built from different releases"`
	DaemonPID        int    `json:"daemon_pid,omitempty" jsonschema:"the running daemon's process id"`
	Sock             string `json:"sock,omitempty" jsonschema:"the daemon's unix socket path"`
	StartedAt        string `json:"started_at,omitempty" jsonschema:"RFC3339 UTC of the daemon's start"`
	ReconnectedCount int64  `json:"reconnected_count" jsonschema:"how many times this session transparently re-dialed the daemon (a daemon that idle-exits and gets re-spawned bumps this)"`
	// BoardLogsDir is the daemon's per-board log store root (absent on
	// a daemon predating the board log face) — where xuansi_board_logs'
	// history lives on disk.
	BoardLogsDir string `json:"board_logs_dir,omitempty" jsonschema:"the daemon's per-board log store directory (xuansi_board_logs' on-disk history)"`
	// InstanceLock is the lock file the answering daemon holds beside its
	// socket — present exactly on a daemon that holds the socket's
	// single-instance lock (an older daemon omits the key and the column).
	InstanceLock string `json:"instance_lock,omitempty" jsonschema:"the instance lock file this daemon holds beside its socket — present exactly when the one-daemon guarantee is in force; absent means the daemon predates it"`
	// SeatWindows is the daemon's active maintenance-seat-window
	// state — present exactly while any window is active (the daemon
	// omits the column otherwise). A covered board refuses every
	// board-touching request busy immediately (zero board contact);
	// window CONTROL is CLI-only (`xuansi window` on the host) — this
	// seat only reads the state.
	SeatWindows *seatWindowState `json:"seat_windows,omitempty" jsonschema:"the daemon's ACTIVE maintenance windows, present exactly while any is open: all (the fleet window, covering every board) and boards (the per-board windows keyed by mac6), each carrying scope/opened_at/expires_at/remaining_s/reason. A covered board refuses every board-touching tool (lease/eval/op/fs/capture/ota) with an immediate busy error naming the window — wait for the TTL, or ask the host operator to close it ('xuansi window close'; window control is CLI-only, this face only reads it)"`
	Note        string           `json:"note,omitempty" jsonschema:"the verdict's coaching: what to do about a mismatch or an unversioned daemon"`
}

// registerDaemon adds the identity seat (the register seam lives in
// tools_static.go).
func (ts *toolset) registerDaemon(srv *mcpsdk.Server) {
	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_daemon_info",
		Description: "This session's daemon identity and version handshake: the mcp build's version (mcp_version) against the running xuansi serve's (daemon_version, with pid, sock, started_at), the version_match verdict, and reconnected_count — how many times this session transparently re-dialed a daemon that idle-exited or restarted. seat_windows carries the daemon's ACTIVE maintenance windows while any is open (all = the fleet window covering every board, boards = the per-board windows keyed by mac6, each with scope/opened_at/expires_at/remaining_s/reason): a covered board refuses every board-touching tool (lease/eval/op/fs/capture/ota) with an immediate busy error naming the window — zero board contact; wait for the TTL or ask the host operator to close it (window control is CLI-only, `xuansi window` on the host — this face only reads the state). instance_lock is present exactly when the answering daemon holds the socket's single-instance lock; absent means the daemon predates it and the one-daemon guarantee is not in force — restart it Read-only, no lease, no board contact. version_match false (or an empty daemon_version with a note) means the two halves came from different releases: restart the daemon — kill it, or just wait for its idle exit — and a matching `xuansi serve` takes the socket on the next connection (this face auto-reconnects). An empty mcp_version means this build never pinned a version (a dev build); treat the verdict as informational then.",
	}, ts.daemonInfo)
}

// daemonInfo is the handler: one daemon_info crossing, the pre-0.8.1
// refusal decoded gracefully, everything else passed through typed.
// The reconnect count is read at REPLY time — a call that had to
// re-dial the daemon on its own way in reports that reconnect too.
func (ts *toolset) daemonInfo(ctx context.Context, _ *mcpsdk.CallToolRequest, _ daemonInfoIn) (*mcpsdk.CallToolResult, daemonInfoOut, error) {
	out := daemonInfoOut{
		MCPVersion: ts.mcpVersion,
	}
	res, err := ts.call(ctx, server.Request{Type: "daemon_info"})
	out.ReconnectedCount = ts.reconnCount.Load()
	if err != nil {
		var rerr *server.RPCError
		if errors.As(err, &rerr) && strings.Contains(rerr.Msg, "unknown request type") {
			// a pre-0.8.1 daemon: it cannot know its own version —
			// that is the mismatch verdict, not a tool failure
			out.VersionMatch = false
			out.Note = "the running xuansi serve predates daemon_info (0.8.1) and cannot report its version — restart it (kill it, or wait for its idle exit) so `xuansi mcp` auto-spawns a matching serve and this face can pair the versions"
			return nil, out, nil
		}
		return nil, out, err
	}
	out.DaemonVersion = str(res, "version")
	out.DaemonPID = int(num(res, "pid"))
	out.Sock = str(res, "sock")
	out.StartedAt = str(res, "started_at")
	out.BoardLogsDir = str(res, "board_logs_dir")
	out.InstanceLock = str(res, "instance_lock")
	// the seat-window column (present exactly while any window is
	// active): the maintenance state an idle probe needs before it
	// pokes a board
	out.SeatWindows = seatWindowsOf(res["seat_windows"])
	out.VersionMatch = versionMatch(ts.mcpVersion, out.DaemonVersion)
	if !out.VersionMatch {
		out.Note = fmt.Sprintf("mcp_version %s and daemon_version %s disagree — restart the daemon (kill it, or wait for its idle exit) so `xuansi mcp` auto-spawns the matching serve", displayVersion(ts.mcpVersion), displayVersion(out.DaemonVersion))
	}
	return nil, out, nil
}

// displayVersion renders a version for the coaching notes: the raw
// string, or the "<0.8.1>" marker when the daemon could not report
// one (a daemon older than the identity face — or one that answered
// it with an empty string, which from this seat is the same
// unknowable verdict).
func displayVersion(v string) string {
	if v == "" {
		return "<0.8.1>"
	}
	return v
}

// normVer strips the optional leading "v" a raw-describe stamp may
// carry (make strips it; hand builds may not — the fw face's
// convention).
func normVer(v string) string { return strings.TrimPrefix(v, "v") }

// versionMatch compares the pair tolerantly: both empty (neither face
// pinned a version — a dev/dev pairing) is a match; a missing half
// never is; otherwise the normalized strings must agree.
func versionMatch(mcp, daemon string) bool {
	switch {
	case mcp == "" && daemon == "":
		return true
	case mcp == "" || daemon == "":
		return false
	default:
		return normVer(mcp) == normVer(daemon)
	}
}

// daemonVersionWarning is the list_boards face's lazy leg: when this
// build pinned a version, ONE daemon_info probe per client
// generation decides the warning — cached until a reconnect swaps the
// connection (the generation comparison IS the cache reset). A
// pre-0.8.1 daemon (the unknown-request refusal) is a mismatch by
// construction and warns with the "<0.8.1>" marker. Other probe
// trouble answers "" (a warning is advisory; a dead daemon already
// fails the listing itself).
func (ts *toolset) daemonVersionWarning(ctx context.Context) string {
	if ts.mcpVersion == "" {
		return "" // the face is off: bare registrations and tests
	}
	gen := ts.clientGen.Load()
	ts.verMu.Lock()
	if ts.verChecked && gen == ts.verGen {
		w := ts.verWarn
		ts.verMu.Unlock()
		return w
	}
	ts.verMu.Unlock()

	w := ""
	dv, pid, known := "", 0, false
	res, err := ts.call(ctx, server.Request{Type: "daemon_info"})
	if err == nil {
		dv, pid, known = str(res, "version"), int(num(res, "pid")), true
	} else {
		var rerr *server.RPCError
		if errors.As(err, &rerr) && strings.Contains(rerr.Msg, "unknown request type") {
			known = true // the daemon predates daemon_info: a mismatch by construction
		}
	}
	if known && !versionMatch(ts.mcpVersion, dv) {
		w = fmt.Sprintf("daemon version mismatch: mcp_version %s, daemon_version %s",
			displayVersion(ts.mcpVersion), displayVersion(dv))
		if pid != 0 {
			w += fmt.Sprintf(", daemon_pid %d", pid)
		}
		w += " — see xuansi_daemon_info; restart the daemon (kill it, or wait for its idle exit) so `xuansi mcp` auto-spawns the matching serve"
	}
	ts.verMu.Lock()
	ts.verChecked, ts.verGen, ts.verWarn = true, gen, w
	ts.verMu.Unlock()
	return w
}
