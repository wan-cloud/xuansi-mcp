package mcp

// tools_static.go — the static daemon-surface tool set: one typed
// tool per proto.go request type of the lease/eval/
// script/fs/op faces, plus events_recent (the event face's
// polling half — static contract name, content from the refresh-fed
// rings), plus the four driver-workspace tools (workspace.go —
// versioned store, manifest, gated push), plus the blocking
// xuansi_capture (tools_capture.go — the MB-level face: the daemon
// spools the file, the tool returns its path). Every handler is the
// same shape: build the internal-API request, cross errors.go's
// mapping, decode the reply into a typed Out struct — JSON-friendly,
// with arbitrary board payloads (run_lua's value, ops' results, board
// acks) passing through verbatim.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"xuansi/internal/apiclient"
	"xuansi/internal/discover"
	xfetch "xuansi/internal/fetch"
	"xuansi/internal/paths"
	"xuansi/internal/server"
)

// toolset carries the static tools' shared state: the daemon
// connection, the process holder identity, the dynamic face's
// bookkeeping (tools_dynamic.go), the event face's rings/
// resources (resources.go), and the driver workspace
// (workspace.go).
type toolset struct {
	c *apiclient.Client
	// cMu guards c: the reconnect face (ensureAlive) swaps the
	// connection under Lock while every read rides RLock — the swap
	// is rare, the reads constant.
	cMu sync.RWMutex
	// reconnectFn is Options.Reconnect — nil keeps the static
	// contract (a dead connection stays dead; every behavior below
	// guards on it).
	reconnectFn func() (*apiclient.Client, error)
	// reconnMu serializes reconnect attempts (losers re-check and ride
	// the winner's client); reconnCount counts completed swaps
	// (xuansi_daemon_info reports it); clientGen is bumped per swap —
	// every per-connection cache (the event watches, the version
	// warning) revalidates against it.
	reconnMu    sync.Mutex
	reconnCount atomic.Int64
	clientGen   atomic.Int64
	// mcpVersion is Options.MCPVersion — the version-match face's own
	// half ("" = the face is off; tests and bare registrations).
	mcpVersion string

	holders *holderState
	dyn     *dynState
	ev      *eventState
	ws      *wsState
	logf    func(format string, args ...any) // Options.Logf; nil → stdlib log (logline below)

	feedMu   sync.Mutex
	feedStop func() // the ONE apiclient event feed's cancel (nil = not armed)

	// laMu/laCli is the LA face's dedicated long-call lane: the
	// daemon serves one connection's requests SERIALLY, so the
	// BLOCKING la_capture (up to seconds + pull time) must not ride
	// the shared connection — it would head-of-line block every other
	// tool for the whole capture (first seat-check red: the stimulus
	// lease landed the instant the capture ended, 8s of silence).
	// Dialed lazily from the shared client's Path(); the same holder
	// rides it (the daemon binds holders per connection; one process,
	// one identity).
	laMu  sync.Mutex
	laCli *apiclient.Client

	// verMu/verChecked/verGen/verWarn is the list_boards
	// version-warning cache: one daemon_info probe per client
	// generation (a reconnect swap bumps clientGen and invalidates it
	// — the reset rides the gen comparison, no explicit clearing
	// needed). verChecked distinguishes the never-probed zero value
	// from a probe that legitimately answered "".
	verMu      sync.Mutex
	verChecked bool
	verGen     int64
	verWarn    string
}

// client answers the CURRENT daemon connection — the reconnect face
// may have swapped it since any earlier read.
func (ts *toolset) client() *apiclient.Client {
	ts.cMu.RLock()
	defer ts.cMu.RUnlock()
	return ts.c
}

// ensureAlive answers a daemon connection that is live: the current
// one when it is healthy (or when no reconnect factory exists — the
// static contract), else a freshly dialed one swapped in. The
// mid-flight bookkeeping all happens under reconnMu (one reconnect at
// a time; racers ride the winner's swap on the re-check): the LA
// lane's stale client is closed, a previously-armed event feed is
// re-armed on the fresh connection, and the old dead client's Close
// is idempotent. The returned error is the factory's dial error (the
// caller decides how to surface it); the returned client is the best
// available (the old dead one when the dial failed).
func (ts *toolset) ensureAlive() (*apiclient.Client, error) {
	cur := ts.client()
	if !cur.IsDead() || ts.reconnectFn == nil {
		return cur, nil
	}
	ts.reconnMu.Lock()
	defer ts.reconnMu.Unlock()
	if cur = ts.client(); !cur.IsDead() {
		return cur, nil // another goroutine reconnected while we waited
	}
	fresh, err := ts.reconnectFn()
	if err != nil {
		return cur, err
	}
	ts.cMu.Lock()
	ts.c = fresh
	ts.cMu.Unlock()
	ts.reconnCount.Add(1)
	ts.clientGen.Add(1)
	// the LA lane rides its OWN daemon socket connection: it may
	// still point at the old daemon, or sit half-open, now that the
	// main client reconnected — drop it unconditionally so the next
	// la_capture dials the fresh daemon and takes a clean per-conn
	// holder binding.
	ts.closeLA()
	// a previously-armed event feed rode the dead connection: re-arm
	// on the fresh one (never-armed stays never-armed — the refresh
	// loop arms it on first use as before).
	ts.rearmEventFeed()
	cur.Close() // idempotent on a dead client
	return fresh, nil
}

// call sends a request the proto types holder-less (list_boards,
// board_status, fs_read): no holder is stamped — the daemon applies
// the connection's binding to those on its own. The reconnect
// discipline: a dead connection is swapped BEFORE the send (so a
// serve that idle-exited between tool calls is transparently back for
// this call); a death MID-FLIGHT reconnects for the next call — and
// for read-only idempotent request types the call is retried ONCE on
// the fresh client (see reconnectRetryable). Mutating shapes must go
// through callHeld, which never replays.
func (ts *toolset) call(ctx context.Context, req server.Request) (map[string]any, error) {
	c, cerr := ts.ensureAlive()
	if cerr != nil {
		return nil, fmt.Errorf("daemon connection lost and the reconnect failed: %w", cerr)
	}
	res, err := invoke(ctx, c, req)
	if err == nil || !errors.Is(err, apiclient.ErrDead) || ts.reconnectFn == nil {
		return res, err
	}
	if reconnectRetryable[req.Type] {
		// read-only and idempotent: a fresh client retries it once,
		// cleanly (the daemon died mid-flight, the request landed
		// nowhere a retry could double-apply)
		c2, rerr := ts.ensureAlive()
		if rerr == nil && !c2.IsDead() {
			return invoke(ctx, c2, req)
		}
		return nil, err // reconnect failed: the original dead-connection error
	}
	// non-retryable (a write-shaped request on the holder-less face —
	// fs_write/fs_rm/op/script/... belong to callHeld, but anything
	// else landing here gets the same never-replay discipline): stand
	// the next call up and answer honestly
	if _, rerr := ts.ensureAlive(); rerr == nil {
		return nil, errMidCallReconnected
	}
	return nil, err
}

// callHeld sends a holder-carrying request (lease/release/eval/
// submit/script_*/fs_write/fs_rm/op/session_reset/...): the effective
// holder is stamped on and the binding mirror settled once the daemon
// has REPLIED (its bindHolder runs before dispatch — refusal or not,
// the holder the daemon saw is what sticks). ONE exception: a class-
// "holder" refusal means the daemon ALREADY had a different binding
// and never bound the sent value — settling it could poison the
// mirror under concurrent first calls (the loser's refusal processing
// before the winner's success would pin the loser as the identity),
// so it never settles.
//
// The reconnect discipline: every request here is mutating or
// board-touching, so a mid-flight death is NEVER replayed (the daemon
// may have run the request before dying — a duplicate lease, a double
// script_start, a repeated ota.push). The reconnect that follows
// serves the NEXT call; this one answers with the honest mid-call
// loss so the agent verifies board state before retrying.
func (ts *toolset) callHeld(ctx context.Context, req server.Request) (map[string]any, error) {
	c, cerr := ts.ensureAlive()
	if cerr != nil {
		return nil, fmt.Errorf("daemon connection lost and the reconnect failed: %w", cerr)
	}
	res, err := ts.callHeldOn(ctx, c, req)
	if err == nil || !errors.Is(err, apiclient.ErrDead) || ts.reconnectFn == nil {
		return res, err
	}
	if _, rerr := ts.ensureAlive(); rerr == nil {
		return nil, errMidCallReconnected
	}
	return nil, err
}

// errMidCallReconnected is the honest answer when a MUTATING request
// died mid-flight and the reconnect already succeeded: the daemon may
// have run the request before dying, so a replay could double-apply —
// the agent verifies board state and retries by hand.
var errMidCallReconnected = fmt.Errorf("daemon connection lost mid-call — reconnected to daemon; verify board state before retrying")

// reconnectRetryable is the read-only idempotent request set the
// mid-flight reconnect may RETRY once on the fresh client: every type
// here answers state as of query time and lands nowhere a retry could
// double-apply. Anything mutating (lease/release/eval/submit/script_*/
// fs_*/op/ota.push/la_capture/boards_*...) is deliberately absent —
// those are never replayed (callHeld's discipline).
var reconnectRetryable = map[string]bool{
	"list_boards":    true,
	"board_status":   true,
	"daemon_info":    true,
	"ping":           true,
	"ota.status":     true,
	"fw_versions":    true,
	"boot_receipts":  true,
	"board_logs":     true,
	"la_list":        true,
	"la_info":        true,
	"la_frames":      true,
	"la_repeat":      true,
	"la_edges":       true,
	"la_runs":        true,
	"la_hist":        true,
	"la_measure":     true,
	"la_diff":        true,
	"la_search":      true,
	"la_activity":    true,
	"la_bits":        true,
	"la_adjacent":    true,
	"la_glitch":      true,
	"la_eye":         true,
	"la_align":       true,
	"la_export":      true,
	"la_decode_uart": true,
	"la_decode_wire": true,
	"la_decode_bus":  true,
}

// callHeldOn is callHeld over a specific client (the LA face's
// dedicated long-call lane): same holder stamping, same settle
// discipline, a different wire.
func (ts *toolset) callHeldOn(ctx context.Context, c *apiclient.Client, req server.Request) (map[string]any, error) {
	req.Holder = ts.holders.effective(req.Holder)
	res, err := invoke(ctx, c, req)
	var rerr *server.RPCError
	switch {
	case errors.As(err, &rerr) && rerr.Class == "holder":
		// refused against the daemon's existing binding: nothing
		// settled daemon-side, so there is nothing to mirror
	case err == nil || errors.As(err, &rerr):
		ts.holders.settle(req.Holder)
	}
	return res, err
}

// ---------------------------------------------------------------------------
// shared schema text (jsonschema tags must not begin "WORD=" — the
// whole tag is the property description)

const (
	boardDesc   = "board selector: mac6 / alias / hostname unique prefix (e.g. \"d75884\" or \"bench1\"), resolved daemon-side; an ambiguous or unknown prefix returns an error listing the candidates"
	holderDesc  = "lease holder identity. Omit to ride this process's holder (a generated \"mcp-…\" id): the first holder used on the daemon connection binds it and every later call rides it. Supply your own ONLY to adopt a lease across sessions/processes (grace-adopt) — supply it on the FIRST call (e.g. xuansi_lease), not midway"
	luaArgsDesc = "arguments for the Lua chunk: a JSON array or object crossing to Lua's read-only ARGS. Numbers must be integers with absolute value below 2^53 (the firmware args bridge is int-only); violations are refused daemon-side with an \"api\" error naming the offending path"
	opArgsDesc  = "the op's parameters as a JSON object; numbers must be integers with absolute value below 2^53 (validated daemon-side with an \"api\" error); every other value shape crosses verbatim — the board is the authority"
)

// ---------------------------------------------------------------------------
// input structs

type listBoardsIn struct{}

type boardIn struct {
	Board string `json:"board" jsonschema:"board selector: mac6 / alias / hostname unique prefix (e.g. \"d75884\" or \"bench1\"), resolved daemon-side; an ambiguous or unknown prefix returns an error listing the candidates"`
}

type leaseIn struct {
	Board     string `json:"board" jsonschema:"board selector: mac6 / alias / hostname unique prefix (e.g. \"d75884\" or \"bench1\"), resolved daemon-side; an ambiguous or unknown prefix returns an error listing the candidates"`
	Holder    string `json:"holder,omitempty" jsonschema:"lease holder identity. Omit to ride this process's holder (a generated \"mcp-…\" id): the first holder used on the daemon connection binds it and every later call rides it. Supply your own ONLY to adopt a lease across sessions/processes (grace-adopt) — supply it on the FIRST call (e.g. xuansi_lease), not midway"`
	Transport string `json:"transport,omitempty" jsonschema:"lease route override: omit and the daemon decides — TCP when a TCP-capable source (mdns or a pin) is live; the USB auto-fallback (only USB live) opens the CDC port AT LEASE TIME with NO RESET (rebooted:false, board state preserved — an unresponsive board alone triggers the daemon's one-shot reset fallback, disclosed as rebooted:true + transport_note). \"tcp\" forces the TCP route; \"usb\" forces the USB route with the same no-reset default and disclosure. Never a silent reboot"`
}

type releaseIn struct {
	Board  string `json:"board" jsonschema:"board selector: mac6 / alias / hostname unique prefix (e.g. \"d75884\" or \"bench1\"), resolved daemon-side; an ambiguous or unknown prefix returns an error listing the candidates"`
	Holder string `json:"holder,omitempty" jsonschema:"lease holder identity. Omit to ride this process's holder (a generated \"mcp-…\" id): the first holder used on the daemon connection binds it and every later call rides it. Supply your own ONLY to adopt a lease across sessions/processes (grace-adopt) — supply it on the FIRST call (e.g. xuansi_lease), not midway"`
}

type runLuaIn struct {
	Board string `json:"board" jsonschema:"board selector: mac6 / alias / hostname unique prefix (e.g. \"d75884\" or \"bench1\"), resolved daemon-side; an ambiguous or unknown prefix returns an error listing the candidates"`
	Code  string `json:"code" jsonschema:"Lua chunk to evaluate synchronously on the board under the lease; return a value to read it back from the value field"`
	Args  any    `json:"args,omitempty" jsonschema:"arguments for the Lua chunk: a JSON array or object crossing to Lua's read-only ARGS. Numbers must be integers with absolute value below 2^53 (the firmware args bridge is int-only); violations are refused daemon-side with an \"api\" error naming the offending path"`
	// BudgetMs is the per-call eval budget (protocol v6):
	// 1..30000 ms for THIS call only; omit (or 0) to ride the session
	// budget. Validated on this face — out-of-domain values are
	// refused HERE, never forwarded.
	BudgetMs int    `json:"budget_ms,omitempty" jsonschema:"per-call eval budget in milliseconds, 1..30000 — this call only; omit to ride the session budget. Lengthens the daemon's reply wait to budget+2s (its 60s per-request ceiling still applies on top)"`
	Holder   string `json:"holder,omitempty" jsonschema:"lease holder identity. Omit to ride this process's holder (a generated \"mcp-…\" id): the first holder used on the daemon connection binds it and every later call rides it. Supply your own ONLY to adopt a lease across sessions/processes (grace-adopt) — supply it on the FIRST call (e.g. xuansi_lease), not midway"`
}

type submitIn struct {
	Board string `json:"board" jsonschema:"board selector: mac6 / alias / hostname unique prefix (e.g. \"d75884\" or \"bench1\"), resolved daemon-side; an ambiguous or unknown prefix returns an error listing the candidates"`
	Code  string `json:"code" jsonschema:"Lua chunk to queue as a background job on the board under the lease; the job's result arrives later as a job event"`
	Tag   string `json:"tag" jsonschema:"caller-chosen job tag echoed in the ack and on the job event"`
	Args  any    `json:"args,omitempty" jsonschema:"arguments for the Lua chunk: a JSON array or object crossing to Lua's read-only ARGS. Numbers must be integers with absolute value below 2^53 (the firmware args bridge is int-only); violations are refused daemon-side with an \"api\" error naming the offending path"`
	// BudgetMs — the same per-call budget as run_lua's: the board runs
	// the JOB under it (the ack itself is immediate).
	BudgetMs int    `json:"budget_ms,omitempty" jsonschema:"per-call budget in milliseconds for the JOB this call queues, 1..30000 — this job only; omit to ride the session budget. Validated here: out-of-domain values are refused before any daemon contact"`
	Holder   string `json:"holder,omitempty" jsonschema:"lease holder identity. Omit to ride this process's holder (a generated \"mcp-…\" id): the first holder used on the daemon connection binds it and every later call rides it. Supply your own ONLY to adopt a lease across sessions/processes (grace-adopt) — supply it on the FIRST call (e.g. xuansi_lease), not midway"`
}

type scriptStartIn struct {
	Board  string `json:"board" jsonschema:"board selector: mac6 / alias / hostname unique prefix (e.g. \"d75884\" or \"bench1\"), resolved daemon-side; an ambiguous or unknown prefix returns an error listing the candidates"`
	Name   string `json:"name" jsonschema:"script name (stop it later by this name; see xuansi_script_stop and the board's script face)"`
	Code   string `json:"code" jsonschema:"Lua chunk the named script runs on the board under the lease"`
	Holder string `json:"holder,omitempty" jsonschema:"lease holder identity. Omit to ride this process's holder (a generated \"mcp-…\" id): the first holder used on the daemon connection binds it and every later call rides it. Supply your own ONLY to adopt a lease across sessions/processes (grace-adopt) — supply it on the FIRST call (e.g. xuansi_lease), not midway"`
}

type scriptStopIn struct {
	Board  string `json:"board" jsonschema:"board selector: mac6 / alias / hostname unique prefix (e.g. \"d75884\" or \"bench1\"), resolved daemon-side; an ambiguous or unknown prefix returns an error listing the candidates"`
	Name   string `json:"name" jsonschema:"name of the running script to stop"`
	Holder string `json:"holder,omitempty" jsonschema:"lease holder identity. Omit to ride this process's holder (a generated \"mcp-…\" id): the first holder used on the daemon connection binds it and every later call rides it. Supply your own ONLY to adopt a lease across sessions/processes (grace-adopt) — supply it on the FIRST call (e.g. xuansi_lease), not midway"`
}

type fsWriteIn struct {
	Board   string `json:"board" jsonschema:"board selector: mac6 / alias / hostname unique prefix (e.g. \"d75884\" or \"bench1\"), resolved daemon-side; an ambiguous or unknown prefix returns an error listing the candidates"`
	Path    string `json:"path" jsonschema:"absolute file path on the board's filesystem"`
	DataB64 string `json:"data_b64" jsonschema:"the file's full CONTENTS, standard base64 — decoded before sending; one request carries at most ~770KB of decoded payload (the daemon's internal 1 MiB request cap after base64 inflation — the wire's 1 MiB frame cap is NOT reachable end-to-end from this seat); the daemon chunks >64KB payloads onto the board automatically"`
	Holder  string `json:"holder,omitempty" jsonschema:"lease holder identity. Omit to ride this process's holder (a generated \"mcp-…\" id): the first holder used on the daemon connection binds it and every later call rides it. Supply your own ONLY to adopt a lease across sessions/processes (grace-adopt) — supply it on the FIRST call (e.g. xuansi_lease), not midway"`
}

type fsReadIn struct {
	Board string `json:"board" jsonschema:"board selector: mac6 / alias / hostname unique prefix (e.g. \"d75884\" or \"bench1\"), resolved daemon-side; an ambiguous or unknown prefix returns an error listing the candidates"`
	Path  string `json:"path" jsonschema:"absolute file path on the board's filesystem"`
}

type fsRmIn struct {
	Board  string `json:"board" jsonschema:"board selector: mac6 / alias / hostname unique prefix (e.g. \"d75884\" or \"bench1\"), resolved daemon-side; an ambiguous or unknown prefix returns an error listing the candidates"`
	Path   string `json:"path" jsonschema:"the file to remove: a NAMED FILE directly under /lua/ or /drv/ (no \"..\", no \"//\", no trailing \"/\") — the same whitelist the firmware enforces, checked client-side before any crossing"`
	Holder string `json:"holder,omitempty" jsonschema:"lease holder identity. Omit to ride this process's holder (a generated \"mcp-…\" id): the first holder used on the daemon connection binds it and every later call rides it. Supply your own ONLY to adopt a lease across sessions/processes (grace-adopt) — supply it on the FIRST call (e.g. xuansi_lease), not midway"`
}

type sessionResetIn struct {
	Board string `json:"board" jsonschema:"board selector: mac6 / alias / hostname unique prefix (e.g. \"d75884\" or \"bench1\"), resolved daemon-side; an ambiguous or unknown prefix returns an error listing the candidates"`
	// Session omits to 0 — the namespace bare evals claim pins in; an
	// explicit number targets a script namespace (a lease's reply
	// names the namespace its script_start scripts run under).
	// Negative values are refused daemon- AND board-side: -1 is the
	// board's internal op-face pin sentinel (the on-board device
	// face's slots), never a user namespace.
	Session int    `json:"session,omitempty" jsonschema:"board session namespace to reset; 0 or positive (negatives are refused — -1 is the board's INTERNAL op-face pin sentinel, never a user namespace). Omit for 0 — the shared membership BARE EVALS claim pins under (owner _eval): pins claimed by one eval persist into every later eval, and this is the in-pipeline release for them (no release/re-lease dance). An explicit number targets a script namespace — the lease reply's session field names the namespace its xuansi_script_start scripts run under, so naming it stops those scripts without giving up the lease"`
	Holder  string `json:"holder,omitempty" jsonschema:"lease holder identity. Omit to ride this process's holder (a generated \"mcp-…\" id): the first holder used on the daemon connection binds it and every later call rides it. Supply your own ONLY to adopt a lease across sessions/processes (grace-adopt) — supply it on the FIRST call (e.g. xuansi_lease), not midway"`
}

type boardOpIn struct {
	Board string `json:"board" jsonschema:"board selector: mac6 / alias / hostname unique prefix (e.g. \"d75884\" or \"bench1\"), resolved daemon-side; an ambiguous or unknown prefix returns an error listing the candidates"`
	// Op's tag list is hand-maintained (a struct tag cannot render
	// from the daemon's table) and pinned to server.AllowlistedOps()
	// by TestBoardOpAllowlistSingleSource — update both together.
	Op     string         `json:"op" jsonschema:"one board op: budget.get, budget.set, caps, diag.heapinfo, diag.i2cslave, diag.pins, diag.stats, diag.streamtest, la.disarm, la.edge_arm, la.info, la.listen_arm, la.read, la.sample_arm, la.stop, log.read, lua.check, ota.abort, ota.activate, ota.begin, ota.confirm, ota.status, wifi.off, wifi.setup, wifi.status (the daemon enforces this allowlist; eval/submit/fs/script/session ops are NOT reachable this way — use their own tools). lua.check is the fw's ro SYNTAX ground truth {code}→{ok, line?, msg?} — the authority xuansi_lua_lint's advisory findings defer to; diag.streamtest is the 0x02 synthetic producer (ch=254) — the module-free way to exercise the v8 stream subscription face (arm via xuansi_stream_read, then produce here); the la.* ops are the LA capture faces: la.listen_arm{port,pin,baud,ring_kb,...}→{cap,baud} (passive UART listen, RX-only by construction) and la.sample_arm{rate_hz∈{1,2,5,10,20,40}MHz,ring_kb,trig?}→{cap,rate_hz} (the LCD_CAM 8-channel sampler), completion via the \"la\" event source — the object pulls prefer their MCP seats (xuansi_la_capture); the ota.* quintet is the OTA control family (v10): ota.status ro-observes, begin/abort drive the uplink cargo's ota lane, activate/confirm run the A/B boot state machine — a fleet push prefers the daemon's ota.push orchestration (identity triple match, per-board rows) over hand-rolled op sequences"`
	Args   map[string]any `json:"args,omitempty" jsonschema:"the op's parameters as a JSON object; numbers must be integers with absolute value below 2^53 (validated daemon-side with an \"api\" error); every other value shape crosses verbatim — the board is the authority"`
	Holder string         `json:"holder,omitempty" jsonschema:"lease holder identity. Omit to ride this process's holder (a generated \"mcp-…\" id): the first holder used on the daemon connection binds it and every later call rides it. Supply your own ONLY to adopt a lease across sessions/processes (grace-adopt) — supply it on the FIRST call (e.g. xuansi_lease), not midway"`
}

// boardsPinIn / boardsUnpinIn are the pin face: mac6 is
// an EXACT board id, never a selector — the pin targets the registry
// entry by identity.
type boardsPinIn struct {
	Mac6 string `json:"mac6" jsonschema:"exact board id — 6 lowercase hex chars (e.g. \"d75884\"), NOT a selector: the pin targets the registry entry by identity, and the entry materializes even when no discovery face has ever seen the board"`
	IP   string `json:"ip" jsonschema:"the pinned TCP address — an IPv4/IPv6 literal or a resolvable hostname (the endpoint the daemon dials for this board)"`
	Port int    `json:"port" jsonschema:"the pinned TCP port (the board's REPL listener, 7777)"`
}

type boardsUnpinIn struct {
	Mac6 string `json:"mac6" jsonschema:"exact board id whose pin declaration to remove (6 lowercase hex chars)"`
}

// boardsAliasIn / boardsUnaliasIn are the alias write face. Unlike
// the pin pair's exact mac6, board here is the ORDINARY selector: a
// board is named — and renamed, and unaliased — through whatever
// already addresses it, its current alias included.
type boardsAliasIn struct {
	Board string `json:"board" jsonschema:"the board to name: a selector (mac6 / current alias / hostname unique prefix), resolved daemon-side — select it by its mac6, or by the alias you are replacing"`
	Alias string `json:"alias" jsonschema:"the new alias, verbatim: 1..32 chars matching ^[a-z0-9][a-z0-9_-]{0,31}$ (a lowercase letter or digit first; then lowercase letters, digits, \"_\", \"-\"), and a name no OTHER board answers to (not another board's alias, not a prefix of any known mac6 or hostname) — the daemon refuses anything else with a coach and writes nothing"`
}

type boardsUnaliasIn struct {
	Board string `json:"board" jsonschema:"the board whose alias to remove: a selector (mac6 / alias / hostname unique prefix), resolved daemon-side — the alias itself works"`
}

// jobWaitIn is the long-poll face: wait for ONE job's completion
// on the daemon's own event tap — no lease, no board dial.
type jobWaitIn struct {
	Board string `json:"board" jsonschema:"board selector: mac6 / alias / hostname unique prefix (e.g. \"d75884\" or \"bench1\"), resolved daemon-side; an ambiguous or unknown prefix returns an error listing the candidates"`
	// Job is the submit's tag — the caller-chosen id echoed in the
	// submit ack and on the job event; it is how the daemon finds the
	// job in its ledger.
	Job string `json:"job" jsonschema:"the job's tag — the caller-chosen id you passed to xuansi_submit (echoed in its ack); the daemon tracks jobs by it from their submit"`
	// TimeoutMS bounds the wait; the cap keeps the answer inside the
	// daemon's 60s per-request ceiling (a timeout is a RESULT:
	// {done:false}, never an error).
	TimeoutMS int `json:"timeout_ms" jsonschema:"how long to park for the job's completion event, 1..55000 ms — a timeout answers {done:false, elapsed_ms} (a result, NOT an error), so loop with fresh calls for longer waits"`
}

// jobWaitOut is the reply: done + the job's bridged value, or
// done + error (the board's class/msg verbatim plus the cleanup-ritual
// hint), and the measured wait window either way.
type jobWaitOut struct {
	Done      bool          `json:"done" jsonschema:"true when the job's completion event arrived within the timeout (value or error follows); false = the timeout burned — keep waiting with another call or move on"`
	Value     any           `json:"value,omitempty" jsonschema:"the job's bridged return value, present when it finished ok AND returned one"`
	Error     *jobWaitError `json:"error,omitempty" jsonschema:"the job's death, present when it finished NOT ok"`
	ElapsedMS int64         `json:"elapsed_ms" jsonschema:"milliseconds the wait actually took (from call start to the event or the timeout)"`
}

// jobWaitError is a dead job's face: the board's own class/msg
// (budget refusals carry the exceeded value — protocol v7) plus the
// cleanup ritual's hint.
type jobWaitError struct {
	Class string `json:"class" jsonschema:"the board's error class verbatim (budget/rt/compile/oom/api)"`
	Msg   string `json:"msg" jsonschema:"the board's error message verbatim — a budget refusal names the exceeded budget and the fix (per-call budget_ms or budget.set)"`
	Hint  string `json:"hint" jsonschema:"the cleanup ritual: (1) wasm instances the job loaded STAY loaded — unload each with eval bench.wasm.unload(name); (2) pins it claimed stay claimed — release with xuansi_session_reset; (3) session_reset releases CLAIMS (pins/scripts/streams) but does NOT unload wasm instances"`
}

// ---------------------------------------------------------------------------
// output structs

// boardInfo is one board's identity view (the daemon's boardView).
type boardInfo struct {
	MAC6      string   `json:"mac6"`
	Alias     string   `json:"alias,omitempty" jsonschema:"configured alias, when the daemon matched one"`
	Sources   []string `json:"sources,omitempty" jsonschema:"discovery sources that saw the board (usb, mdns)"`
	Host      string   `json:"host,omitempty"`
	Port      int      `json:"port,omitempty"`
	USBPath   string   `json:"usb_path,omitempty"`
	Fw        string   `json:"fw,omitempty" jsonschema:"firmware build id (git short hash), when the daemon enriched the board"`
	FwVersion string   `json:"fw_version,omitempty" jsonschema:"firmware semantic version (aligned with the npm package version), when the daemon enriched the board"`
	// Boot identity: the daemon's last hello sighting —
	// omitempty keeps each field honestly absent before the first
	// crossing (boot_epoch 0 = firmware without the counter).
	BootEpoch   int64  `json:"boot_epoch,omitempty" jsonschema:"the firmware's NVS per-boot counter at the daemon's last hello sighting — present once the daemon has touched the board; 0/absent = firmware without the counter. A CHANGE between reads (or a board.reboot event) means the board rebooted"`
	ResetReason string `json:"reset_reason,omitempty" jsonschema:"this boot's reset cause at the last sighting (esp_reset_reason name: power-on / usb / software / panic / task-wdt / ...); the reboot-judgment table rides the events face's description"`
	LastSeen    string `json:"last_seen,omitempty" jsonschema:"RFC3339 UTC of the daemon's most recent protocol crossing with the board (hello or op reply) — the freshness of the identity above; absent before the first crossing"`
	// Chip is the push pairing's architecture source: the
	// chip the board's hello reported (e.g. ESP32-S3). omitempty keeps
	// it honestly absent before the first crossing.
	Chip string `json:"chip,omitempty" jsonschema:"the chip the board's hello reported (e.g. ESP32-S3) — xuansi_driver_push's aot-pairing source: a version whose manifest carries aot.<target> for THIS chip (ESP32-S3 → esp32s3) deploys as the .wasm + .aot PAIR; absent before the daemon's first hello crossing (then a bare push is the conservative single artifact)"`
	// ProtocolVer is the protocol era the daemon's last
	// hello sighting reported — the seat's v7 feature gate: 7+ means
	// the log/script event sources, bench.wasm.plan and the numeric
	// caps table exist on this board. Rides the same sighting as
	// boot_epoch (absent before the first crossing).
	ProtocolVer int64 `json:"protocol_ver,omitempty" jsonschema:"the REPL protocol version the daemon's last hello sighting reported — 7+ carries the v7-era additions (the log/script event sources — this face auto-arms both under a lease; bench.wasm.plan; the numeric caps limits table); absent before the daemon's first crossing of the board"`
	// OTA identity trio (hello passthrough; the MCP
	// seat's typed decode followed in a review fix — the
	// ota_status Desc's LIVE-vs-SNAPSHOT coaching names these
	// columns). omitempty keeps each honestly absent on pre-v10
	// firmware (the boot_epoch precedent).
	OtaSlot     string `json:"ota_slot,omitempty" jsonschema:"the slot the RUNNING image booted from at the last hello sighting (ota_0 | ota_1) — SNAPSHOT value (the sighting's, not the live truth); the live read is xuansi_ota_status; absent on pre-v10 firmware"`
	OtaImgState string `json:"ota_img_state,omitempty" jsonschema:"the running image's bootloader state at the last sighting (valid | pending_verify | new | aborted | undefined — pending_verify arms the 45s rollback milestone) — SNAPSHOT value; judge a push's aftermath with xuansi_ota_status"`
	OtaSha      string `json:"ota_sha,omitempty" jsonschema:"the running image's app_desc elf sha hex64 at the last sighting — the build identity (the same sha xuansi_ota_push judges no-ops by); SNAPSHOT value; the live read is xuansi_ota_status"`
	// Board model — the daemon's model chain: the boards.conf override,
	// else the eFuse record the hello sighting carried (its model_id
	// looked up in the daemon's model table), else unknown. ModelSource
	// is ALWAYS present (the transport precedent: a client never
	// distinguishes an absent key from a verdict); a board no link
	// names carries NO model — omitempty keeps it honestly absent,
	// never an empty string — and that is two kinds of board: unknown,
	// and an eFuse record whose id the table misses (the source tells
	// them apart).
	Model       string `json:"model,omitempty" jsonschema:"the board's model as the daemon resolved it: the boards.conf model= override when one is set (model_source \"conf\"), else the model string the daemon's model table holds for the board's eFuse model id (model_source \"efuse\"); absent when model_source is unknown, and also when it is \"efuse\" — then the daemon's model table has no entry for this id, and model_id shows the id it could not name"`
	ModelSource string `json:"model_source" jsonschema:"where model came from — conf (the boards.conf model= override: it always wins over what the board reports), efuse (the board's own eFuse model record, sighted at the daemon's last hello: model_id looked up in the daemon's model table — model is absent when the table lacks the id), or unknown (no override and no record — model is absent); always present"`
	// The raw eFuse record, verbatim from the sighting and independent
	// of the verdict: present together, and only when the board's hello
	// carried one (older fw, or an unburned model block: neither key).
	// Pointers, so the pair rides the record's PRESENCE, not its
	// values — a present id 0 or empty date stays visible.
	ModelID *uint32 `json:"model_id,omitempty" jsonschema:"the board's eFuse model id — the integer the board reports (the record stores 24 bits) — as its hello reported it — the number the daemon's model table turns into model; present together with mfg_date whenever the sighting carried the record (under a conf override or a table miss too); absent when the board has no record"`
	MfgDate *string `json:"mfg_date,omitempty" jsonschema:"the board's manufacturing date from its eFuse record, \"YYYY-MM-DD\", as its hello reported it; present together with model_id whenever the sighting carried the record; absent when the board has no record"`
	// Freshness face: the current ACTUAL route, the numeric
	// contact age, and the staleness verdict. transport is ALWAYS
	// present (a later asymmetry fix): the empty
	// string IS the "no live controller" verdict — same shape as the
	// internal face's boardView, so a client never has to distinguish
	// an absent key from an empty route.
	Transport     string `json:"transport" jsonschema:"the CURRENT ACTUAL controller transport — \"tcp\"/\"usb\" for the live route in hand (never the preferred one), \"\" when the daemon holds no live controller (never connected, or the last link died); always present"`
	LastSeenAgeMS int64  `json:"last_seen_age_ms" jsonschema:"milliseconds since the daemon's last protocol crossing with the board (hello or op reply); -1 = the daemon never crossed it"`
	Stale         bool   `json:"stale" jsonschema:"true when the board has NO live discovery source AND no crossing within the last 30s (never-contacted counts) — last-known only: refresh discovery, check the cable/WiFi; board-touching ops will refuse fast with cause \"source gone\""`
	// ProvisionState is the credential-provisioning
	// verdict: state and coaching ONLY, zero secret material, zero new
	// tools. ok = the board carries WiFi credentials (hello sighting
	// shows an ssid, or the board is WiFi-live); credless = the sighting
	// shows none (the daemon's zero-ritual provisioner is armed for it);
	// vault-empty = credless AND the host vault is empty — the daemon
	// wanted to provision but couldn't; vault-error = credless AND the
	// host vault read BROKEN (a malformed or unreadable creds.json)
	// — NOT the same as empty: direct the USER to the FILE-level remedy
	// (a malformed creds.json is rewritten by 'xuansi creds set' or
	// import; a corrupt per-board key file under psk/ is named in the
	// log — delete it to re-arm generation). Absent before any sighting.
	ProvisionState string `json:"provision_state,omitempty" jsonschema:"the board's wifi-credential provisioning verdict: ok (carries credentials), credless (none — the daemon's zero-ritual provisioner arms for it), vault-empty (none AND the host vault is empty: direct the USER to run 'xuansi creds set' or 'xuansi creds import <file>' on the HOST — credentials never cross the agent channel, and the device PSKs are daemon-generated per board so the user provides nothing beyond WiFi), or vault-error (none AND the host vault read BROKEN — a malformed or unreadable creds.json: NOT empty; the remedy is file-level — 'xuansi creds set' rewrites a malformed creds.json, and a corrupt per-board key file under psk/ is named in the log: delete it to re-arm generation); absent before the daemon's first sighting of the board"`
	// Channel-security face: the route verdict and the Noise key check
	// — status words only, never key material. Absent when the daemon
	// sends neither (an older daemon's shape).
	Sec string `json:"sec,omitempty" jsonschema:"the board's channel-security route: noise1 (speaks the Noise channel), none (its hello reports no PSK — plaintext by its own statement), or unknown (nothing known yet: no hello word, no completed dial, no TXT advertisement)"`
	Psk string `json:"psk,omitempty" jsonschema:"the Noise key-check verdict: ok (a Noise handshake with this host's key succeeded), mismatch (key-check evidence: the handshake's AEAD check failed, or the board closed right after message 1 while no other connection of this daemon was live — a board whose connection table is full can produce the same close, so close other relays and retry once before treating it as a key verdict; board-touching tools then refuse with error class psk_mismatch and a hint coaching the USB reconcile), or unknown (no Noise handshake has run; a plaintext success also reads unknown — old firmware cannot testify about a key); status words only, never key material. The daemon reconciles this host's key on every USB sighting and records ok from that alone (no dial needed) — a mismatch self-heals by plugging the board in over USB"`
	// Lease is the per-board lease column — who holds the board,
	// visible from the listing alone. Same shape as board_status's
	// lease leg; ALWAYS present (the transport precedent — a client
	// never distinguishes an absent key from a free board): null when
	// the board is free.
	Lease *leaseSummary `json:"lease" jsonschema:"the current lease summary — holder/session/since, plus grace_deadline while the holder is gone (grace counting down; a same-holder op adopts it back live); null when the board is free"`
	// SeatWindow is the maintenance-window column: present exactly
	// while the board sits inside a window (its own, or the fleet
	// window) — board-touching tools then refuse busy immediately,
	// with zero board contact. The same shape as board_status's
	// seat_window leg.
	SeatWindow *seatWindowView `json:"seat_window,omitempty" jsonschema:"the maintenance seat window covering this board, present exactly while one is active (the board's own window, or the fleet window): while set, every board-touching tool (lease/eval/op/fs/capture/ota) refuses with a busy error naming the window — zero board contact; expires_at/remaining_s tell when it lifts, and the host operator's 'xuansi window close' ends it early (window control is CLI-only, this face only reads it)"`
}

type listBoardsOut struct {
	Boards    []boardInfo `json:"boards"`
	MdnsError string      `json:"mdns_error,omitempty" jsonschema:"mDNS discovery trouble, when present"`
	// DaemonVersionWarning (v0.8.1) surfaces a daemon/MCP version
	// mismatch — checked lazily (one daemon_info per client
	// generation), populated only when the versions disagree. The
	// pointing hand is xuansi_daemon_info.
	DaemonVersionWarning string `json:"daemon_version_warning,omitempty" jsonschema:"a daemon/MCP version mismatch, present only when this build's version and the running daemon's disagree (checked once per connection generation): restart the daemon so a matching xuansi mcp/serve pair takes over — the details and the exact pair of versions are in xuansi_daemon_info"`
}

// leaseSummary is the daemon's lease snapshot shape — board_status's
// lease leg and list_boards's per-board lease column, one shape
// across the seat.
type leaseSummary struct {
	Holder        string `json:"holder"`
	Session       int    `json:"session"`
	Since         string `json:"since" jsonschema:"RFC3339 lease start"`
	GraceDeadline string `json:"grace_deadline,omitempty" jsonschema:"when the holder is gone: the grace TTL deadline after which the lease is torn down"`
}

// seatWindowView is one maintenance seat window as the read-only
// faces render it (the daemon's wire shape, internal/server): scope,
// the board of a per-board window, the open and expiry instants, the
// remaining seconds clamped at zero, the reason when set.
type seatWindowView struct {
	Scope      string `json:"scope" jsonschema:"the window's scope: \"board\" (one board's own window) or \"all\" (the fleet window covering every board, resolved or not)"`
	Board      string `json:"board,omitempty" jsonschema:"the windowed board's mac6 (per-board windows only; the fleet window carries none)"`
	OpenedAt   string `json:"opened_at" jsonschema:"RFC3339 UTC the window was FIRST opened (renews preserve it)"`
	ExpiresAt  string `json:"expires_at" jsonschema:"RFC3339 UTC deadline — the TTL's end (renews replace it)"`
	RemainingS int64  `json:"remaining_s" jsonschema:"seconds left on the window, clamped at zero"`
	Reason     string `json:"reason,omitempty" jsonschema:"the human note the opener supplied, when set"`
}

// seatWindowState is daemon_info's seat_windows column: the fleet
// window plus the per-board windows keyed by mac6 — present exactly
// while any window is active.
type seatWindowState struct {
	All    *seatWindowView           `json:"all,omitempty" jsonschema:"the fleet window, when open (scope all — covers every board)"`
	Boards map[string]seatWindowView `json:"boards,omitempty" jsonschema:"the per-board windows, keyed by mac6"`
}

// seatWindowOf decodes one seat_window map (list_boards rows,
// board_status replies) — nil when the column is absent or malformed.
func seatWindowOf(v any) *seatWindowView {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	return &seatWindowView{
		Scope:      str(m, "scope"),
		Board:      str(m, "board"),
		OpenedAt:   str(m, "opened_at"),
		ExpiresAt:  str(m, "expires_at"),
		RemainingS: int64(num(m, "remaining_s")),
		Reason:     str(m, "reason"),
	}
}

// seatWindowsOf decodes daemon_info's seat_windows column — nil when
// the column is absent or malformed.
func seatWindowsOf(v any) *seatWindowState {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	st := &seatWindowState{}
	if all, ok := m["all"].(map[string]any); ok {
		st.All = seatWindowOf(all)
	}
	if boards, ok := m["boards"].(map[string]any); ok {
		st.Boards = make(map[string]seatWindowView, len(boards))
		for mac, w := range boards {
			if wv := seatWindowOf(w); wv != nil {
				st.Boards[mac] = *wv
			}
		}
	}
	return st
}

type boardStatusOut struct {
	Board     map[string]any `json:"board" jsonschema:"the board's identity view (same shape as xuansi_list_boards entries: fw, boot identity boot_epoch/reset_reason/last_seen, chip, the model pair model/model_source and the raw eFuse record model_id/mfg_date, and the freshness face transport/last_seen_age_ms/stale)"`
	Connected bool           `json:"connected" jsonschema:"whether the daemon holds a live warm controller connection to the board — a daemon-side link fact, NOT board liveness: false only means no contact yet or the last link died; judge board survival from boot_epoch/reset_reason/last_seen and board.reboot events"`
	Lease     *leaseSummary  `json:"lease,omitempty" jsonschema:"the current lease; absent when the board is free"`
	// SeatWindow is the maintenance-window column — the same shape
	// as list_boards rows: present exactly while the board sits
	// inside a window; board-touching tools refuse busy immediately,
	// and the status leg itself skips the board entirely (connected
	// stays a warm-link fact, never a dial).
	SeatWindow   *seatWindowView `json:"seat_window,omitempty" jsonschema:"the maintenance seat window covering the board, present exactly while one is active (its own window, or the fleet window): while set, board-touching tools (lease/eval/op/fs/capture/ota) refuse busy immediately with zero board contact — the window's expires_at/remaining_s tell when it lifts; the host operator's 'xuansi window close' ends it early (window control is CLI-only, this face only reads it)"`
	Scripts      []any           `json:"scripts,omitempty" jsonschema:"running scripts (present when connected); shapes are the board's script list"`
	ScriptsError string          `json:"scripts_error,omitempty" jsonschema:"why the script list is missing, when the board refused it"`
}

type leaseResultOut struct {
	Board   string `json:"board" jsonschema:"resolved mac6 of the leased board"`
	Holder  string `json:"holder"`
	Session int    `json:"session"`
	// The lease-route face: the route this lease resolved (the daemon decides
	// on the default — TCP when a TCP-capable source is live, the USB
	// fallback when only USB is), the honest rebooted verdict (false
	// whenever the board kept running — the no-reset CDC open and a
	// warm ride alike; true only when the one-shot reset fallback
	// recovered an unresponsive board), and the disclosure note every
	// usb-route lease carries.
	Transport     string `json:"transport" jsonschema:"the route this lease resolved: \"tcp\" (default when a TCP-capable source is live) or \"usb\" (the fallback — its no-reset open preserves the board's live session)"`
	Rebooted      bool   `json:"rebooted" jsonschema:"false when THIS lease's USB connect kept the board running (the no-reset default — running scripts, pins and boot_epoch preserved; a warm re-lease answers false too); true only when the board was unresponsive and the daemon's ONE-SHOT reset fallback rebooted it (running scripts died)"`
	TransportNote string `json:"transport_note,omitempty" jsonschema:"the USB-route disclosure, verbatim — present on every usb-route lease (no-reset open: the state-preserved note; one-shot reset fallback: the reboot warning; warm ride: the no-new-open note)"`
}

type releaseOut struct {
	Board  string `json:"board" jsonschema:"resolved mac6 of the released board"`
	Holder string `json:"holder"`
}

// boardsPinOut / boardsUnpinOut are the pin pair's reply shapes:
// {pinned:mac6, endpoint:"ip:port"} / {unpinned:mac6}).
type boardsPinOut struct {
	Pinned   string `json:"pinned" jsonschema:"the pinned board's mac6, echoed"`
	Endpoint string `json:"endpoint" jsonschema:"the pinned endpoint as ip:port (a v6 address renders bracketed)"`
}

type boardsUnpinOut struct {
	Unpinned string `json:"unpinned" jsonschema:"the unpinned board's mac6, echoed (idempotent-shaped: a never-pinned mac6 echoes the same)"`
}

// boardsAliasOut / boardsUnaliasOut are the alias pair's reply
// shapes: {aliased, alias} / {unaliased} — the pin pair's echo style.
type boardsAliasOut struct {
	Aliased string `json:"aliased" jsonschema:"the named board's mac6 (resolved from the selector), echoed"`
	Alias   string `json:"alias" jsonschema:"the alias exactly as written to boards.conf"`
}

type boardsUnaliasOut struct {
	Unaliased string `json:"unaliased" jsonschema:"the board's mac6 (resolved from the selector), echoed — idempotent-shaped: a board that had no alias answers the same"`
}

// frameOut is one collected stream frame in an eval reply / job event
// (the stream frame shape): the channel, the sending module's name (the fw's
// stream_send host-stamp, parsed), and the assembled payload.
type frameOut struct {
	Ch      int    `json:"ch" jsonschema:"the 0x02 stream channel the frame rode (2 = a wasm module's stream_send)"`
	Name    string `json:"name" jsonschema:"the sending module's name (the fw host-stamps it onto every chunk; parsed off here)"`
	DataB64 string `json:"data_b64" jsonschema:"the assembled frame payload, standard base64"`
}

type runLuaOut struct {
	Out   string `json:"out" jsonschema:"the chunk's captured stdout"`
	Value any    `json:"value,omitempty" jsonschema:"the chunk's bridged return value, present when it returned one"`
	// Frames: the 0x02 stream frames that completed on the
	// connection during the call — e.g. a wasm module's stream_send
	// output (a JPEG). Absent when none did (the no-frames reply is
	// byte-identical to the pre-frames shape).
	Frames        []frameOut `json:"frames,omitempty" jsonschema:"stream frames that arrived on the connection during this call (any module stream_send output) — absent when none did. Bounded: at most 16 frames / 1 MiB cumulative raw, and the REPLY itself is wire-bounded (~960KB of base64 total — a full window's transport form exceeds the daemon's 1 MiB message cap); frames_dropped counts every honest loss"`
	FramesDropped int        `json:"frames_dropped,omitempty" jsonschema:"frames lost to the collection bounds (16 frames / 1 MiB raw), to incomplete chunk sequences, or to the reply's own wire bound (the base64 total above ~960KB) — present only when something was dropped; a big window means fewer, larger frames per call"`
}

type submitOut struct {
	Tag    string `json:"tag"`
	Queued bool   `json:"queued"`
}

type fsReadOut struct {
	DataB64 string `json:"data_b64" jsonschema:"the file's full contents, standard base64"`
}

// boardAckOut and opResultOut are the board's OWN reply results passed
// through verbatim — their shapes are the firmware's to define.
type boardAckOut = map[string]any
type opResultOut = map[string]any

// ---------------------------------------------------------------------------
// registration

// staticToolNames is the static face's fixed name set — the dynamic
// face seeds its name-claiming with it so no per-board tool can ever
// displace a static one (server_test.go pins the served list to the
// same names). The list grew face by face (fs_rm + driver_pull after
// capture, session_reset after those, driver_fetch, the toolchain
// pair, wasm_build; the stills tool was later removed; the pin pair
// and job_wait appended; abi_reference, then lua_lint + module_doc
// last): the surviving tools keep their positions (nothing renumbers).
var staticToolNames = []string{
	"xuansi_list_boards",
	"xuansi_board_status",
	"xuansi_lease",
	"xuansi_release",
	"xuansi_run_lua",
	"xuansi_submit",
	"xuansi_script_start",
	"xuansi_script_stop",
	"xuansi_fs_write",
	"xuansi_fs_read",
	"xuansi_board_op",
	"xuansi_events_recent",
	"xuansi_ws_put",
	"xuansi_ws_list",
	"xuansi_ws_get",
	"xuansi_driver_push",
	"xuansi_capture",
	"xuansi_fs_rm",
	"xuansi_driver_pull",
	"xuansi_session_reset",
	"xuansi_driver_fetch",
	"xuansi_toolchain_status",
	"xuansi_toolchain_fetch",
	"xuansi_wasm_build",
	"xuansi_boards_pin",
	"xuansi_boards_unpin",
	"xuansi_job_wait",
	"xuansi_abi_reference",
	"xuansi_lua_lint",
	"xuansi_module_doc",
	// The stream subscription drain + the boot receipt history view
	// (32 now — appended, nothing renumbers).
	"xuansi_stream_read",
	"xuansi_boot_receipts",
	// the blocking listen capture + the object reads + the L1
	// analysis crossings (38 now — appended, nothing renumbers).
	"xuansi_la_capture",
	"xuansi_la_list",
	"xuansi_la_info",
	"xuansi_la_frames",
	"xuansi_la_repeat",
	"xuansi_la_decode_uart",
	"xuansi_la_decode_bus", // the samples capture's i2c/spi decode
	// the edge analysis seats — the transition/
	// run-length views, the deterministic statistics, the two-point
	// measurement, the two-capture diff, and the wire decoders
	// (44 now — appended, nothing renumbers).
	"xuansi_la_edges",
	"xuansi_la_runs",
	"xuansi_la_hist",
	"xuansi_la_measure",
	"xuansi_la_diff",
	"xuansi_la_decode_wire",
	// the OTA fleet push + the live per-board state
	// read (47 now — appended, nothing renumbers).
	"xuansi_ota_push",
	"xuansi_ota_status",
	"xuansi_fw_versions",
	"xuansi_fw_fetch",
	// The LA second analysis batch (2026-11-17): the
	// pattern search, the activity map, the universal bit decoder,
	// the cross-channel accompaniment, the glitch account, the eye
	// fold, the two-capture alignment, and the VCD export (55 now —
	// appended, nothing renumbers).
	"xuansi_la_search",
	"xuansi_la_activity",
	"xuansi_la_bits",
	"xuansi_la_adjacent",
	"xuansi_la_glitch",
	"xuansi_la_eye",
	"xuansi_la_align",
	"xuansi_la_export",
	// The board-identity batch (2026-11-23): the alias pair — the boards.conf write
	// face (set/rename + remove), beside its pin cousins (59 then —
	// appended, nothing renumbers).
	"xuansi_boards_alias",
	"xuansi_boards_unalias",
	// v0.8.1 (2026-12-12): the daemon identity seat — the
	// version-handoff pair's read half on the MCP face (60 then —
	// appended, nothing renumbers).
	"xuansi_daemon_info",
	// The per-board log history seat (2026-12-12): the read-only
	// offline-capable view of the daemon's persisted board logs (61
	// now — appended, nothing renumbers).
	"xuansi_board_logs",
}

// register adds the static tools. Names are fixed contract (agents
// code against them); inputs are typed structs whose jsonschema tags
// document the semantics an agent needs. The event face's state is
// built here too (its rings/resources reconcile on the dynamic
// refresh, but the polling tool itself is static contract).
func (ts *toolset) register(srv *mcpsdk.Server) {
	ts.ev = newEventState(srv)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_list_boards",
		Description: "List every board the daemon knows: identity (mac6/alias), discovery sources, route (host/port/usb_path), firmware build, and boot identity — boot_epoch/reset_reason/last_seen once the daemon has crossed the board (a changed boot_epoch between reads means it rebooted; see the events face for the judgment table), plus chip, the board's hello-reported architecture (e.g. ESP32-S3) — xuansi_driver_push's aot-pairing source — and, on protocol v10+, the OTA identity trio ota_slot/ota_img_state/ota_sha from the same sighting (hello-SNAPSHOT values: judge a push's aftermath with the LIVE read xuansi_ota_status; absent on pre-v10 boards). The alias is writable: xuansi_boards_alias names or renames a board (persisted in boards.conf, live at once) and xuansi_boards_unalias removes a pure alias line. Board model — model + model_source (model_source is ALWAYS present): \"conf\" = the boards.conf model= override, which always wins over what the board reports; \"efuse\" = the board's own eFuse model record, sighted at the daemon's last hello (model_id looked up in the daemon's model table — a hello-SNAPSHOT value); \"unknown\" = no override and no record, and model is then absent. The raw record model_id + mfg_date shows beside the verdict whenever the sighting carried it — under a conf override too, and when the table misses the id: model absent while model_source is \"efuse\" and a model_id is shown = the daemon's model table has no entry for this id (a boards.conf model= override names it meanwhile). Freshness face: transport (the CURRENT ACTUAL controller route, tcp/usb; ALWAYS present — the empty string IS the no-live-controller verdict), last_seen_age_ms (ms since the daemon's last crossing; -1 = never crossed), stale (true = no live discovery source AND no crossing within 30s — last-known only; touching ops on it will refuse fast with cause \"source gone\"). Channel-security face: sec (noise1 | none | unknown — the board's own word at its latest hello: the hello sighting's word when it carries one, else the daemon's dial experience, else the TXT advertisement, else unknown; a sighting's word, not a live probe — a USB reconcile that stores this host's key corrects a stale none to noise1) and psk (ok | mismatch | unknown — the Noise key check's verdict; status words only, never key material). A board-touching tool on a mismatched key refuses with error class psk_mismatch (its hint coaches the USB reconcile); a plaintext-only board refuses legacy_refused unless the daemon runs with --allow-legacy-plaintext. Lease column: holder/session/since + grace_deadline while the holder is gone (grace counting down; a same-holder op adopts it back live); null when the board is free. Maintenance seat window: a row's seat_window is present exactly while the board sits inside one (its own window, or the fleet window covering every board) — board-touching tools (lease/eval/op/fs/capture/ota) then refuse busy IMMEDIATELY with zero board contact, the refusal naming the window's scope, expires_at and reason; expires_at/remaining_s tell when it lifts, and the host operator's `xuansi window close` ends it early (window control is CLI-only — this face only reads the state). A window also closes the daemon's warm link to the covered board, so transport reads the empty string — the no-live-controller verdict, not a fault — while the window holds and until the first touching op after it lifts redials. " + provisionCoachDesc + " Cache-first and NEVER dials the board (frozen read semantics): an unreachable, stale, or powered-off board still lists instantly from last-known state.",
	}, ts.listBoards)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_board_status",
		Description: "One board's status: identity, connected — whether the daemon holds a live warm controller connection, a daemon-side LINK fact, not board liveness (false only means no contact yet or the last link died; a rebooted or unreachable board can still read true until the next crossing fails — judge survival from the board view's boot_epoch/reset_reason/last_seen/last_seen_age_ms/stale and board.reboot events instead) — plus the current lease (holder/session/grace deadline; absent when free) and its running scripts. Cache-first, NEVER dials: the scripts listing rides only an ALREADY-WARM controller link; an unreachable or stale board answers from cache. The board view carries transport (current actual route), last_seen_age_ms (-1 = never crossed), stale (no live source AND no crossing within 30s), model + model_source + the raw eFuse record model_id/mfg_date (the model chain, as on xuansi_list_boards: conf = the boards.conf model= override, which always wins; efuse = the board's own model record, model_id looked up in the daemon's model table — model is absent when the daemon's model table has no entry for this id, while model_id/mfg_date still show; unknown = neither — model is then absent), and provision_state (ok | credless | vault-empty | vault-error; " + provisionCoachDesc + ") Channel-security face: sec (noise1 | none | unknown — the board's own word at its latest hello: the hello sighting's word, else the daemon's dial experience, else the TXT advertisement, else unknown; a sighting's word, not a live probe — a USB reconcile that stores this host's key corrects a stale none to noise1) and psk (ok | mismatch | unknown — the Noise key check's verdict; status words only, never key material; a mismatched key makes board-touching tools refuse with error class psk_mismatch, its hint coaching the USB reconcile, and a plaintext-only board without the daemon's --allow-legacy-plaintext refuses legacy_refused). seat_window, present exactly while the board sits inside a maintenance window (its own, or the fleet window covering every board): board-touching tools (lease/eval/op/fs/capture/ota) then refuse busy IMMEDIATELY with zero board contact, the refusal naming the window's scope, expires_at and reason — this read itself skips the board entirely while the window holds (connected stays a warm-link fact, never a dial), and the host operator's `xuansi window close` ends it early (window control is CLI-only — this face only reads the state). The window also closes the daemon's warm link to the board, so connected reads false while the window holds and until the first touching op after it lifts redials — not a fault; judge the board's survival from the board view's boot_epoch/last_seen as usual. Read-only, no lease. " + boardDesc + ".",
	}, ts.boardStatus)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_lease",
		Description: "Take the board's lease — required before run_lua/submit/script/fs_write/board_op mutate anything. The route is the daemon's decision unless you override transport: default stays TCP whenever a TCP-capable source (mdns or a pin) is live; when only USB is live the default AUTO-FALLS BACK to USB, whose CDC open does NOT reboot the board (rebooted:false — running scripts, pins and boot_epoch survive). Only an unresponsive board (the open link's hello times out) triggers the daemon's ONE-SHOT reset fallback, which reboots it and is disclosed as rebooted:true — the reply always names the route (transport), whether this lease rebooted (rebooted), and the disclosure (transport_note); never silent. A later default lease upgrades back to TCP when TCP revives (a board.transport event on the events face carries every switch of the daemon-held controller link). Holder semantics: " + holderDesc + ".",
	}, ts.lease)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_release",
		Description: "Release the board's lease (idempotent-shaped: releasing what you hold ends it; a USB-transport lease yields the controller slot first). Holder semantics: " + holderDesc + ".",
	}, ts.release)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_run_lua",
		Description: "Evaluate a Lua chunk synchronously on the board under the lease: captured stdout in out, a bridged return value (when the chunk returns one) in value, and frames — the 0x02 stream frames that arrived on the connection during the call, e.g. a wasm module's stream_send output (a JPEG shot lands here as base64; decode and save it yourself). Frames are bounded THREE ways (at most 16 frames / 1 MiB cumulative raw payload / ~960KB of base64 inside the reply itself — the daemon wire refuses messages above 1 MiB, so a window whose transport form would overflow the reply is cut with the count in frames_dropped, never a failed reply; a huge bridged value is refused by the board instead with its own cap coach) and the whole field is absent when nothing streamed. Size discipline: one eval that batches many big frames makes ONE reply carry it all — stream per frame or per small batch, keeping each reply comfortably under a megabyte. Frame windows are arrival-based: a background job streaming while this call runs may deliver the same frames both here and on its own job event — archive one, not both. Budget coaching: budget_ms (1..30000) sets this call's eval budget — the daemon's reply wait derives from it (budget+2s) under its 60s per-request ceiling; it is a protocol-v6 key, so a v5 board silently ignores it and the call rides the session budget. When the board kills the call on budget, its budget error names the exceeded value (protocol v7 fw) — fix it with a higher per-call budget_ms here, or op budget.set to move the SESSION budget (read the current pair with budget.get). The full per-op signatures and semantics of every bench.<prim>.<op> live in xuansi_abi_reference's bench_signatures section — query=<substring> filters to the matching entries. " + luaArgsDesc + ". There is deliberately no sleep/delay primitive on the Lua face: wait with bench.events.next(timeout_ms) (sliced ≤100ms with watchdog feeding — nil on timeout, early on an event), pace periodic work with a resident script's bench.timer_ms, and put long work on submit; a busy loop dominated by native calls outruns the budget hook and reboots the board via the VM-task watchdog (~5s) — see xuansi_abi_reference lua_boundaries #9. Holder semantics: " + holderDesc + ".",
	}, ts.runLua)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_submit",
		Description: "Queue a Lua chunk as a background job on the board under the lease; the ack carries {tag, queued} and the job's result arrives later as a job event (events face) — or xuansi_job_wait parks on the daemon's tap and hands you the result directly (done/value/error+cleanup hint; a timeout answers done:false, not an error) — with frames riding the event's data when the job streamed on the connection while it ran (the same bounded {ch,name,data_b64} shape run_lua replies carry; absent when it streamed nothing). The window is arrival-based: a concurrent eval's reply may carry the same frames too — one chunk legitimately feeds both windows. Budget coaching: budget_ms (1..30000) is the JOB's budget — the board runs the queued job under it while the ack stays immediate; it is a protocol-v6 key, so a v5 board silently ignores it and the job rides the session budget. When the board kills the job on budget, its job event (and job_wait's error) names the exceeded value (protocol v7 fw) — fix it with a higher per-call budget_ms on the next submit, or op budget.set to move the SESSION budget (read the current pair with budget.get); a killed job's cleanup ritual rides job_wait's error.hint. " + luaArgsDesc + ". Holder semantics: " + holderDesc + ".",
	}, ts.submit)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_script_start",
		Description: "Start a named script on the board under the lease (runs until stopped or the lease tears down). The full per-op signatures and semantics of every bench.<prim>.<op> live in xuansi_abi_reference's bench_signatures section — query=<substring> filters to the matching entries. Holder semantics: " + holderDesc + ".",
	}, ts.scriptStart)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_script_stop",
		Description: "Stop a running named script on the board under the lease. Holder semantics: " + holderDesc + ".",
	}, ts.scriptStop)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_fs_write",
		Description: "Write a whole file to the board's filesystem under the lease. data_b64 decodes client-side; payloads above the board's 64KB chunk cap ride the chunked transport transparently (fs.write_part chunks of 64KB + a sha256-verifying commit on older fw; the v8 upload lane's ack-paced 32KB frames on protocol_ver>=8 boards), so the size limit you actually hit is the daemon's internal request cap: one call carries at most ~770KB of decoded payload (1 MiB of request JSON after base64 inflation — the wire's 1 MiB frame cap never binds first from this seat). Larger files must be split across calls into several paths. Holder semantics: " + holderDesc + ".",
	}, ts.fsWrite)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_fs_read",
		Description: "Read a file from the board's filesystem byte-exact, as base64 (data_b64). Read-only, no lease.",
	}, ts.fsRead)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_fs_rm",
		Description: "Remove one file from the board's filesystem under the lease (the pipeline's removal path — cleanup no longer needs an out-of-pipeline REPL). The path is whitelisted client-side exactly like the firmware's own fs gate: a NAMED FILE directly under /lua/ or /drv/ (no \"..\", no \"//\", no trailing \"/\", not empty); everything else is refused locally with an api-class error. A file that is already gone surfaces the board's own api not-found verbatim. Holder semantics: " + holderDesc + ".",
	}, ts.fsRm)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_board_op",
		Description: "Run ONE allowlisted board op under the lease: " + strings.Join(server.AgentOps(), ", ") + " — every op requires the lease, including the read-only diag/caps ones (the ops face's shape; the daemon-hidden sec.* PSK family is NOT agent-reachable — the zero-ritual provisioner owns it). " + opArgsDesc + ". The board's reply (or its error class/msg, verbatim) is the result. caps reads as a NUMERIC TABLE: limits carries the full 21-key account (20 numeric keys: wasm_memory_budget_bytes, lua_heap, lua_heap_max, timers_max, pending_jobs_max, event_subs_max, event_queue_depth, eval_budget_ms/event_budget_ms [live, budget.set's domain], psram_cap_kb, aot_psram_exec_budget_bytes, resident_max, eval_budget_max_ms, event_next_timeout_ms, name_max_bytes, tag_max_bytes, wasm_inst_slots, la_ring_budget_kb [the LA listen-ring PSRAM admission cap — la.listen_arm refuses when active rings + request exceed it], ota_slots/ota_slot_bytes [the v10 A/B dual-slot face: 2 slots frozen in partitions.csv; the slot byte capacity's reconciliation constant], plus the adc2_note status string) — same keys, same values, same order across the three exits (Lua bench.caps / msgpack caps op / console); the full key list with each key's live/frozen note rides xuansi_abi_reference's caps_keys section. The full per-op signatures and semantics of every bench.<prim>.<op> live in xuansi_abi_reference's bench_signatures section — query=<substring> filters to the matching entries. wifi.off honesty note: over TCP, turning the radio off drops the board's own network BEFORE the reply can leave — expect the op to surface as a dead-link/timeout error rather than a success; that error IS the expected outcome (verify later via list_boards staleness, a board.reboot sighting, or the USB route). Holder semantics: " + holderDesc + ".",
	}, ts.boardOp)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_events_recent",
		Description: "Read one board's most recent events from this process's local rings — cache-first, NEVER dials the board and never calls the daemon (frozen read semantics): an unreachable board still answers from the rings. The rings hold the last 256 WHOLE events per (board, source) — evicting oldest-first per source under overflow (per-source dropped counts ride the reply). source_prefix filters by source (\"gpio\", \"uart1.rx\", \"job\", \"log\", \"script\"), limit caps the merged newest-last view (default 50; truncated flags the cut). " + eventsSourcesDesc + " " + boardRebootDesc + " " + boardTransportDesc + " " + boardLinkDesc + ". For push-style updates subscribe to the xuansi://boards/<mac6>/events resource.",
	}, ts.eventsRecent)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_ws_put",
		Description: "Store one driver VERSION into the daemon-side workspace (drivers/<name>@<version>.lua + its manifest checksum entry). Storing is NOT activating — nothing reaches a board until xuansi_driver_push. The workspace keeps the full file; pushes of any size ride the chunked transport, so fat .aot-era versions deploy whole. Keep every version you may re-deploy — the workspace is the rollback history.",
	}, ts.wsPut)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_ws_list",
		Description: "List the driver workspace: per driver the ACTIVE version (what a bare xuansi_driver_push re-deploys; absent until a first push), the RELEASE CLASS the fetch index carried in its kind field (production / test-canary — the one kind vocabulary at every seat face; absent for hand-put versions and kindless indexes, and a built version makes no release-class claim), each stored version with size + sha256 — and its per-version facts: the aot.<target> pairing records and the dev lane marker (a developer-override build) — the deploy menu, history included. See xuansi_module_doc for a version's ops/measured documentation.",
	}, ts.wsList)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_ws_get",
		Description: "Read one stored driver version back (content + sha256) — old versions stay retrievable for inspection and rollback. The artifact resolves with the same priority a bare push deploys (.lua → .wasm → .aot): a Lua driver returns verbatim text; a binary artifact fetched by xuansi_driver_fetch returns standard base64 with encoding=\"base64\" (sha256 of the decoded bytes, matching the manifest).",
	}, ts.wsGet)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_driver_push",
		Description: "Deploy one workspace driver version onto a board. BARE (no artifact key) = the manifest-driven default: when the version's manifest carries an aot.<target> record AND the board's chip maps to that target (chip comes from the daemon's hello cache, surfaced in xuansi_list_boards — ESP32-S3 → esp32s3), the .wasm + .aot PAIR deploys: the .aot leg lands FIRST, then the .wasm, both commit-verified, and the .wasm leg failing rolls the whole pair back out (fs_rm of the landed .aot; the failed leg itself lands NOTHING — an unverified commit refuses the rename, leaving only the fw's .part staging file, which the next push's off=0 reopen truncates), the error says the rollback happened, and the manifest stays untouched. No matching chip (e.g. ESP32-C6 today), no aot record, or a version without one = the conservative single artifact — exactly the classic behavior, and the reply's paired=false says so honestly. The board's loader PREFERRING .aot is fw semantics — this face does not re-judge it. ARTIFACT \"wasm\"/\"aot\" = push exactly that one artifact AND fs_rm every sibling slot /drv/<name>.<lua|wasm|aot> (driver_pull's mirror; already-empty siblings are expected not-found noise, swept lists what it emptied) — the kill for the stale-shield foot-gun: the loader prefers .aot, so an old .aot left in its slot would silently shadow a freshly pushed .wasm. Gated BEFORE the first flash write: a Lua file's first line must be exactly \"--@api N\" with N equal to the board's bench.api_version (the fw refuses to load a mismatch — this refuses to write one; a paired push also gates the .aot on the \\0aot container magic); a binary module gates on the module magic the fw's wasm loader itself validates. VERIFICATION: every leg's fs_write carries the payload's sha256 and the board's own fs.write_commit verdict (its chunk-by-chunk ledger, 64KB chunks) is what verifies the landing — the reply says verified_by:\"commit-sha256\" and only a verified commit updates the manifest (Active = this version, push time, per-board footprint; the former post-push byte read-back is retired — fs_read stays an independent tool). The reply's kind is the RELEASE CLASS for this push (production / test-canary — the fetch index's kind field, else the version's own meta release claim; absent for hand-put versions: one kind vocabulary at every seat face). ADMISSION PREFLIGHT: a binary push whose version carries recorded footprint meta answers an admission object — the candidate's static footprint vs the board's live memory account under bench.wasm.plan's UNION arithmetic (an already-loaded module name counts ONCE: pushing a loaded name projects zero growth), one eval under this lease; a board that cannot answer (fw predating bench.wasm.plan, eval refusal) reads projected:false with the reference budget and loaded_bytes:-1. The verdict NEVER blocks the push — the board's own load-time admission check is the authority, and ITS refusal carries the full arithmetic with the unload-or-shrink fix. Rollback = push the older version explicitly (version omitted re-deploys the ACTIVE one); fleet = push each board — per-board footprints accumulate in the manifest. Take the lease first (xuansi_lease): the fs_write needs it. Holder semantics: " + holderDesc + ".",
	}, ts.driverPush)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_driver_pull",
		Description: "Remove a board's driver files /drv/<name>.<lua|wasm|aot> through the pipeline (fs_rm under the lease — take it with xuansi_lease; every extension slot a push could have written is swept, the first removed path reported) and clear the manifest's ACTIVE version for that driver. History is never rewritten: every stored version and its per-board push footprints STAY in the workspace and the manifest, so rollback is simply re-pushing the version explicitly. A driver whose board files are all already gone surfaces the board's own api not-found verbatim (the manifest is untouched in that case). Holder semantics: " + holderDesc + ".",
	}, ts.driverPull)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_session_reset",
		Description: "Reset one board session: stops every script running in it and releases every pin it claimed (the board's own session.reset — pins go to the safe state, high-Z). CLAIMS ≠ INSTANCES: this releases CLAIMS (scripts, pins, streams) but does NOT unload wasm instances — a loaded module stays loaded and its memory stays admitted; unload instances separately with eval bench.wasm.unload(name) (the full cleanup ritual: unload first, then reset). The session number is 0 or positive: negatives are refused daemon- and board-side because -1 is the board's INTERNAL op-face pin sentinel (the on-board device face's slots), never a user namespace. Omit session for namespace 0, the shared membership BARE EVALS claim pins under (owner _eval): a pin claimed by one eval persists into every later eval on the board, and THIS tool is the in-pipeline release for those claims — no more release-lease/re-lease dance this tool replaces (the lease itself is untouched). An explicit session number targets a script namespace: a lease's reply names the session its xuansi_script_start scripts run under, so naming that number stops those scripts mid-lease. The reply is the board's own {stopped:n} where n counts SCRIPTS stopped — a pins-only ns-0 sweep answers 0 while still releasing the pins (verify with xuansi_board_op diag.pins). The board's error class/msg crosses verbatim. Holder semantics: " + holderDesc + ".",
	}, ts.sessionReset)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_driver_fetch",
		Description: "Fetch one driver-module version from a public module index (index.json + modules/<name>/<ver>/ artifacts; default " + defaultIndexURL + ") into the daemon-side driver workspace — the fetch half of the module pipeline, xuansi_driver_push deploys what this stores. Every file is downloaded and verified (sha256 + byte count against the index) BEFORE anything is written: a mid-download failure leaves the workspace untouched. Stores drivers/<name>@<version>.<ext> plus one manifest entry (kind from the index; NOT activating — a fresh fetch has no active version, so state version explicitly on its first push). An .aot entry's target field lands as the version's aot.<target> manifest record — the pairing claim a bare push to a matching board acts on; a .aot without a target stores honestly unpaired. Binary-safe — this is the storing path for .wasm/.aot artifacts (xuansi_ws_put's content field is a JSON string, fit for Lua text only). version omitted = the index's highest for the name.",
	}, ts.driverFetch)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_toolchain_status",
		Description: "One read-only view of the local wasm toolchain cache x the toolchain index: per piece (wasi_sdk, wamrc) whether toolchain-state.json records it AND its files still exist under cache_root, the installed generation vs the index's latest, and the board-fw pairing matrix — after the ABI renumbering the domains are per generation: toolchain-v3 (the latest, the aot lane's default) = the SURGERY wamrc (wan-cloud LLVM/WAMR forks, kind xuansi-surgery-wamrc) — wasm \">=0.5.0\" (its build lane emits renumbered-ABI-1 products: initial == max memory, the freeze the fw 0.5.0 loader enforces) and aot \">=0.3.0\" (the SURGERY container-classification face: fw 0.3.0+ classifies the split-literal-pool container and places it in PSRAM exec — a face the renumbering did not change); toolchain-v2 = the stock wamrc, HISTORICAL — everything it shipped is retired: its aot lane (fw_compat.aot \">=0.3.0 <0.4.0\": a stock .aot rode the internal-SRAM exec lane, which fw 0.4.0 removed — such an .aot loads ONLY on fw 0.3.x boards, and fw 0.4.0+ honestly refuses it at load, never silently swapping for the .wasm) and its wasm lane (\">=0.2.0 <0.5.0\": the abi=2-era products are refused by the fw 0.5.0 renumbering gate) — only its wasi-sdk pin (24.0, same as v3's) stays usable for user-compiled modules. The index is read from " + defaultToolchainIndexURL + " (index_url overrides; http(s) only, file:// refused); an unreachable index degrades to the daemon's embedded known-good snapshot with a note — a status answer never dies on the network, but an index that arrives and fails the version gate is a hard refusal (a newer index needs a newer daemon). Missing pieces carry their next step automatically: install with xuansi_toolchain_fetch (opt-in, sha-pinned, atomic). No lease, no daemon call.",
	}, ts.toolchainStatus)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name: "xuansi_toolchain_fetch",
		Description: "Install this host's wasm toolchain pieces (wasi_sdk, wamrc) from the toolchain index (" + defaultToolchainIndexURL + "; index_url overrides, http(s) only) into the local cache — the write half of the toolchain face, xuansi_toolchain_status's install step. " +
			"PLATFORM is chosen automatically from the host (linux-x64, macos-arm64, ...) — there is no platform input. " +
			"IDEMPOTENT: a piece whose state record already pins the index's sha AND whose files still exist is skipped untouched, so re-calling is the safe sync verb. " +
			"ATOMIC: every piece downloads into a random staging dir, its sha256 + byte count verified against the index pin as it streams, re-verified staged, then renamed into place and recorded in toolchain-state.json — any failure at any step (bad sha, HTTP error, mid-download cut) leaves the cache byte-for-byte untouched. " +
			"FIRST PULL IS BIG: wasi-sdk is ~120MB (linux) / ~495MB (win) compressed; timeout_sec bounds the whole fetch (default 600s, max 3600). " +
			"PAIRING: installing a generation is what makes xuansi_toolchain_status's fw-compat answer current — after the ABI renumbering the domains are per generation: toolchain-v3 (the latest, the default install) is the SURGERY wamrc — its .aot carries the split literal pool and fw 0.3.0+ classifies the SURGERY container into PSRAM exec (fw_compat.aot \">=0.3.0\"; its wasm lane \">=0.5.0\" — the renumbered-ABI-1 initial==max build shape the fw 0.5.0 loader freeze demands; this is the wamrc xuansi_wasm_build's aot=true lane uses); toolchain-v2 is the stock wamrc, HISTORICAL — its aot lane is retired (fw_compat.aot \">=0.3.0 <0.4.0\": a stock .aot loads only on fw 0.3.x; fw 0.4.0+ refuses it at load, the internal-SRAM exec lane is gone) and its wasm products died with the fw 0.5.0 renumbering gate (wasm \">=0.2.0 <0.5.0\"), though its wasi-sdk (24.0, same pin) stays usable for user-compiled modules. A generation this platform has no wamrc asset for installs wasi_sdk alone and says so in the note. " +
			"No lease, no daemon call.",
	}, ts.toolchainFetch)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name: "xuansi_wasm_build",
		Description: "Compile one C source to a .wasm module ON THIS HOST and store it into the daemon-side driver workspace (drivers/<name>@<version>.wasm + its manifest entry) — the build half of the wasm lane, push-ready: a bare xuansi_driver_push deploys what this stores (version omitted re-deploys the manifest's ACTIVE). The aot lane (aot=true, or the wamrc_path override) switches the artifact to .aot (see AOT LANE). No board, no lease. " +
			"INPUT: name [a-z0-9_-]+; source = the module's full C source (at most 1 MiB — over is a refusal naming the cap; #include \"xuansi_host.h\" resolves, the frozen host table every drivers-repo module compiles against); version [a-z0-9.]+, omitted = 0.0.1 (the first-build convention — the build face has no index whose highest to take, driver_fetch's omitted-version rule); initial_memory in bytes, omitted = the ABI freeze default 262144 (4 x 64 KiB pages), an explicit value must be a whole 65536-byte page multiple at most the frozen 1048576 (1 MiB) ceiling — and the build rides max == initial (the recarved ABI 1 freeze, the drivers lane's single shape), so every artifact this tool produces is fw 0.5.0-conformant by construction (the fw 0.5.0 loader refuses initial!=max shapes at load, naming the bytes). " +
			"FW IS AN EXPLICIT PRE-CHECK, NOT A GATE THE INTERP TRACK NEEDS: an omitted fw builds with no check; supply the target board's fw version only to refuse EARLY below the lane's loader floor — 0.2.0 on the .wasm lane (the first fw with a wasm loader), 0.3.0 on the aot lane, aot=true or wamrc_path (fw 0.3.0's SURGERY container-classification face). The pre-check is deliberately LOOSE next to the published toolchain-index domains (after the ABI renumbering: v3 wasm >=0.5.0, v3 aot >=0.3.0) — this gate exists to catch the no-loader 0.1.x line; the memory face needs no gate here since the flag-block freeze fix (the flag block builds max == initial, the exact freeze the fw 0.5.0 loader enforces), and the published module index's own 0.5.0 floor is that index's support policy for its artifacts. " +
			"TOOLCHAIN: the wasi-sdk comes from the cache xuansi_toolchain_fetch lands (a missing or broken toolchain refuses with the fetch guidance in the error itself); the frozen module-ABI flag block rides every build, so a built module is byte-comparable with the drivers repo's own; one compile is internally capped (120s — a wedged compiler cannot hold the tool hostage; the timeout refusal says so). " +
			"AOT LANE (two knobs): aot=true is the DEFAULT lane — the freshly-built .wasm compiles one step further with the toolchain cache's toolchain-v3 SURGERY wamrc (frozen recipe: --target=xtensa --cpu=esp32s3 --size-level=3; the cache must hold toolchain-v3 — a v2-or-empty cache refuses naming xuansi_toolchain_fetch) and lands as drivers/<name>@<version>.aot — the cache-paired build; its .aot carries the split literal pool and fw 0.3.0+ classifies the SURGERY container into PSRAM exec (the container-classification face the ABI renumbering did not change). wamrc_path is the DEVELOPER OVERRIDE of the lane's wamrc: same recipe and .aot landing, but bypassing the cache pairing evidence — a stock (toolchain-v2) wamrc there produces a v2 .aot that fw 0.4.0+ refuses to load (the internal-SRAM exec lane is retired; such an .aot loads only on fw 0.3.x boards) — and EITHER override (wamrc_path or wasi_sdk_path) marks the version's manifest entry dev:true (surfaced in xuansi_ws_list's version rows): visibly a dev artifact, not a cache-paired build; a built version makes no release-class claim, so the kind field stays honestly absent. wasi_sdk_path alone compiles with a local wasi-sdk tree (its bin/clang, never a PATH lookup). " +
			"Storing is NOT activating — the manifest's Active only moves on a verified push. The compilers' stdout/stderr ride the reply's warnings verbatim (clang's, plus wamrc's on the aot lane); a failed compile refuses carrying the stderr tail and nothing lands. When this host cannot provision the toolchain through the face at all, the module can still be built by hand — see the xuansi-drivers README's \"User-compiled modules (agent path)\" section (the refusals point there too).",
	}, ts.wasmBuild)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_boards_pin",
		Description: "Pin a board's TCP endpoint into the daemon's registry — the pin source: for boards this host's mDNS cannot see (cross-subnet VLANs, multicast-blocked APs), the pin IS the dialable route. Dial priority is usb > pin > mdns; a pinned entry is live by declaration (never stale while pinned) and survives discovery refreshes, and the pinned endpoint OVERRIDES the mdns-discovered address while pinned. The pin takes effect IMMEDIATELY: list_boards shows source \"pin\" right away, a still-undiscovered board appears as a pin-only entry, and the next lease/op dials the pinned endpoint — no board contact here. Runtime pins are in-memory daemon state (gone on daemon restart); the durable form is boards.conf's `name=mac6@ip:port` line, read at daemon start. No lease needed. Reply: {pinned, endpoint}.",
	}, ts.boardsPin)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_boards_unpin",
		Description: "Remove a board's pinned endpoint — the registry pin source's removal half. Idempotent-shaped: unpinning a board that was never pinned still answers {unpinned}. The board keeps every other live source (usb/mdns); a pin-only board degrades to stale last-known (entries are never hard-deleted — re-pin or let discovery find it). No lease, no board contact.",
	}, ts.boardsUnpin)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name: "xuansi_boards_alias",
		Description: "Name a board — set or rename its alias, persisted in the daemon's boards.conf. The alias is live at once (list_boards/board_status show it, and it works as a board selector immediately) and survives a daemon restart: boards.conf is the single source of truth, a restart just re-reads it (there is no in-memory-only alias). The daemon's edit is byte-precise: on the board's existing boards.conf line ONLY the name field changes — an `@ip:port` pin endpoint, `model=` or other key=value tokens, comments, blank lines and every other line stay exactly as written; `#` comments are supported both as full lines and inline — a field starting with `#` ends the meaningful part of the line and the rest is comment (a `model=` behind it is ignored); a board with no line gets a new `alias=mac6` line appended, and a missing file is created at the daemon's boards-file path (`xuansi serve --boards-file`; by default the user config dir's xuansi/boards.conf). Setting the alias a board already has is a no-op. REFUSED, with nothing written: an alias outside ^[a-z0-9][a-z0-9_-]{0,31}$ (1..32 chars: a lowercase letter or digit first, then lowercase letters, digits, \"_\", \"-\"); an alias another board already answers to — it must not equal another board's alias, nor be a prefix of any known mac6 or hostname, because selectors resolve by mac6 prefix / exact alias / hostname prefix and an alias IS a selector (the error names the board it collides with). Uniqueness is checked against the boards the daemon knows NOW: a board discovered later that collides surfaces as the usual selector-ambiguity error — rename then. The file is yours to hand-edit too, with two honest limits: the daemon reads boards.conf when it starts, so a hand edit takes effect at the next daemon start (this running daemon keeps the aliases it read, apart from what these two tools change); and a hand edit racing this write inside one read-modify-write window ends with the last writer winning, so re-read after doing both. No lease, no board contact. Reply: {aliased, alias} — the resolved mac6 and the alias as written. " +
			boardDesc + " — select by whatever already addresses the board: its mac6, or the alias you are replacing.",
	}, ts.boardsAlias)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name: "xuansi_boards_unalias",
		Description: "Remove a board's alias from the daemon's boards.conf — the inverse of xuansi_boards_alias: the removal is live at once and survives a daemon restart (boards.conf is the single source of truth). The daemon deletes ONLY a pure alias line (`alias=mac6` and nothing else — spacing tolerated). When the board's line carries anything more — an `@ip:port` pin endpoint, a `model=` or other key=value token — the call is REFUSED with the line quoted and the boards.conf path named, and nothing is written. That refusal protects the payload: a boards.conf line needs its name, and a line without one (or no line at all) parses to NOTHING — its endpoint and its model are lost at the next start, with only a warning in the log. The safe edit is to rename the name to the board's own mac6: it keeps the endpoint and the model and leaves the board answering to its mac6 exactly as an unaliased board does. One call does it from here — xuansi_boards_alias{board, alias: <its mac6>} (e.g. alias \"1a2b3c\" for board 1a2b3c) — or do it by hand in that file. That edit is the end of it: a line already named by the board's own mac6 (the recipe done, from here or by hand) carries no alias left to clear, and unalias then answers success and writes nothing — the line keeps the mac6 as its name, so list_boards goes on showing the mac6 in the alias column (the board answers to its mac6 either way, as an unaliased board does). A line carrying an inline comment is not deleted either: `#` comments are supported both as full lines and inline (a field starting with `#` ends the meaningful part of the line) and stay exactly as written — rename the name to clear the alias off such a line. A board named on more than one boards.conf line is refused the same way (rename the name on each of those lines by hand). A board that was never aliased still answers success (idempotent-shaped). The daemon reads boards.conf when it starts: a hand edit takes effect at the next daemon start, not in the running one. No lease, no board contact. Reply: {unaliased} — the resolved mac6. " +
			boardDesc + " — the alias itself works as the selector.",
	}, ts.boardsUnalias)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "xuansi_job_wait",
		Description: "Wait for ONE background job's completion — the daemon-side long-poll primitive: instead of polling the events face, this parks on the daemon's own event tap and returns the moment the job's event arrives. Input: the job's tag (the caller-chosen id you passed to xuansi_submit) and timeout_ms (1..55000). Reply: {done, elapsed_ms} plus value when the job finished ok and returned one, or error {class, msg, hint} when it DIED — class/msg are the board's own (a budget refusal names the exceeded budget and the fix: a per-call budget_ms 1..30000 on the next submit, or op budget.set for the session) and hint is the cleanup ritual (unload loaded wasm instances with eval bench.wasm.unload(name) FIRST, then release claimed pins with xuansi_session_reset — session_reset releases claims but does NOT unload instances). A timeout answers {done:false, elapsed_ms} — a RESULT, never an error: loop with fresh calls for longer waits. The daemon tracks jobs by tag from THEIR SUBMIT through this daemon (job events are direct-delivered to the submitting connection) — a tag it never saw is an api error, and a job submitted on another connection is invisible here, honestly. Read-only, no lease, never dials the board; a job that already finished answers immediately from the ledger.",
	}, ts.jobWait)

	ts.registerAbiReference(srv)
	ts.registerLuaLint(srv)
	ts.registerModuleDoc(srv)

	ts.registerCapture(srv)

	// The stream subscription drain + the boot receipt history view.
	ts.registerStream(srv)

	// The blocking listen capture + the object reads.
	ts.registerLA(srv)

	ts.registerLAEdges(srv)

	// The bus decode + the samples capture mode.
	ts.registerLASample(srv)

	// The LA second analysis batch (2026-11-17) — search/
	// activity/bits/adjacent/glitch/eye/align/export.
	ts.registerLAWave2(srv)

	// The OTA fleet push + the live state read.
	ts.registerOTA(srv)
	ts.registerFW(srv)

	// v0.8.1: the daemon identity seat (the version-handoff pair's
	// read half).
	ts.registerDaemon(srv)

	// the per-board log history seat (read-only, offline-capable).
	ts.registerBoardLogs(srv)
}

// ---------------------------------------------------------------------------
// handlers

func (ts *toolset) listBoards(ctx context.Context, _ *mcpsdk.CallToolRequest, _ listBoardsIn) (*mcpsdk.CallToolResult, listBoardsOut, error) {
	res, err := ts.call(ctx, server.Request{Type: "list_boards"})
	if err != nil {
		return nil, listBoardsOut{}, err
	}
	raw, _ := res["boards"].([]any)
	out := listBoardsOut{Boards: make([]boardInfo, 0, len(raw)), MdnsError: str(res, "mdns_error")}
	for _, b := range raw {
		m, ok := b.(map[string]any)
		if !ok {
			continue // a non-object entry is daemon drift; keep the rest
		}
		age := int64(-1) // absent key = daemon drift; report never-crossed
		if v, ok := m["last_seen_age_ms"].(float64); ok {
			age = int64(v)
		}
		// lease column: the daemon's per-row summary passes through
		// typed — grace_deadline only when the daemon sent it (live
		// lease), nil (→ JSON null) when the board is free.
		var lv *leaseSummary
		if lm, ok := m["lease"].(map[string]any); ok {
			lv = &leaseSummary{
				Holder:  str(lm, "holder"),
				Session: num(lm, "session"),
				Since:   str(lm, "since"),
			}
			if _, ok := lm["grace_deadline"]; ok {
				lv.GraceDeadline = str(lm, "grace_deadline")
			}
		}
		out.Boards = append(out.Boards, boardInfo{
			MAC6:           str(m, "mac6"),
			Alias:          str(m, "alias"),
			Sources:        strSlice(m["sources"]),
			Host:           str(m, "host"),
			Port:           num(m, "port"),
			USBPath:        str(m, "usb_path"),
			Fw:             str(m, "fw"),
			FwVersion:      str(m, "fw_version"),
			BootEpoch:      int64(num(m, "boot_epoch")),
			ResetReason:    str(m, "reset_reason"),
			LastSeen:       str(m, "last_seen"),
			Chip:           str(m, "chip"),
			ProtocolVer:    int64(num(m, "protocol_ver")),
			OtaSlot:        str(m, "ota_slot"),
			OtaImgState:    str(m, "ota_img_state"),
			OtaSha:         str(m, "ota_sha"),
			Model:          str(m, "model"),
			ModelSource:    modelSource(m),
			ModelID:        modelIDOf(m),
			MfgDate:        mfgDateOf(m),
			Transport:      str(m, "transport"),
			LastSeenAgeMS:  age,
			Stale:          bol(m, "stale"),
			ProvisionState: str(m, "provision_state"),
			Sec:            str(m, "sec"),
			Psk:            str(m, "psk"),
			Lease:          lv,
			// the maintenance-window column (present exactly while
			// the board sits inside a window — the fleet window
			// covers every row)
			SeatWindow: seatWindowOf(m["seat_window"]),
		})
	}
	// the version-match face's lazy leg (only when this build pinned a
	// version; zero extra RPCs otherwise, and one per client
	// generation after that)
	out.DaemonVersionWarning = ts.daemonVersionWarning(ctx)
	return nil, out, nil
}

func (ts *toolset) boardStatus(ctx context.Context, _ *mcpsdk.CallToolRequest, in boardIn) (*mcpsdk.CallToolResult, boardStatusOut, error) {
	res, err := ts.call(ctx, server.Request{Type: "board_status", Board: in.Board})
	if err != nil {
		return nil, boardStatusOut{}, err
	}
	out := boardStatusOut{
		Board:        obj(res["board"]),
		Connected:    bol(res, "connected"),
		Scripts:      arr(res["scripts"]),
		ScriptsError: str(res, "scripts_error"),
	}
	if lm, ok := res["lease"].(map[string]any); ok {
		out.Lease = &leaseSummary{
			Holder:        str(lm, "holder"),
			Session:       num(lm, "session"),
			Since:         str(lm, "since"),
			GraceDeadline: str(lm, "grace_deadline"),
		}
	}
	// the maintenance-window column (present exactly while the board
	// sits inside a window — its own, or the fleet window)
	out.SeatWindow = seatWindowOf(res["seat_window"])
	return nil, out, nil
}

func (ts *toolset) lease(ctx context.Context, _ *mcpsdk.CallToolRequest, in leaseIn) (*mcpsdk.CallToolResult, leaseResultOut, error) {
	res, err := ts.callHeld(ctx, server.Request{Type: "lease", Board: in.Board, Holder: in.Holder, Transport: in.Transport})
	if err != nil {
		return nil, leaseResultOut{}, err
	}
	out := leaseResultOut{
		Board:         str(res, "board"),
		Holder:        str(res, "holder"),
		Session:       num(res, "session"),
		Transport:     str(res, "transport"),
		Rebooted:      bol(res, "rebooted"),
		TransportNote: str(res, "transport_note"),
	}
	ts.armLogScript(ctx, in.Board)
	return nil, out, nil
}

// armLogScript auto-arms the v7
// `log` and `script` event sources whenever this face takes a lease on
// a protocol_ver≥7 board — the design rule "the daemon auto-arms both
// sources when it holds the lease".
// The mechanism is the seat's own existing arming path, the
// watch_events{source} crossing (the daemon subscribes the source
// board-side via events.subscribe, host-integration-proven on real
// boards): idempotent board-side, so EVERY lease re-arms — the frozen
// arming-follows-connection semantic means a controller change (yield,
// redial, endpoint drift) loses the board-side arming, and the next
// lease restores it without any state of our own.
//
// Deliberately NO disarm on release: no daemon request can unsubscribe
// a source (proto.go's frozen policy — "subscriptions die with the
// connection only"; capture_stop's mirror deliberately does not
// unsubscribe either, so another watcher of the same source never
// loses its feed), so log/script events keep flowing into the ring
// after release — the ring semantics (missed events are recoverable
// from events_recent) are
// unchanged. A refusal (a not-yet-sighted board, a v6 board that
// cannot know the sources) is one log line, never a lease failure: the
// lease itself is not this face's to unwind.
func (ts *toolset) armLogScript(ctx context.Context, boardSel string) {
	es := ts.ev
	if es == nil {
		return // static-only face: no board list, no era gate, no arming
	}
	mac6, err := es.resolve(boardSel)
	if err != nil {
		return // unknown board (or the refresh never listed it): the daemon answers the lease authoritatively; arming is opportunistic
	}
	if !es.protocolVerAtLeast(mac6, 7) {
		return // pre-v7 board, or never sighted: conservative no-crossing
	}
	for _, src := range []string{"log", "script"} {
		if _, werr := ts.call(ctx, server.Request{Type: "watch_events", Board: mac6, Source: src}); werr != nil {
			ts.logline("mcp: board %s: auto-arm of the %q event source under the lease refused (%v) — log/script events will not flow until a later lease re-arms successfully", mac6, src, werr)
		}
	}
}

func (ts *toolset) release(ctx context.Context, _ *mcpsdk.CallToolRequest, in releaseIn) (*mcpsdk.CallToolResult, releaseOut, error) {
	res, err := ts.callHeld(ctx, server.Request{Type: "release", Board: in.Board, Holder: in.Holder})
	if err != nil {
		return nil, releaseOut{}, err
	}
	return nil, releaseOut{Board: str(res, "board"), Holder: str(res, "holder")}, nil
}

// boardsPin / boardsUnpin cross the pin face holder-less (daemon
// routing config, not a lease op — like list_boards/board_status).
func (ts *toolset) boardsPin(ctx context.Context, _ *mcpsdk.CallToolRequest, in boardsPinIn) (*mcpsdk.CallToolResult, boardsPinOut, error) {
	res, err := ts.call(ctx, server.Request{Type: "boards_pin", Mac6: in.Mac6, IP: in.IP, Port: in.Port})
	if err != nil {
		return nil, boardsPinOut{}, err
	}
	return nil, boardsPinOut{Pinned: str(res, "pinned"), Endpoint: str(res, "endpoint")}, nil
}

func (ts *toolset) boardsUnpin(ctx context.Context, _ *mcpsdk.CallToolRequest, in boardsUnpinIn) (*mcpsdk.CallToolResult, boardsUnpinOut, error) {
	res, err := ts.call(ctx, server.Request{Type: "boards_unpin", Mac6: in.Mac6})
	if err != nil {
		return nil, boardsUnpinOut{}, err
	}
	return nil, boardsUnpinOut{Unpinned: str(res, "unpinned")}, nil
}

// boardsAlias / boardsUnalias cross the alias write face holder-less
// (daemon configuration, not a lease op — like the pin pair). board is
// the ordinary selector and the daemon resolves it, so a board can be
// renamed, or unaliased, through the alias it already has; the
// daemon's refusals cross as the tool's error text verbatim — coach
// and boards.conf path included, never re-worded here.
func (ts *toolset) boardsAlias(ctx context.Context, _ *mcpsdk.CallToolRequest, in boardsAliasIn) (*mcpsdk.CallToolResult, boardsAliasOut, error) {
	res, err := ts.call(ctx, server.Request{Type: "boards_alias", Board: in.Board, Alias: in.Alias})
	if err != nil {
		return nil, boardsAliasOut{}, err
	}
	return nil, boardsAliasOut{Aliased: str(res, "aliased"), Alias: str(res, "alias")}, nil
}

func (ts *toolset) boardsUnalias(ctx context.Context, _ *mcpsdk.CallToolRequest, in boardsUnaliasIn) (*mcpsdk.CallToolResult, boardsUnaliasOut, error) {
	res, err := ts.call(ctx, server.Request{Type: "boards_unalias", Board: in.Board})
	if err != nil {
		return nil, boardsUnaliasOut{}, err
	}
	return nil, boardsUnaliasOut{Unaliased: str(res, "unaliased")}, nil
}

// jobWait parks on the daemon's event tap for one job's completion
// (the long-poll primitive). Holder-less and lease-free by design: the wait reads daemon
// state only (the ledger the daemon fills at its own submit chokepoint
// and drains off its tap) — it never dials the board and never needs
// the lease. timeout_ms is gated client-side (1..55000, the same
// domain the daemon re-gates) so an out-of-domain wait is a zero-
// contact refusal, and the wait always answers inside the daemon's
// 60s per-request ceiling.
func (ts *toolset) jobWait(ctx context.Context, _ *mcpsdk.CallToolRequest, in jobWaitIn) (*mcpsdk.CallToolResult, jobWaitOut, error) {
	if in.TimeoutMS < 1 || in.TimeoutMS > 55000 {
		return nil, jobWaitOut{}, &server.RPCError{
			Class: "api",
			Msg:   fmt.Sprintf("job_wait: timeout_ms %d out of domain 1..55000 (the wait must answer inside the daemon's 60s per-request ceiling), refused client-side", in.TimeoutMS),
		}
	}
	res, err := ts.call(ctx, server.Request{Type: "job_wait", Board: in.Board, Tag: in.Job, TimeoutMS: int64(in.TimeoutMS)})
	if err != nil {
		return nil, jobWaitOut{}, err
	}
	out := jobWaitOut{Done: bol(res, "done"), ElapsedMS: int64(num(res, "elapsed_ms"))}
	if v, ok := res["value"]; ok {
		out.Value = v // any: the job's bridged value crosses as-is
	}
	if em, ok := res["error"].(map[string]any); ok {
		out.Error = &jobWaitError{Class: str(em, "class"), Msg: str(em, "msg"), Hint: str(em, "hint")}
	}
	return nil, out, nil
}

func (ts *toolset) runLua(ctx context.Context, _ *mcpsdk.CallToolRequest, in runLuaIn) (*mcpsdk.CallToolResult, runLuaOut, error) {
	if err := budgetDomain(in.BudgetMs); err != nil {
		return nil, runLuaOut{}, err
	}
	res, err := ts.callHeld(ctx, server.Request{Type: "eval", Board: in.Board, Holder: in.Holder, Code: in.Code, Args: in.Args, BudgetMs: int64(in.BudgetMs)})
	if err != nil {
		return nil, runLuaOut{}, err
	}
	out := runLuaOut{Out: str(res, "out")}
	if v, ok := res["value"]; ok {
		out.Value = v // any: the bridged value crosses as-is
	}
	out.Frames = decodeFrames(res)
	out.FramesDropped = num(res, "frames_dropped")
	return nil, out, nil
}

func (ts *toolset) submit(ctx context.Context, _ *mcpsdk.CallToolRequest, in submitIn) (*mcpsdk.CallToolResult, submitOut, error) {
	if err := budgetDomain(in.BudgetMs); err != nil {
		return nil, submitOut{}, err
	}
	res, err := ts.callHeld(ctx, server.Request{Type: "submit", Board: in.Board, Holder: in.Holder, Code: in.Code, Tag: in.Tag, Args: in.Args, BudgetMs: int64(in.BudgetMs)})
	if err != nil {
		return nil, submitOut{}, err
	}
	return nil, submitOut{Tag: str(res, "tag"), Queued: bol(res, "queued")}, nil
}

// budgetDomain validates the per-call budget on this face (a review
// decision): 0 rides omitted (the session budget,
// wire key absent); anything else must be 1..30000 — the board's own
// wire domain. Out-of-domain values are refused HERE with zero
// daemon contact, so no wrap-corner value ever reaches the wire.
func budgetDomain(ms int) error {
	if ms != 0 && (ms < 1 || ms > 30000) {
		return &server.RPCError{
			Class: "api",
			Msg:   fmt.Sprintf("budget_ms %d out of domain 1..30000 (omit it to ride the session budget), refused client-side", ms),
		}
	}
	return nil
}

// decodeFrames pulls the eval reply's frames array (the daemon's stream-frame
// shape) into the typed out; nil when the key is absent (no frames
// crossed — the common case keeps the reply shape unchanged).
func decodeFrames(res map[string]any) []frameOut {
	arr := arr(res["frames"])
	if len(arr) == 0 {
		return nil
	}
	out := make([]frameOut, 0, len(arr))
	for _, f := range arr {
		fm, ok := f.(map[string]any)
		if !ok {
			continue // a non-object entry is daemon drift; keep the rest
		}
		out = append(out, frameOut{Ch: num(fm, "ch"), Name: str(fm, "name"), DataB64: str(fm, "data_b64")})
	}
	return out
}

func (ts *toolset) scriptStart(ctx context.Context, _ *mcpsdk.CallToolRequest, in scriptStartIn) (*mcpsdk.CallToolResult, boardAckOut, error) {
	res, err := ts.callHeld(ctx, server.Request{Type: "script_start", Board: in.Board, Holder: in.Holder, Name: in.Name, Code: in.Code})
	if err != nil {
		return nil, boardAckOut{}, err
	}
	return nil, boardAckOut(res), nil
}

func (ts *toolset) scriptStop(ctx context.Context, _ *mcpsdk.CallToolRequest, in scriptStopIn) (*mcpsdk.CallToolResult, boardAckOut, error) {
	res, err := ts.callHeld(ctx, server.Request{Type: "script_stop", Board: in.Board, Holder: in.Holder, Name: in.Name})
	if err != nil {
		return nil, boardAckOut{}, err
	}
	return nil, boardAckOut(res), nil
}

func (ts *toolset) fsWrite(ctx context.Context, _ *mcpsdk.CallToolRequest, in fsWriteIn) (*mcpsdk.CallToolResult, boardAckOut, error) {
	data, derr := base64.StdEncoding.DecodeString(in.DataB64)
	if derr != nil {
		return nil, boardAckOut{}, errFsNotBase64(in.Path, derr)
	}
	// No client-side size cap: >64KB payloads ride the daemon's
	// chunked transport (64KB chunks); the bound is the
	// internal wire's 1 MiB frame.
	res, err := ts.callHeld(ctx, server.Request{Type: "fs_write", Board: in.Board, Holder: in.Holder, Path: in.Path, Data: data})
	if err != nil {
		return nil, boardAckOut{}, err
	}
	return nil, boardAckOut(res), nil
}

func (ts *toolset) fsRead(ctx context.Context, _ *mcpsdk.CallToolRequest, in fsReadIn) (*mcpsdk.CallToolResult, fsReadOut, error) {
	res, err := ts.call(ctx, server.Request{Type: "fs_read", Board: in.Board, Path: in.Path})
	if err != nil {
		return nil, fsReadOut{}, err
	}
	return nil, fsReadOut{DataB64: str(res, "data")}, nil
}

// fsPathNamesOneFile is the client-side mirror of the fw's fs gate
// (the frozen filesystem contract): only a NAMED FILE directly under /lua/ or /drv/ — a
// non-empty basename with no separator (no subdirectories, no
// trailing "/", no "//"), and neither "." nor ".." (no cwd/parent
// reference, no traversal). The empty path, the bare /lua and /drv
// roots, and every other prefix fail. fs_write never needed this
// client-side (the fw refuses a bad write itself); fs_rm is the
// destructive face, so the gate rides one hop earlier.
func fsPathNamesOneFile(p string) bool {
	for _, root := range []string{"/lua/", "/drv/"} {
		if strings.HasPrefix(p, root) {
			name := p[len(root):]
			return name != "" && !strings.Contains(name, "/") && name != "." && name != ".."
		}
	}
	return false
}

// fsRm removes one board file through the fs_rm request — the fs
// face's destructive half. Whitelisted client-side (see
// fsPathNamesOneFile); the daemon re-gates the lease, the board is the
// authority for what exists, and its error class/msg cross verbatim.
func (ts *toolset) fsRm(ctx context.Context, _ *mcpsdk.CallToolRequest, in fsRmIn) (*mcpsdk.CallToolResult, boardAckOut, error) {
	if !fsPathNamesOneFile(in.Path) {
		return nil, boardAckOut{}, errFsPath(in.Path)
	}
	res, err := ts.callHeld(ctx, server.Request{Type: "fs_rm", Board: in.Board, Holder: in.Holder, Path: in.Path})
	if err != nil {
		return nil, boardAckOut{}, err
	}
	return nil, boardAckOut(res), nil
}

// sessionReset crosses the ns-0 release as the session_reset request —
// the eval-face's destructive half for pin claims (the proper fix for
// the early detour). No client-side gate beyond the holder: the
// session number's meaning is the board's, the daemon re-gates the
// lease, and the board's {stopped:n} / error cross verbatim.
func (ts *toolset) sessionReset(ctx context.Context, _ *mcpsdk.CallToolRequest, in sessionResetIn) (*mcpsdk.CallToolResult, boardAckOut, error) {
	res, err := ts.callHeld(ctx, server.Request{Type: "session_reset", Board: in.Board, Session: in.Session, Holder: in.Holder})
	if err != nil {
		return nil, boardAckOut{}, err
	}
	return nil, boardAckOut(res), nil
}

func (ts *toolset) boardOp(ctx context.Context, _ *mcpsdk.CallToolRequest, in boardOpIn) (*mcpsdk.CallToolResult, opResultOut, error) {
	// 2026-11-16: the sec.* PSK family is the
	// daemon's alone — the AGENT channel refuses it here, client-side,
	// before any daemon crossing (the internal ops face keeps the pair
	// for the provisioner/HIL; the listings quote AgentOps, never the
	// full table).
	if strings.HasPrefix(in.Op, "sec.") {
		return nil, opResultOut{}, fmt.Errorf("op %q is the daemon-owned PSK family — not reachable through the agent channel (the device PSK's lifecycle is the daemon's: generated, held, and pushed by the zero-ritual provisioner; nothing for an agent or a user to enter)", in.Op)
	}
	var args any
	if in.Args != nil {
		args = in.Args
	}
	res, err := ts.callHeld(ctx, server.Request{Type: "op", Board: in.Board, Holder: in.Holder, Op: in.Op, Args: args})
	if err != nil {
		return nil, opResultOut{}, err
	}
	return nil, opResultOut(res), nil
}

// ---------------------------------------------------------------------------
// tolerant result-map pulls (daemon replies are JSON-decoded maps)

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func bol(m map[string]any, k string) bool {
	b, _ := m[k].(bool)
	return b
}

// modelSource reads a board row's model_source. The column is always
// present at this seat (the transport precedent): a daemon that sends
// no key — one predating the column — reads as the honest "unknown".
func modelSource(m map[string]any) string {
	if s := str(m, "model_source"); s != "" {
		return s
	}
	return discover.ModelSourceUnknown
}

// modelIDOf reads a board row's raw eFuse model id: nil when the row
// carries none (the daemon sends it only when the sighting held the
// record). A pointer, so a present 0 stays visible — omitempty on a
// value would drop it.
func modelIDOf(m map[string]any) *uint32 {
	var f float64
	switch x := m["model_id"].(type) {
	case float64:
		f = x
	case int64:
		f = float64(x)
	case int:
		f = float64(x)
	default:
		return nil
	}
	if f != math.Trunc(f) || f < 0 || f > math.MaxUint32 {
		return nil
	}
	id := uint32(f)
	return &id
}

// mfgDateOf reads a board row's manufacturing date: present exactly
// when its model id is (the record is a pair).
func mfgDateOf(m map[string]any) *string {
	if modelIDOf(m) == nil {
		return nil
	}
	d := str(m, "mfg_date")
	return &d
}

func num(m map[string]any, k string) int {
	f, _ := m[k].(float64)
	return int(f)
}

// i64 reads one signed field across the JSON float64 shape (t0_ns and
// dt_ns are signed on the wire).
func i64(m map[string]any, k string) int64 {
	f, _ := m[k].(float64)
	return int64(f)
}

// f64 reads one float field verbatim (freq/duty/est_baud — the real
// fractions, never int-truncated).
func f64(m map[string]any, k string) float64 {
	f, _ := m[k].(float64)
	return f
}

func strSlice(v any) []string {
	a, _ := v.([]any)
	out := make([]string, 0, len(a))
	for _, x := range a {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func arr(v any) []any {
	a, _ := v.([]any)
	return a
}

// ---------------------------------------------------------------------------
// xuansi_driver_fetch — the fetch leg (module index → the
// daemon-side driver workspace)

// defaultIndexURL is the public driver-module index entry: the drivers repo's release face — every release carries a
// regenerated index.json, and this stable permalink always answers
// from the most recent one. Entries carry ABSOLUTE asset urls (the
// release CDN leg); the tree keeps the authoring copy only.
const defaultIndexURL = "https://github.com/wan-cloud/xuansi-drivers/releases/latest/download/index.json"

// fetchShaRe is the artifact-pin shape: 64 hex chars. A v2 entry
// without a usable sha256 pin is refused BEFORE any download (the
// hostile-index gate family — unpinned bytes never fetch).
var fetchShaRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// fetch bounds: the index itself is capped (a runaway URL must not
// buffer unbounded), each artifact is capped at 4 MiB (well past any
// plausible module — and anything above the daemon's 1 MiB wire-frame
// cap could not cross to a board anyway), and the whole fetch at
// 8 MiB so a many-file index cannot balloon the staging buffer.
const (
	fetchIndexMax = 1 << 20 // 1 MiB
	fetchFileMax  = 4 << 20 // per artifact
	fetchTotalMax = 8 << 20 // whole fetch
)

// fetchHTTP retired with the fetch-core delegation:
// internal/fetch owns the client now — bounded retry, stall watchdog,
// and (for the small-document legs) the persistent ETag cache under
// StateDir()/http-cache.

type driverFetchIn struct {
	Name     string `json:"name" jsonschema:"module name from the index, lowercase [a-z0-9_-]+ (e.g. \"hello\", \"ledwatch\")"`
	Version  string `json:"version,omitempty" jsonschema:"omit to fetch the index's HIGHEST version of the name; an explicit value picks exactly it"`
	IndexURL string `json:"index_url,omitempty" jsonschema:"the index.json URL; omit for the default https://github.com/wan-cloud/xuansi-drivers/releases/latest/download/index.json"`
}

// fetchFileOut is one landed artifact's record.
type fetchFileOut struct {
	Path   string `json:"path" jsonschema:"workspace-relative path of the stored artifact (drivers/<name>@<version>.<ext>)"`
	Sha256 string `json:"sha256" jsonschema:"sha256, verified against the index before anything was written"`
	Bytes  int    `json:"bytes" jsonschema:"byte count, verified against the index before anything was written"`
}

type driverFetchOut struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Kind crosses VERBATIM
	// from the index entry's `kind` field — the post-restructure
	// release-class vocabulary (production/test-canary) — and is
	// ABSENT when the index carried no kind (omitempty: the
	// passthrough tolerates absence, never inventing a value). The
	// seat's kind axis is this one vocabulary everywhere; the
	// per-version release the meta carries rides the manifest.
	Kind  string         `json:"kind,omitempty" jsonschema:"the index entry's kind field, verbatim — the RELEASE CLASS (production / test-canary) post-restructure; persisted to the workspace manifest; absent when the index carried none"`
	Files []fetchFileOut `json:"files" jsonschema:"one entry per landed artifact, in index order"`
	Bytes int            `json:"bytes" jsonschema:"total stored bytes across files"`
}

// fetchIndex / fetchModule / fetchFileRef mirror the drivers index
// schema v2 (the clean cut): one entry per module
// version; files are ABSOLUTE release-asset urls with sha256 + byte
// count (the path leg is retired — no old daemon carries it); the
// entry itself carries the version's doc pins (schema-carried forward
// fields — no current face downloads doc.md) and the optional
// absolute meta_url module_doc's GitHub fallback reads.
type fetchIndex struct {
	IndexVer int           `json:"index_ver"`
	Modules  []fetchModule `json:"modules"`
}

type fetchModule struct {
	Name    string         `json:"name"`
	Kind    string         `json:"kind"`
	Version string         `json:"version"`
	Files   []fetchFileRef `json:"files"`
	// DocURL/DocSha256/DocBytes are the version's doc.md release-asset
	// pins — carried in the schema for the faces that will serve the
	// raw doc; no current face downloads or verifies them (module_doc
	// serves the META, not the markdown).
	DocURL    string `json:"doc_url,omitempty"`
	DocSha256 string `json:"doc_sha256,omitempty"`
	DocBytes  int64  `json:"doc_bytes,omitempty"`
	// MetaURL is the version's meta.json asset (the doc.md extractor's
	// output) — presence-tolerant exactly as the path-era meta was.
	MetaURL string `json:"meta_url,omitempty"`
}

type fetchFileRef struct {
	URL    string `json:"url"`
	Sha256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	// Target (the index's aot face): the aot target a
	// .aot entry was compiled for (e.g. esp32s3). The .wasm deliverable
	// carries none (arch-neutral); a .aot without a target stores
	// honestly UNPAIRED (no manifest aot record, no push pairing).
	Target string `json:"target,omitempty"`
}

// stagedFile is one fully-verified artifact awaiting the commit phase.
type stagedFile struct {
	ext    string
	body   []byte
	sha    string
	target string // the .aot's index target ("" = none declared)
}

// moduleMetaDoc is the per-version meta.json the drivers index
// artifacts carry (modules/<name>/<ver>/<name>.meta.json — the doc.md
// extractor's output plus the release/footprint pipeline fields). The
// fetch reads it for the seat's documentation and admission faces
// (xuansi_module_doc, driver_push's preflight); the fields this face
// does not serve stay untyped and ignored (additive forward shape).
type moduleMetaDoc struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Release string `json:"release"` // the release class (production/test-canary)
	Doc     *struct {
		Ops []struct {
			Name      string `json:"name"`
			Args      string `json:"args"`
			Result    string `json:"result"`
			Semantics string `json:"semantics"`
		} `json:"ops"`
		Measured map[string]any `json:"measured"`
	} `json:"doc"`
	Footprint *struct {
		Wasm *struct {
			Initial int64 `json:"initial_bytes"`
			Max     int64 `json:"max_bytes"`
		} `json:"wasm"`
		Aot map[string]struct {
			Initial int64 `json:"initial_bytes"`
			Text    int64 `json:"text_bytes"`
			Pool    int64 `json:"pool_bytes"`
		} `json:"aot"`
	} `json:"footprint"`
}

// fetchModuleMetaURL pulls the version's meta.json by its absolute
// meta_url, best-effort by PRESENCE (a 404 or any transport failure
// from a pre-restructure index is the honest no-meta shape — the
// version stores without doc/footprint/release), hard by INTEGRITY (a
// body that arrives but is not valid JSON refuses the fetch: the
// drivers CI locks meta↔index↔artifacts three-way, so a present-but-
// garbage meta is drift, not shape evolution; extra unknown keys stay
// ignored).
func fetchModuleMetaURL(ctx context.Context, name, ver, metaURL string) (*moduleMetaDoc, error) {
	if metaURL == "" {
		return nil, nil
	}
	body, derr := fetchGet(ctx, metaURL, fetchIndexMax)
	if derr != nil {
		return nil, nil // absent/unreachable: tolerated, no meta recorded
	}
	var m moduleMetaDoc
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, errWs("xuansi_driver_fetch %s@%s: %s: not valid JSON: %v — the index serves a malformed meta (the drivers CI locks meta↔index; this is drift), refusing the fetch", name, ver, metaURL, err)
	}
	return &m, nil
}

// fetchGet GETs url with the fetch core (bounded retry, stall
// watchdog, and the persistent ETag cache under StateDir()/http-cache —
// this is the small-document leg: index/meta/doc bodies), refusing
// bodies above max (the index cap; for artifacts, declared bytes + 1 —
// a longer body is a size mismatch, not a buffer).
func fetchGet(ctx context.Context, url string, max int64) ([]byte, error) {
	opt := xfetch.Options{}
	if dir := paths.StateDir(); dir != "" {
		opt.CacheDir = filepath.Join(dir, "http-cache")
	}
	return xfetch.Get(ctx, url, max, opt)
}

// fetchRefPathOK retired with the index_ver 2 clean cut: entries
// pin absolute http(s) urls now — the scheme gate replaces the
// repo-relative path gate.

// cmpVer orders dotted version strings: segments compare numerically
// when both parse ("1.10.0" > "1.2.0"), lexically otherwise
// ("1.0.0-rc" style); a missing segment reads as 0 ("1.0" == "1.0.0").
func cmpVer(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		av, bv := "0", "0"
		if i < len(as) {
			av = as[i]
		}
		if i < len(bs) {
			bv = bs[i]
		}
		an, aerr := strconv.Atoi(av)
		bn, berr := strconv.Atoi(bv)
		switch {
		case aerr == nil && berr == nil:
			if an != bn {
				if an < bn {
					return -1
				}
				return 1
			}
		default:
			if av != bv {
				if av < bv {
					return -1
				}
				return 1
			}
		}
	}
	return 0
}

// driverFetch pulls one module version from a public index into the
// workspace (the fetch half of the module pipeline: fetch stores,
// the EXISTING xuansi_driver_push deploys). Download-atomicity (Review
// Focus #5): EVERY file is downloaded and verified (sha256 + byte
// count against the index) in memory BEFORE the first durable write —
// a mid-download failure leaves zero manifest entries and no half
// state in the workspace. The commit then writes each artifact
// atomically (writeDurableFile) and records ONE manifest entry (Kind
// from the index; storing is NOT activating, like ws_put — a push
// activates). Binary-safe by construction: this is the storing path
// for .wasm/.aot artifacts (ws_put's content is a JSON string, fit
// for Lua text only). Never crosses to the daemon.
func (ts *toolset) driverFetch(ctx context.Context, _ *mcpsdk.CallToolRequest, in driverFetchIn) (*mcpsdk.CallToolResult, driverFetchOut, error) {
	if !wsNameRe.MatchString(in.Name) {
		return nil, driverFetchOut{}, errWs("xuansi_driver_fetch: name must match [a-z0-9_-]+, got %q", in.Name)
	}
	if in.Version != "" && !wsVerRe.MatchString(in.Version) {
		return nil, driverFetchOut{}, errWs("xuansi_driver_fetch: version must match [a-z0-9.]+, got %q", in.Version)
	}
	raw := in.IndexURL
	if raw == "" {
		raw = defaultIndexURL
	}
	iu, uerr := url.Parse(raw)
	if uerr != nil || (iu.Scheme != "http" && iu.Scheme != "https") || iu.Host == "" {
		return nil, driverFetchOut{}, errWs("xuansi_driver_fetch: index_url must be an http(s) URL, got %q", raw)
	}

	// 1) the index
	body, gerr := fetchGet(ctx, iu.String(), fetchIndexMax)
	if gerr != nil {
		return nil, driverFetchOut{}, errWs("xuansi_driver_fetch: index %s: %v", raw, gerr)
	}
	var idx fetchIndex
	if err := json.Unmarshal(body, &idx); err != nil {
		return nil, driverFetchOut{}, errWs("xuansi_driver_fetch: index %s: not valid JSON: %v", raw, err)
	}
	if idx.IndexVer != 2 {
		return nil, driverFetchOut{}, errWs("xuansi_driver_fetch: index %s: index_ver %d unsupported (this daemon speaks 2 — a newer or older index needs a different daemon)", raw, idx.IndexVer)
	}

	// 2) module + version selection (omitted version = the index's
	// HIGHEST for the name)
	var vers []string
	var chosen *fetchModule
	for i := range idx.Modules {
		m := &idx.Modules[i]
		if m.Name != in.Name {
			continue
		}
		vers = append(vers, m.Version)
		switch {
		case in.Version != "":
			if m.Version == in.Version {
				chosen = m
			}
		case chosen == nil || cmpVer(m.Version, chosen.Version) > 0:
			chosen = m
		}
	}
	if chosen == nil {
		if len(vers) == 0 {
			return nil, driverFetchOut{}, errWs("xuansi_driver_fetch: module %q not in index %s (%d modules)", in.Name, raw, len(idx.Modules))
		}
		sort.Strings(vers)
		return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s: version %q not in index (have %s)", in.Name, in.Version, strings.Join(vers, ", "))
	}
	// the index-selected version re-gates against the same whitelist an
	// explicit input passed — the omitted-version path's chosen.Version
	// comes STRAIGHT from the index, and driverPath would ride it into
	// the commit ("1.0/../../evil" must never reach
	// a path, the same threat fetchRefPathOK blocks for file paths; an
	// explicit version is transitively safe — chosen only matches an
	// already-gated in.Version — but the single gate covers both).
	if !wsVerRe.MatchString(chosen.Version) {
		return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s: index version %q fails the [a-z0-9.]+ gate — refusing (a hostile index must not steer workspace paths)", in.Name, chosen.Version)
	}
	if len(chosen.Files) == 0 {
		return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s@%s: index entry lists no files", in.Name, chosen.Version)
	}

	// 3) stage + verify EVERYTHING (memory only — nothing touches the
	// workspace until all of it verified)
	var total int64
	staged := make([]stagedFile, 0, len(chosen.Files))
	seen := map[string]string{} // ext → declared url (one artifact per extension slot)
	for _, f := range chosen.Files {
		if f.URL == "" {
			return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s@%s: a file entry carries no url — index_ver 2 entries pin absolute release-asset urls", in.Name, chosen.Version)
		}
		fu, ferr := url.Parse(f.URL)
		if ferr != nil || (fu.Scheme != "http" && fu.Scheme != "https") || fu.Host == "" {
			return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s@%s: file url %q must be an http(s) URL — a hostile index must not steer other schemes", in.Name, chosen.Version, f.URL)
		}
		ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(fu.Path), "."))
		if ext != "lua" && ext != "wasm" && ext != "aot" {
			return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s@%s: file %q has unsupported extension %q (want .lua/.wasm/.aot)", in.Name, chosen.Version, f.URL, ext)
		}
		if prev, dup := seen[ext]; dup {
			return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s@%s: files %q and %q share the .%s slot — the workspace stores one artifact per extension", in.Name, chosen.Version, prev, f.URL, ext)
		}
		seen[ext] = f.URL
		if f.Target != "" && ext != "aot" {
			return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s@%s: file %q declares target %q but is not an .aot — only an .aot artifact carries an aot target", in.Name, chosen.Version, f.URL, f.Target)
		}
		// the target is a manifest KEY (aot.<target>), never a path —
		// still, a hostile index must not plant arbitrary keys: the
		// namespace's vocabulary is [a-z0-9-]+ (esp32s3 style).
		if f.Target != "" && !wsTargetRe.MatchString(f.Target) {
			return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s@%s: file %s declares aot target %q failing the [a-z0-9-]+ gate — refusing (a hostile index must not steer the manifest's aot namespace)", in.Name, chosen.Version, f.URL, f.Target)
		}
		if !fetchShaRe.MatchString(f.Sha256) {
			return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s@%s: file %s pins no usable sha256 (%q — 64 hex required) — refusing to fetch unpinned bytes", in.Name, chosen.Version, f.URL, f.Sha256)
		}
		if f.Bytes <= 0 || f.Bytes > fetchFileMax {
			return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s@%s: file %s declares %d bytes (outside 1..%d)", in.Name, chosen.Version, f.URL, f.Bytes, fetchFileMax)
		}
		if total+f.Bytes > fetchTotalMax {
			return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s@%s: total %d bytes exceeds the %d-byte fetch cap", in.Name, chosen.Version, total+f.Bytes, fetchTotalMax)
		}
		fbody, derr := fetchGet(ctx, f.URL, f.Bytes+1)
		if derr != nil {
			return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s@%s: file %s: %v", in.Name, chosen.Version, f.URL, derr)
		}
		if int64(len(fbody)) != f.Bytes {
			return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s@%s: file %s: got %d bytes, index says %d", in.Name, chosen.Version, f.URL, len(fbody), f.Bytes)
		}
		sha := sha256hex(fbody)
		if sha != strings.ToLower(f.Sha256) {
			return nil, driverFetchOut{}, errWs("xuansi_driver_fetch %s@%s: file %s: sha256 %s != index %s", in.Name, chosen.Version, f.URL, sha, f.Sha256)
		}
		total += f.Bytes
		staged = append(staged, stagedFile{ext: ext, body: fbody, sha: sha, target: f.Target})
	}

	// 3.5) the per-version meta (doc/footprint/release for
	// the seat's module_doc and admission faces. Presence-tolerant,
	// integrity-hard (fetchModuleMetaURL's contract); a malformed body
	// refuses the whole fetch before anything durable lands.
	meta, merr := fetchModuleMetaURL(ctx, in.Name, chosen.Version, chosen.MetaURL)
	if merr != nil {
		return nil, driverFetchOut{}, merr
	}

	// 4) commit — everything verified; now the durable writes and ONE
	// manifest cycle, the whole phase under wsMu like every other
	// workspace mutation
	wsMu.Lock()
	defer wsMu.Unlock()
	if err := os.MkdirAll(filepath.Join(ts.ws.root, "drivers"), 0o755); err != nil {
		return nil, driverFetchOut{}, errWs("xuansi_driver_fetch: %v", err)
	}
	for _, s := range staged {
		p := ts.ws.driverPath(in.Name, chosen.Version, s.ext)
		if err := writeDurableFile(p, s.body, 0o644); err != nil {
			return nil, driverFetchOut{}, errWs("xuansi_driver_fetch: %v", err)
		}
	}
	m, err := loadManifest(ts.ws.manifestPath())
	if err != nil {
		return nil, driverFetchOut{}, errWs("xuansi_driver_fetch: %v", err)
	}
	e := m.entry(in.Name)
	e.Kind = chosen.Kind
	fm := e.Files[chosen.Version] // push footprints survive a re-fetch, like a re-put
	// the Files entry records the artifact a bare push deploys — the
	// same .lua > .wasm > .aot priority driverPush resolves with
priority:
	for _, pri := range pushExts {
		for _, s := range staged {
			if s.ext == pri {
				fm.Sha256, fm.Size = s.sha, len(s.body)
				break priority
			}
		}
	}
	// An .aot with a declared target lands as the version's
	// aot.<target> record — the pairing CLAIM a bare push acts on. A
	// target-less .aot records nothing (honestly unpaired); a re-fetch
	// refreshes the record like every other disk-derived value.
	for _, s := range staged {
		if s.ext == "aot" && s.target != "" {
			if fm.Aot == nil {
				fm.Aot = map[string]AotSlot{}
			}
			fm.Aot[s.target] = AotSlot{Sha256: s.sha, Size: len(s.body)}
		}
	}
	// The meta's release/doc/footprint ride the version's
	// FileMeta — a re-fetch refreshes them like every disk-derived
	// value; an absent meta leaves whatever an earlier fetch recorded
	// (the manifest is the workspace's memory, not the index's echo).
	if meta != nil {
		fm.Release = meta.Release
		if meta.Doc != nil {
			dm := &DocMeta{Measured: meta.Doc.Measured}
			for _, op := range meta.Doc.Ops {
				dm.Ops = append(dm.Ops, DocOp{Name: op.Name, Args: op.Args, Result: op.Result, Semantics: op.Semantics})
			}
			fm.Doc = dm
		}
		if meta.Footprint != nil {
			fp := &FootprintMeta{}
			if meta.Footprint.Wasm != nil {
				fp.Wasm = FootprintWasm{Initial: meta.Footprint.Wasm.Initial, Max: meta.Footprint.Wasm.Max}
			}
			if len(meta.Footprint.Aot) > 0 {
				fp.Aot = map[string]FootprintAot{}
				for tgt, a := range meta.Footprint.Aot {
					fp.Aot[tgt] = FootprintAot{Initial: a.Initial, Text: a.Text, Pool: a.Pool}
				}
			}
			fm.Footprint = fp
		}
	}
	e.Files[chosen.Version] = fm // Active deliberately untouched
	m.Drivers[in.Name] = e
	if err := writeManifestAtomic(ts.ws.manifestPath(), m); err != nil {
		return nil, driverFetchOut{}, errWs("xuansi_driver_fetch: %v", err)
	}

	out := driverFetchOut{
		Name: in.Name, Version: chosen.Version, Kind: chosen.Kind,
		Files: make([]fetchFileOut, 0, len(staged)), Bytes: int(total),
	}
	for _, s := range staged {
		out.Files = append(out.Files, fetchFileOut{
			Path:   "drivers/" + in.Name + "@" + chosen.Version + "." + s.ext,
			Sha256: s.sha, Bytes: len(s.body),
		})
	}
	return nil, out, nil
}
