package main

// window.go — `xuansi window <open|renew|close|status>`: the CLI seat
// of the maintenance seat window — the daemon's stand-down gate
// (internal/server/proto.go's seat-window section). While a window
// covers a board, every board-touching daemon request refuses class
// busy with zero board contact. The CLI here is the CONTROL face; the
// MCP face is deliberately read-only (daemon_info/list_boards/
// board_status carry the columns — no xuansi_window_* tools exist):
// a maintenance window is an operator decision, made from the host.
//
// The dial discipline is version.go's: the socket is probed DIRECTLY
// (a 500ms DialTimeout budget) and a serve is NEVER auto-spawned —
// arming a maintenance gate must not conjure the daemon it gates. Two
// legs:
//
//	daemon answers   → the window RPCs (window_open/window_close/
//	                   window_status); the daemon owns the gate, the
//	                   lease check (class held unless --force), and
//	                   the warm-controller yield (yielded lists the
//	                   boards whose links stood down)
//	nothing answers  → the offline store on disk — the SAME file
//	                   `xuansi serve` reads at start, so a window
//	                   opened while the daemon is down is honored
//	                   from the first millisecond it starts. BOARD is
//	                   then an exact 6-hex mac6 (no live registry
//	                   resolves aliases), and yielded/dropped_leases
//	                   are empty: there is no daemon to yield links
//	                   or drop leases. The human output says "(daemon
//	                   offline; persisted to disk)" so the operator
//	                   knows which leg answered.
//
// renew is window_open's renew_only shape (a pure renew: refuses when
// the targeted window is not already active).

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"xuansi/internal/server"
)

// windowProbeTimeout bounds the direct daemon probe (the dial leg of
// every window round-trip): a local unix-socket answer is
// microseconds; anything slower is a wedged daemon, and the honest
// shape for maintenance control is the bounded offline leg — never a
// hang, never a spawn (version.go's discipline).
const windowProbeTimeout = 500 * time.Millisecond

// windowStorePath is the offline leg's state-file seam: production
// reads the daemon-wide default (the same file `xuansi serve` writes);
// tests point it at a temp file so the host's real maintenance state
// is never touched.
var windowStorePath = server.DefaultSeatWindowPath

// windowUsageText is the subcommand's own help (runWindow prints it
// on stderr for a usage error, stdout for -h).
const windowUsageText = `Usage: xuansi window <open|renew|close|status> [flags] [BOARD]

The maintenance seat window: while one covers a board (its own, or the
fleet window), every board-touching daemon request refuses busy with
zero board contact — the board belongs to an external tool.

  open   [--all | BOARD] [--ttl 30m] [--reason "..."] [--force]
         open the window (opening over an active window renews it);
         --force drops live leases without teardown instead of the
         held refusal
  renew  [--all | BOARD] [--ttl 30m] [--reason "..."]
         renew the ACTIVE window (refuses when none is open)
  close  [--all | BOARD]
         end the window (close --all sweeps every window)
  status
         the active windows (takes no arguments)

status's reply also carries "leases": the live leases keyed by mac6
({holder, session, since, grace_deadline?} — list_boards' lease shape),
read off the same snapshot window_open's held check reads, so a caller
can predict the held refusal without opening anything. The daemon leg
always carries the key ({} when nothing is held); the offline leg
omits it. The human output lists one "lease <mac6>" line per lease.

--json prints the reply as JSON instead of the human summary. --ttl 0
takes the 30m default; the cap is 4h. BOARD is the ordinary selector
on the daemon leg (alias/hostname prefix resolve too); offline it
must be an exact 6-hex mac6.

open's reply lists "yielded": the boards whose warm daemon links were
closed by the open — a host-side fact only. The board releases its
controller slot a moment after the close, so an external tool that
takes the board over in the same instant should retry briefly.

The JSON replies follow the wire's shape; the offline leg adds one
key the daemon leg never carries: "offline": true. Flags must come
BEFORE the positional BOARD (the Go flag package stops parsing flags
at the first positional): "window open --ttl 20m d75884", not
"window open d75884 --ttl 20m".

The socket is probed directly — a serve is NEVER auto-spawned. With
the daemon down the command operates on the persisted state file
instead (the same file serve reads at start), and the output says so.
`

// runWindow dispatches `xuansi window` — args are everything after
// the command name, args[0] the subcommand.
func runWindow(stdin io.Reader, stdout, stderr io.Writer, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, windowUsageText)
		return exitUsage
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, windowUsageText)
		return exitOK
	case "open":
		return runWindowOpen(stdin, stdout, stderr, args[1:])
	case "renew":
		return runWindowRenew(stdin, stdout, stderr, args[1:])
	case "close":
		return runWindowClose(stdin, stdout, stderr, args[1:])
	case "status":
		return runWindowStatus(stdin, stdout, stderr, args[1:])
	}
	fmt.Fprintf(stderr, "xuansi window: unknown subcommand %q (want open, renew, close or status)\n\n", args[0])
	fmt.Fprint(stderr, windowUsageText)
	return exitUsage
}

// runWindowOpen serves `window open` (see windowUsageText).
func runWindowOpen(stdin io.Reader, stdout, stderr io.Writer, args []string) int {
	return runWindowOpenOrRenew(stdin, stdout, stderr, args, false)
}

// runWindowRenew serves `window renew`: window_open with
// renew_only — the pure renew.
func runWindowRenew(stdin io.Reader, stdout, stderr io.Writer, args []string) int {
	return runWindowOpenOrRenew(stdin, stdout, stderr, args, true)
}

// runWindowOpenOrRenew is open's and renew's shared front (renew is
// window_open renew_only): one flag set, the shared target and TTL
// validation, then windowOpenCore. renew takes no --force — there is
// no lease to drop on a pure renew, so the flag stays undefined for
// it exactly like before the dedup.
func runWindowOpenOrRenew(stdin io.Reader, stdout, stderr io.Writer, args []string, renewOnly bool) int {
	sub := "open"
	if renewOnly {
		sub = "renew"
	}
	fs := flag.NewFlagSet("window "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(fs.Output(), windowUsageText) }
	sock := clientFlags(fs)
	asJSON := fs.Bool("json", false, "print the reply as JSON instead of the human summary")
	all := fs.Bool("all", false, "target the fleet window (every board, resolved or not)")
	ttl := fs.Duration("ttl", 0, "window TTL (0 = the 30m default; the cap is 4h)")
	reason := fs.String("reason", "", "human note the status faces carry")
	var force *bool
	if !renewOnly {
		force = fs.Bool("force", false, "drop live leases without teardown instead of the held refusal")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	board, code := windowTarget(fs, *all)
	if code != exitOK {
		return code
	}
	if code := windowTTLCheck(stderr, *ttl); code != exitOK {
		return code
	}
	setupLogging(fsVerbose, stderr)
	forceVal := false
	if force != nil {
		forceVal = *force
	}
	return windowOpenCore(stdout, stderr, sub, board, *all, *ttl, *reason, forceVal, renewOnly, *asJSON, sockFrom(*sock))
}

// runWindowClose serves `window close`.
func runWindowClose(stdin io.Reader, stdout, stderr io.Writer, args []string) int {
	fs := flag.NewFlagSet("window close", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(fs.Output(), windowUsageText) }
	sock := clientFlags(fs)
	asJSON := fs.Bool("json", false, "print the reply as JSON instead of the human summary")
	all := fs.Bool("all", false, "sweep every window: the fleet window plus all per-board windows")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	board, code := windowTarget(fs, *all)
	if code != exitOK {
		return code
	}
	setupLogging(fsVerbose, stderr)
	return windowCloseCore(stdout, stderr, board, *all, *asJSON, sockFrom(*sock))
}

// runWindowStatus serves `window status` — no arguments.
func runWindowStatus(stdin io.Reader, stdout, stderr io.Writer, args []string) int {
	fs := flag.NewFlagSet("window status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(fs.Output(), windowUsageText) }
	sock := clientFlags(fs)
	asJSON := fs.Bool("json", false, "print the reply as JSON instead of the human summary")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "xuansi window status: takes no arguments (got %v)\n\n", fs.Args())
		fs.Usage()
		return exitUsage
	}
	setupLogging(fsVerbose, stderr)
	return windowStatusCore(stdout, stderr, *asJSON, sockFrom(*sock))
}

// windowTarget resolves the --all/positional pair: EXACTLY one of the
// two (the same rule the daemon's handlers enforce), at most one
// positional. A violation is a usage refusal printed to the flag set's
// own output. Returns (board, exitOK) on success.
func windowTarget(fs *flag.FlagSet, all bool) (string, int) {
	if fs.NArg() > 1 {
		fmt.Fprintf(fs.Output(), "xuansi window: unexpected arguments: %v\n\n", fs.Args())
		fs.Usage()
		return "", exitUsage
	}
	board := ""
	if fs.NArg() == 1 {
		board = fs.Arg(0)
	}
	if all == (board != "") {
		fmt.Fprintf(fs.Output(), "xuansi window: exactly one of --all or BOARD is required\n\n")
		fs.Usage()
		return "", exitUsage
	}
	return board, exitOK
}

// windowTTLCheck refuses an out-of-bounds TTL as a usage error BEFORE
// any contact — negative or beyond the 4h cap (the daemon's and the
// store's own bound, surfaced early so the refusal does not depend on
// which leg answers).
func windowTTLCheck(w io.Writer, ttl time.Duration) int {
	if ttl < 0 || ttl > server.MaxSeatWindowTTL {
		fmt.Fprintf(w, "xuansi window: --ttl %s is out of bounds (0..%s; 0 takes the 30m default)\n", ttl, server.MaxSeatWindowTTL)
		return exitUsage
	}
	return exitOK
}

// windowOpenCore is open's and renew's shared body (renew is
// window_open renew_only): probe the socket directly, ride the daemon
// when it answers, the offline store otherwise.
func windowOpenCore(stdout, stderr io.Writer, sub string, board string, all bool, ttl time.Duration, reason string, force, renewOnly, asJSON bool, sockPath string) int {
	conn, derr := net.DialTimeout("unix", sockPath, windowProbeTimeout)
	if derr != nil {
		return windowOpenOffline(stdout, stderr, sub, board, all, ttl, reason, force, renewOnly, asJSON)
	}
	defer conn.Close()
	cli := &rpcClient{conn: conn}
	res, rerr, err := cli.call(server.Request{
		Type: "window_open", Board: board, All: all,
		TTLMS: ttl.Milliseconds(), Reason: reason, Force: force, RenewOnly: renewOnly,
	}, nil)
	if err != nil {
		fmt.Fprintf(stderr, "xuansi window %s: daemon round-trip failed: %v\n", sub, err)
		return exitError
	}
	if rerr != nil {
		return failRPC(stderr, "window "+sub, rerr)
	}
	if asJSON {
		return printWindowJSON(stdout, stderr, res)
	}
	windowPrintOpen(stdout, sub, strMap(res["window"]), strList(res["yielded"]), strList(res["dropped_leases"]), "")
	return exitOK
}

// windowOpenOffline is open's and renew's offline leg: nothing answers
// at the socket (the probe proved it — no spawn, ever), so the store
// on disk answers. The board must be an exact 6-hex mac6 (the store's
// own bound — no registry resolves an alias offline), and
// yielded/dropped_leases are empty: there is nothing to yield or drop.
func windowOpenOffline(stdout, stderr io.Writer, sub string, board string, all bool, ttl time.Duration, reason string, force, renewOnly, asJSON bool) int {
	st, err := server.NewSeatWindowStore(windowStorePath(), nil)
	if err != nil {
		fmt.Fprintf(stderr, "xuansi window %s (daemon offline): %v\n", sub, err)
		return exitError
	}
	w, err := st.Open(board, all, ttl, reason, renewOnly)
	if err != nil {
		fmt.Fprintf(stderr, "xuansi window %s (daemon offline): %v\n", sub, err)
		return exitError
	}
	if asJSON {
		return printWindowJSON(stdout, stderr, map[string]any{
			"window":         windowMapOf(w),
			"yielded":        []string{},
			"dropped_leases": []string{},
			"offline":        true,
		})
	}
	windowPrintOpen(stdout, sub, windowMapOf(w), nil, nil, " (daemon offline; persisted to disk)")
	if force {
		fmt.Fprintf(stdout, "(--force has no effect offline: no daemon is running, nothing to drop)\n")
	}
	return exitOK
}

// windowCloseCore is close's body: the daemon leg rides window_close;
// the offline leg ends the window in the disk store directly.
func windowCloseCore(stdout, stderr io.Writer, board string, all bool, asJSON bool, sockPath string) int {
	conn, derr := net.DialTimeout("unix", sockPath, windowProbeTimeout)
	if derr == nil {
		defer conn.Close()
		cli := &rpcClient{conn: conn}
		res, rerr, err := cli.call(server.Request{Type: "window_close", Board: board, All: all}, nil)
		if err != nil {
			fmt.Fprintf(stderr, "xuansi window close: daemon round-trip failed: %v\n", err)
			return exitError
		}
		if rerr != nil {
			return failRPC(stderr, "window close", rerr)
		}
		if asJSON {
			return printWindowJSON(stdout, stderr, res)
		}
		windowPrintClose(stdout, bolField(res, "closed"), strList(res["boards"]), bolField(res, "all"), "")
		return exitOK
	}
	st, err := server.NewSeatWindowStore(windowStorePath(), nil)
	if err != nil {
		fmt.Fprintf(stderr, "xuansi window close (daemon offline): %v\n", err)
		return exitError
	}
	closed, boards, closedAll, err := st.Close(board, all)
	if err != nil {
		fmt.Fprintf(stderr, "xuansi window close (daemon offline): %v\n", err)
		return exitError
	}
	if boards == nil {
		boards = []string{} // the daemon handler's shape: [] never null
	}
	if asJSON {
		return printWindowJSON(stdout, stderr, map[string]any{
			"closed": closed, "boards": boards, "all": closedAll, "offline": true,
		})
	}
	windowPrintClose(stdout, closed, boards, closedAll, " (daemon offline; persisted to disk)")
	return exitOK
}

// windowStatusCore is status's body: window_status over the daemon,
// the disk store's snapshot offline. The daemon leg lists the reply's
// live leases (the CLI's window into the held set); the offline leg
// has none — no daemon is holding any.
func windowStatusCore(stdout, stderr io.Writer, asJSON bool, sockPath string) int {
	conn, derr := net.DialTimeout("unix", sockPath, windowProbeTimeout)
	if derr == nil {
		defer conn.Close()
		cli := &rpcClient{conn: conn}
		res, rerr, err := cli.call(server.Request{Type: "window_status"}, nil)
		if err != nil {
			fmt.Fprintf(stderr, "xuansi window status: daemon round-trip failed: %v\n", err)
			return exitError
		}
		if rerr != nil {
			return failRPC(stderr, "window status", rerr)
		}
		if asJSON {
			return printWindowJSON(stdout, stderr, res)
		}
		windowPrintStatus(stdout, intField(res, "active"), strMap(res["all"]), strMap(res["boards"]), strMap(res["leases"]), "")
		return exitOK
	}
	st, err := server.NewSeatWindowStore(windowStorePath(), nil)
	if err != nil {
		fmt.Fprintf(stderr, "xuansi window status (daemon offline): %v\n", err)
		return exitError
	}
	snap := st.Snapshot()
	active := len(snap.Boards)
	if snap.All != nil {
		active++
	}
	var allMap map[string]any
	boardsMap := make(map[string]any, len(snap.Boards))
	if snap.All != nil {
		allMap = windowMapOf(*snap.All)
	}
	for mac, w := range snap.Boards {
		boardsMap[mac] = windowMapOf(w)
	}
	if asJSON {
		m := map[string]any{"active": active, "offline": true}
		if allMap != nil {
			m["all"] = allMap
		}
		if len(boardsMap) > 0 {
			m["boards"] = boardsMap
		}
		return printWindowJSON(stdout, stderr, m)
	}
	// no leases offline: there is no daemon to ask — the disk store
	// knows windows, not leases — so the offline leg's lines stay the
	// pre-lease shape.
	windowPrintStatus(stdout, active, allMap, boardsMap, nil, " (daemon offline; read from disk)")
	return exitOK
}

// windowPrintOpen renders open's/renew's human summary: the window
// line, the yield and lease-drop lines (the daemon leg's facts —
// empty on the offline leg), and the offline disclosure note.
func windowPrintOpen(w io.Writer, sub string, win map[string]any, yielded, dropped []string, note string) {
	fmt.Fprintf(w, "seat window %s: %s%s\n", sub, windowLine(win), note)
	fmt.Fprintf(w, "yielded: %s\n", joinOrNone(yielded))
	fmt.Fprintf(w, "dropped leases: %s\n", joinOrNone(dropped))
}

// windowPrintClose renders close's human summary: what ended (the
// fleet window, the swept board windows, or nothing — a clean no-op).
func windowPrintClose(w io.Writer, closed bool, boards []string, closedAll bool, note string) {
	if !closed {
		fmt.Fprintf(w, "seat window close: nothing was open%s\n", note)
		return
	}
	what := ""
	if closedAll {
		what = "the fleet window"
	}
	if len(boards) > 0 {
		if what != "" {
			what += " and "
		}
		what += fmt.Sprintf("%d board window(s): %s", len(boards), strings.Join(boards, ", "))
	}
	fmt.Fprintf(w, "seat window close: closed %s%s\n", what, note)
}

// windowPrintStatus renders status's human summary: the count line,
// the fleet window, then the per-board windows (sorted — map order
// is random, the listing must not be) — and the live leases, one
// line each, mac6 ascending. Nothing held prints no extra line: the
// no-lease output is byte-for-byte the pre-lease shape.
func windowPrintStatus(w io.Writer, active int, all, boards, leases map[string]any, note string) {
	if active == 0 {
		fmt.Fprintf(w, "no active seat windows%s\n", note)
	} else {
		fmt.Fprintf(w, "seat windows: %d active%s\n", active, note)
		if all != nil {
			fmt.Fprintf(w, "  all: %s\n", windowLine(all))
		}
		for _, mac := range sortedKeys(boards) {
			fmt.Fprintf(w, "  board %s: %s\n", mac, windowLine(strMap(boards[mac])))
		}
	}
	for _, mac := range sortedKeys(leases) {
		fmt.Fprintf(w, "  lease %s: %s\n", mac, windowLeaseLine(strMap(leases[mac])))
	}
}

// sortedKeys renders a map's keys ascending: the status listings must
// not inherit map iteration's random order.
func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// windowLeaseLine renders one status lease entry (the daemon reply's
// leaseSummaryOf shape) as the key=value summary: holder and since
// always, the grace deadline while it counts down.
func windowLeaseLine(ls map[string]any) string {
	s := fmt.Sprintf("holder=%s since=%s", strField(ls, "holder"), strField(ls, "since"))
	if gd := strField(ls, "grace_deadline"); gd != "" {
		s += fmt.Sprintf(" (grace until %s)", gd)
	}
	return s
}

// windowLine renders one window map (the RPC reply's and the offline
// store's shared shape) as one summary: scope, the board of a
// per-board window, the deadline with the remaining seconds, the
// reason when set.
func windowLine(w map[string]any) string {
	if w == nil {
		return "(no window)"
	}
	parts := []string{"scope=" + strField(w, "scope")}
	if b := strField(w, "board"); b != "" {
		parts = append(parts, "board="+b)
	}
	parts = append(parts, "expires_at="+strField(w, "expires_at"))
	if _, ok := w["remaining_s"]; ok {
		parts = append(parts, fmt.Sprintf("(in %ds)", intField(w, "remaining_s")))
	}
	if r := strField(w, "reason"); r != "" {
		parts = append(parts, "reason="+strconv.Quote(r))
	}
	return strings.Join(parts, " ")
}

// windowMapOf renders one store window in the wire's status shape
// (the daemon's seatWindowMap): scope, the board of a per-board
// window, opened/expires as RFC3339 UTC, remaining seconds clamped
// at zero, the reason when set — the offline JSON replies carry the
// same shape the RPCs do.
func windowMapOf(w server.SeatWindow) map[string]any {
	m := map[string]any{
		"scope":      w.Scope,
		"opened_at":  w.OpenedAt.UTC().Format(time.RFC3339),
		"expires_at": w.ExpiresAt.UTC().Format(time.RFC3339),
	}
	rem := time.Until(w.ExpiresAt)
	if rem < 0 {
		rem = 0
	}
	m["remaining_s"] = int64(rem / time.Second)
	if w.Board != "" {
		m["board"] = w.Board
	}
	if w.Reason != "" {
		m["reason"] = w.Reason
	}
	return m
}

// printWindowJSON prints one reply as indented JSON (--json).
func printWindowJSON(stdout, stderr io.Writer, v any) int {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "xuansi window: cannot encode the JSON reply: %v\n", err)
		return exitError
	}
	fmt.Fprintf(stdout, "%s\n", b)
	return exitOK
}

// strMap coerces a reply value into a map (nil when not one).
func strMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// strList coerces a reply value into a []string (non-strings
// dropped — the wire carries string lists here).
func strList(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// bolField pulls a bool out of a reply map.
func bolField(res map[string]any, k string) bool {
	b, _ := res[k].(bool)
	return b
}

// joinOrNone renders a string list as a comma join, "(none)" when
// empty.
func joinOrNone(xs []string) string {
	if len(xs) == 0 {
		return "(none)"
	}
	return strings.Join(xs, ", ")
}
