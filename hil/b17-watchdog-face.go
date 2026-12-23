package main

// b17-watchdog-face.go — the watchdog seat face HIL: the reboot-cause
// batch (RPCError's lease/reboot fields + the agentFail composer, the
// op-failure re-sight window, the lease-period supervision loop with
// board.link events and the never-reset USB seam, ConnectUSBNoReset,
// the seat rendering) proven on the REAL bench board through the
// daemon's own internal API — with the signature case re-proven at
// the MCP seat (the seat-freeze discipline: the judgment face is what
// the tools actually return).
//
// The legs:
//
//	P0 prelude — the daemon's board row (mdns), the TCP face reachable,
//	   and the board's REPL on the native USB CDC probed directly (an
//	   OBSERVER hello — never the controller slot): the no-reset open
//	   and its close leave boot_epoch untouched (the ConnectUSBNoReset
//	   seam, raw).
//	L1 the SIGNATURE case — a native-call-dominated busy loop
//	   (budget_ms 16s, 12s of bench.millis()) evades the budget hook's
//	   instruction sampling and starves the VM-task watchdog (~5s):
//	   the board reboots mid-op, the link dies, the re-sight window
//	   classifies the changed epoch, and the SINGLE eval reply is a
//	   structured failure whose rendered text carries the reboot
//	   triple and the lease word. Zero subsequent calls needed to
//	   classify — that is the point. The events face corroborates:
//	   exactly ONE board.reboot event for the reply's epoch (fired by
//	   noteBootSighting — the sole reboot authority), and no
//	   board.link event carries a reboot field.
//	L2 the CONTROL case (unreachable) — a pure link death under an
//	   in-flight op, with the board healthy throughout: the paced
//	   eval (the sanctioned wait — NOT the busy loop: a board that
//	   reboots under the op is classified rebooted, found live, and
//	   that is L1's story) rides the warm link, and the deterministic
//	   cable-pull — the kernel-level socket abort ss -K (sudo -n on
//	   the bench; the aborted read fails ECONNABORTED, replclient
//	   marks the link dead, pending ops wake ErrDead) — kills the
//	   warm 4-tuple under it, then kills the redial's fresh conn too.
//	   Found live (the mechanism, on this bench): the kill is SILENT
//	   to the board, so its controller slot wedges until the board's
//	   own keepalive frees it (~6-8s); the daemon's redial and the
//	   re-sight window's dial rounds all face the wedged slot —
//	   nothing recovers, no crossing completes — and the verdict
//	   settles through the agentFail compose (unit-proven shape in
//	   TestBoardOpStreamResightTimeoutIsUnreachable) on the plain
//	   cause/lease shape: a taxonomy cause (both values observed live:
//	   "dial failed" — the wedged slot cannot answer the bounded
//	   dial rounds; "source gone" — the mdns source lapsed mid-window
//	   on the post-reboot timing), last_seen
//	   and the lease word present, rebooted ABSENT. No board.reboot
//	   event, no reboot field on any link event; the cleanup (release
//	   + re-lease) leaves the board healthy and its epoch unmoved.
//	   Earlier variants probed live and dropped honestly (task
//	   report): the registry-pin route never touches a LEASED op's
//	   crossing — the lease's route truth is captured at grant time
//	   and decides every redial and the window's dial, so the pin
//	   only re-seams the supervisor; and a silently blackholed
//	   4-tuple lingers as a persist-mode zombie — the daemon's
//	   keepalive-sweep pings keep unacked data flowing and suspend
//	   the kernel verdict.
//	L3 the COUNTER case (USB busy-never-dead, never-reset) — the USB
//	   lease (the no-reset CDC open over the board's own by-id node)
//	   carries a LEGAL ~9s eval paced by bench.events.next(3000) waits
//	   (the sanctioned wait): the eval SUCCEEDS, the board stays
//	   busy-but-alive (busy != dead: the supervision loop skips its
//	   ticks while the op runs — no board.link{down}), the boot_epoch
//	   NEVER moved (the loop and the no-reset seams never reset it),
//	   the release is clean.
//	L4 the SEAT case — an `xuansi mcp` child over stdio: run_lua with
//	   the same TWDT loop answers at the SEAT with the same rendered
//	   brackets in the tool's error text, and the events ring carries
//	   the corroborating board.reboot. The reboot doubles as the run's
//	   final bench cleanup (a fresh boot clears every board-side
//	   zombie the L2 hole left).
//	F  the finale — the board's TCP face returns after L4's reboot; an
//	   observer hello binds the final epoch (reset_reason task-wdt);
//	   the bench ends clean.
//
// Board: from B17_BOARD (no pinned default — board identities do not
// belong in the repository; the 97c1ac bench board, ESP32-S3, fw
// 0.8.4, protocol 11, was the era default; e.g. 993cb0, the
// USB+mDNS dual-source board, is another re-aim), B17_USB points
// the P0/L3 USB probe at its by-id node (the .sh wrapper derives its
// fail-soft presence note from B17_USB too), B17_PSKFILE names the
// 64-hex master key file the F finale's DIRECT Noise dial reads
// (every other leg rides the daemon, which keys itself from its own
// vault; the key's VALUE never travels — only the derived PSK enters
// the handshake) — board reboots are
// routine bench operations here. Evidence
// discipline: ASCII only, verdicts in-file, honest attempts (a
// failure is fixed and the WHOLE capture rerun with ATTEMPT=N).

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"xuansi/internal/replclient"
	"xuansi/internal/server"
)

const (
	b17Holder  = "b17-hil"
	b17SeatHld = "b17-seat"
	// the busy loop: dominated by the native bench.millis() call, it
	// crosses few Lua instructions (evading the budget hook's
	// sampling) and never feeds the VM-task watchdog — the reboot
	// lands ~5s in, mid-op. bench.millis() reads uptime-since-boot, so
	// the loop samples its own start (the task's literal
	// "bench.millis() < 12000" exits instantly on a long-up board).
	b17BusyLoop = "local t0 = bench.millis() while bench.millis() - t0 < 12000 do end"
	// the legal long eval: bench.events.next is THE sanctioned wait
	// (sliced, watchdog-fed) — the board is busy but alive. Its 10s
	// pacing also outlives the L2 hole insertion, so the request is
	// long delivered and the reply never crosses.
	b17WaitEval = "for i=1,3 do bench.events.next(3000) end return \"usb-busy-alive\""
)

// b17USBNode is the board's USB by-id node, from B17_USB (no pinned
// default — board identities do not belong in the repository; the
// USB-JTAG-Serial debug-unit naming is stable across reboots). NOTE
// (2026-12-17, the L3 bench finding): the node was ABSENT from
// /dev/serial/by-id during this run — the board's USB is not
// host-connected (the node the task premise named,
// "usb-Espressif_Systems_Espressif_Device_123456", belongs to a
// DIFFERENT board, 993cb0, which slid into ROM download mode
// mid-run) — P0's probe fails honestly and L3 gates on it.
var b17USBNode = benchEnv("B17_USB", "")

// b17Board is the board's mac6, from B17_BOARD (no pinned default —
// board identities do not belong in the repository).
var b17Board = benchEnv("B17_BOARD", "")

// b17PSKFile is the 64-hex master key file the F finale's direct
// Noise dial reads, from B17_PSKFILE (no pinned default — key files
// are the caller's to name; the VALUE never reaches any output, only
// the derived PSK enters the handshake). The daemon-side legs key
// themselves from the daemon's own vault; only the direct dial needs
// the file.
var b17PSKFile = benchEnv("B17_PSKFILE", "")

// runB17Cmd is the env-driven entry (the .sh wrapper sets B17_SOCK and
// B17_BIN; B17_LEGS optionally narrows the run to a comma-separated
// leg list for driver iteration — the honest capture always runs
// every leg).
func runB17Cmd() int {
	sock := os.Getenv("B17_SOCK")
	bin := os.Getenv("B17_BIN")
	if sock == "" || bin == "" {
		fmt.Fprintln(os.Stderr, "b17: B17_SOCK and B17_BIN env required (the .sh wrapper sets them)")
		return 2
	}
	return runB17(sock, bin, os.Getenv("B17_LEGS"))
}

// wantLeg reports whether leg n (e.g. "1") runs under selection s
// ("" = every leg).
func wantLeg(s, n string) bool {
	if s == "" {
		return true
	}
	for _, f := range strings.Split(s, ",") {
		if strings.TrimSpace(f) == n {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- evlog --

// evRec is one collected event push.
type evRec struct {
	at   time.Time
	src  string
	data map[string]any
}

// evLog collects the watched board's event pushes in arrival order;
// every push is also printed (the transcript's events face).
type evLog struct {
	mu  sync.Mutex
	evs []evRec
}

func (l *evLog) collect(c *apiConn) {
	for ev := range c.events {
		r := evRec{at: time.Now(), src: ev.Event.Source, data: ev.Event.Data}
		l.mu.Lock()
		l.evs = append(l.evs, r)
		l.mu.Unlock()
		kind := ""
		if r.data != nil {
			kind, _ = r.data["kind"].(string)
		}
		fmt.Printf("  [event] board=%s source=%s kind=%s data=%v\n", ev.Board, r.src, kind, r.data)
	}
}

func (l *evLog) len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.evs)
}

func (l *evLog) since(i int) []evRec {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]evRec(nil), l.evs[i:]...)
}

// waitKind polls until a board-source event of the given kind lands
// after index i, or the bound expires.
func (l *evLog) waitKind(i int, kind string, bound time.Duration) (evRec, bool) {
	deadline := time.Now().Add(bound)
	for {
		for _, e := range l.since(i) {
			if e.src == "board" && e.data != nil && e.data["kind"] == kind {
				return e, true
			}
		}
		if time.Now().After(deadline) {
			return evRec{}, false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// epochFromText pulls the bracketed "boot_epoch: N" out of a rendered
// RPCError line (the reboot triple's last word).
func epochFromText(text string) (int64, bool) {
	i := strings.LastIndex(text, "boot_epoch: ")
	if i < 0 {
		return 0, false
	}
	rest := text[i+len("boot_epoch: "):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(rest[:end], 10, 64)
	return n, err == nil
}

// rebootFieldsIn reports whether a board.link event's data carries any
// key the reboot face owns (the L1/L4 negative: link events are pure
// link state).
func rebootFieldsIn(data map[string]any) bool {
	if data == nil {
		return false
	}
	for _, k := range []string{"rebooted", "reset_reason", "boot_epoch", "prev_epoch", "new_epoch"} {
		if _, ok := data[k]; ok {
			return true
		}
	}
	return false
}

// rebootCount counts board.reboot events since i (optionally only
// those whose new_epoch equals ep — ep < 0 counts all).
func (l *evLog) rebootCount(i int, ep int64) int {
	n := 0
	for _, e := range l.since(i) {
		if e.src != "board" || e.data == nil || e.data["kind"] != "board.reboot" {
			continue
		}
		if ep < 0 || num64(e.data["new_epoch"]) == float64(ep) {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------- rerr readers --

// nil-safe readers for the decoded RPCError (verdict-line renderers).
func b17Reset(r *server.RPCError) string {
	if r == nil {
		return "n/a"
	}
	return r.ResetReason
}

func b17Epoch(r *server.RPCError) string {
	if r == nil || r.BootEpoch == nil {
		return "n/a"
	}
	return strconv.FormatInt(*r.BootEpoch, 10)
}

func b17Lease(r *server.RPCError) string {
	if r == nil {
		return "n/a"
	}
	if r.LeaseState == "" {
		return "(absent)"
	}
	return r.LeaseState
}

func b17Cause(r *server.RPCError) string {
	if r == nil || r.Cause == "" {
		return "(absent)"
	}
	return r.Cause
}

func b17Seen(r *server.RPCError) string {
	if r == nil || r.LastSeenAgeMS == nil {
		return "(absent)"
	}
	return fmt.Sprintf("%dms", *r.LastSeenAgeMS)
}

// b17TailPrint renders a rendered-reply text for the transcript so the
// bracket triple ([rebooted: ... boot_epoch: N] [lease: ...]) appears
// VERBATIM: the head as before, plus the LAST 160 chars whenever a
// head-only print would cut the tail (the 2026-12-17 captures' %.240s
// cut the [lease: ...] word off the transcript; the assertions always
// checked the full text — this is the evidence-print side of that
// finding).
func b17TailPrint(text string, head int) string {
	if len(text) <= head+160 {
		return text
	}
	return fmt.Sprintf("%.*s ...[last160] %s", head, text, text[len(text)-160:])
}

// b17SSGone is the kill's hit-proof: ss -K exits 0 even on ZERO
// matched sockets, so the exit code alone says nothing (the B6 minor:
// the kills were corroborated only indirectly, by the daemon's
// ECONNABORTED lines and the L2.6 redial). Poll ss -tn for the exact
// 4-tuple (dst ip:7777, sport) — its absence within the bound proves
// the abort really landed on our conn. NOTE ss -tn prints its header
// row even with zero matches, so the test is the tuple string, not
// output emptiness.
func b17SSGone(ip, sport string) bool {
	deadline := time.Now().Add(1500 * time.Millisecond)
	for {
		out, err := exec.Command("ss", "-tn", "dst", ip, "dport", "=", ":7777", "sport", "=", ":"+sport).CombinedOutput()
		if err == nil && !strings.Contains(string(out), ip+":7777") {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// b17SSKill aborts the daemon's established conn to the board at the
// kernel level (the deterministic cable-pull; sudo -n NOPASSWD on the
// bench). The aborted socket's next read fails ECONNABORTED ->
// replclient marks the link dead -> pending ops wake with ErrDead —
// the daemon's own dead-link machinery takes it from there (the abort
// is verified downstream: a redial only follows a real death). The
// ss -tn post-verification makes the hit itself self-evident.
func b17SSKill(ip, sport string) bool {
	if ip == "" || sport == "" {
		return false
	}
	out, err := exec.Command("sudo", "-n", "ss", "-K", "dst", ip, "dport", "=", ":7777", "sport", "=", ":"+sport).CombinedOutput()
	if err != nil {
		fmt.Printf("  [ss -K %s] failed: %v %s\n", sport, err, strings.TrimSpace(string(out)))
		return false
	}
	if !b17SSGone(ip, sport) {
		out2, _ := exec.Command("ss", "-tn", "dst", ip, "dport", "=", ":7777", "sport", "=", ":"+sport).CombinedOutput()
		fmt.Printf("  [ss -K %s] NO HIT: the 4-tuple survived (ss -K exits 0 on zero matches too; ss -tn still shows): %s\n",
			sport, strings.Join(strings.Fields(string(out2)), " "))
		return false
	}
	fmt.Printf("  [ss -K %s] hit-proof: the 4-tuple is gone from ss -tn (the abort landed)\n", sport)
	return true
}

// ------------------------------------------------------------------ main --

func runB17(sock, bin, legs string) int {
	h := &harness{}
	ctx := context.Background()
	board := b17Board
	usbNode := b17USBNode
	if usbNode == "" {
		return envMissing(h, "b17", "B17_USB", "the board's USB by-id node")
	}
	if board == "" {
		return envMissing(h, "b17", "B17_BOARD", "the board's mac6")
	}
	if b17PSKFile == "" {
		return envMissing(h, "b17", "B17_PSKFILE", "the 64-hex master key file (the F finale's direct Noise dial)")
	}
	// the F finale's direct dial speaks Noise (the fw refuses
	// plaintext dials): readPSKMaster is the noise/detachleak
	// scenarios' own loader — one loader, reused; the master's VALUE
	// never travels, only the derived PSK enters the handshake
	master, merr := readPSKMaster(b17PSKFile)
	if merr != nil {
		h.check(false, merr.Error())
		return h.finish("b17")
	}
	psk, derr := replclient.DerivePSK(master[:])
	clear(master[:])
	if derr != nil {
		h.check(false, "DerivePSK: "+derr.Error())
		return h.finish("b17")
	}
	pskProvider := func(string) ([32]byte, error) { return psk, nil }

	fmt.Printf("=== watchdog seat face HIL - %s ===\n", time.Now().Format(time.RFC3339))
	fmt.Printf("board: %s (TCP via mdns; USB node %s)\n", board, usbNode)
	fmt.Printf("pskfile: %s (the F finale's direct Noise dial; the value never travels) psk_id: %s\n",
		b17PSKFile, pskIDHex(psk))
	fmt.Printf("daemon: local HEAD build %s on sock %s\n", bin, sock)
	fmt.Println("legs: L1 TWDT-reboot-reaches-the-reply (signature) / L2 unreachable (control) / L3 USB busy-never-dead (counter) / L4 the MCP seat")
	if legs != "" {
		fmt.Printf("leg selection: %s (driver iteration - the honest capture runs every leg)\n", legs)
	}

	ev := &evLog{}
	finish := func() int {
		code := h.finish("b17")
		if h.fail == 0 {
			fmt.Println("=== ALL PASS - the reboot cause, the unreachable control and the busy-never-dead counter all spoke at their faces (P0 + L1..L4 + F) ===")
			fmt.Println("VERDICT: PASS")
		} else {
			fmt.Println("VERDICT: FAIL")
		}
		return code
	}

	// ---------------- P0: prelude ----------------
	fmt.Println("\n- P0: prelude - the daemon's board row, the TCP face, the USB REPL probe -")
	c := dialAPI(h, sock, "b17")
	if c == nil {
		return finish()
	}
	defer c.close()

	_, werr, err := c.call(30*time.Second, server.Request{Type: "watch_events", Board: board})
	h.check(err == nil && werr == nil, fmt.Sprintf("P0a watch_events armed on %s (the events face from the very start): err=%v rerr=%v", board, err, werr))
	go ev.collect(c)

	res, rerr, err := c.call(15*time.Second, server.Request{Type: "list_boards"})
	var row map[string]any
	if err == nil && rerr == nil {
		if raw, ok := res["boards"].([]any); ok {
			for _, e := range raw {
				if m, ok := e.(map[string]any); ok && m["mac6"] == board {
					row = m
				}
			}
		}
	}
	h.check(row != nil, fmt.Sprintf("P0b the board row in list_boards (mac6 %s)", board))
	var endpoint string
	fwBuild := ""
	if row != nil {
		ip, _ := row["ip"].(string)
		port := int(num64(row["port"]))
		endpoint = net.JoinHostPort(ip, strconv.Itoa(port))
		fw := fmt.Sprint(row["fw"]) // "0.8.4@<build>"
		if i := strings.Index(fw, "@"); i >= 0 {
			fwBuild = fw[i+1:]
		}
		h.check(ip != "" && port == 7777,
			fmt.Sprintf("P0c the row's live TCP endpoint %s (sources=%v fw=%v lease=%v)", endpoint, row["sources"], row["fw"], row["lease"]))
	}
	if conn, derr := net.DialTimeout("tcp", endpoint, 3*time.Second); derr == nil {
		conn.Close()
		h.check(true, fmt.Sprintf("P0d the board's TCP face answers a dial at %s (dial only - no reboot)", endpoint))
	} else {
		h.check(false, fmt.Sprintf("P0d the board's TCP face answers a dial at %s: %v", endpoint, derr))
		return finish()
	}

	// the USB face, raw: the board's own by-id node carries its REPL —
	// an OBSERVER hello (never the controller slot), one eval, and a
	// re-dial proving the no-reset open+close left the epoch alone.
	// The classification split (the 2026-12-17 finding): the node
	// ABSENT from the host is a bench fact (BLOCKED — L3 gates on it,
	// the runnable legs still run); the node PRESENT but the dial or
	// hello failing is NOT a bench-absence fact — a host USB-stack or
	// replclient regression (or a wedged board) must read FAIL, loud,
	// never hide as BLOCKED.
	usbOK := false
	var epoch0 int64
	if _, serr := os.Stat(usbNode); serr != nil {
		h.note("[BLOCKED-bench] P0e the board's USB node %s is ABSENT from the host — the board's USB is not host-connected (a bench fact, not a daemon verdict); L3 blocks on this", usbNode)
	} else {
		uc, uerr := replclient.DialUSB(usbNode, replclient.DialOpts{Log: func(f string, a ...any) {
			h.note("[usb-probe] "+f, a...)
		}})
		if uerr != nil {
			h.check(false, fmt.Sprintf("P0e the USB dial on the PRESENT node %s: %s — the node exists but the open failed (NOT a bench-absence fact; a host USB-stack or replclient regression reads FAIL here, not BLOCKED)", usbNode, uerr.Error()))
		} else {
			uh, herr := uc.Hello(true, "b17-usb-probe")
			if herr != nil {
				h.check(false, fmt.Sprintf("P0e the REPL hello on the present node %s: %s — the open answered but the hello did not (the board wedged, or the replclient hello path broke: FAIL, not BLOCKED)", usbNode, herr.Error()))
			} else {
				usbOK = true
				epoch0 = int64(uh.BootEpoch)
				h.check(uh.ProtocolVer >= 11 && (fwBuild == "" || uh.FwBuild == fwBuild),
					fmt.Sprintf("P0e the REPL answers on the native CDC: protocol_ver=%d fw_build=%s chip=%s boot_epoch=%d reset=%s (observer - the slot untouched)",
						uh.ProtocolVer, uh.FwBuild, uh.Chip, uh.BootEpoch, uh.ResetReason))
				// the OBSERVER session's eval is refused at the protocol
				// face (found live on 993cb0, 2026-12-18: "observer not
				// allowed: eval") — the controller-slot contract enforced
				// raw; the controller-capable eval is L3's story (the
				// 2026-12-17 P0f premise "an observer eval returns 42"
				// was never bench-exercised — the node was absent all
				// day — and the real fw refuses it)
				_, _, eerr := uc.Eval(ctx, "return 6*7", nil, 0)
				h.check(eerr != nil && strings.Contains(eerr.Error(), "observer not allowed"),
					fmt.Sprintf("P0f the observer session's eval REFUSED at the protocol face (the controller-slot contract, raw over CDC): %v", eerr))
			}
			uc.Close()
		}
	}
	if usbOK {
		uc2, uerr2 := replclient.DialUSB(usbNode, replclient.DialOpts{})
		if uerr2 != nil {
			h.check(false, "P0g the no-reset open+close never rebooted (re-dial): "+uerr2.Error())
		} else {
			uh2, herr2 := uc2.Hello(true, "b17-usb-probe2")
			h.check(herr2 == nil && int64(uh2.BootEpoch) == epoch0,
				fmt.Sprintf("P0g the no-reset open+close never rebooted: boot_epoch %d -> %d (the ConnectUSBNoReset seam, raw)", epoch0, uh2.BootEpoch))
			uc2.Close()
		}
	}

	// ---------------- L1: the signature case ----------------
	if wantLeg(legs, "1") {
		fmt.Println("\n- L1: TWDT reboot reaches the reply - the busy loop starves the VM-task watchdog; the re-sight window classifies; the SINGLE reply speaks -")
		res, rerr, err = c.call(30*time.Second, server.Request{Type: "lease", Board: board, Holder: b17Holder})
		h.check(err == nil && rerr == nil && res["transport"] == "tcp" && res["rebooted"] == false,
			fmt.Sprintf("L1.1 lease, default route (no reboot): transport=%v rebooted=%v note=%q", res["transport"], res["rebooted"], res["transport_note"]))

		m, _, _ := c.call(30*time.Second, server.Request{Type: "op", Board: board, Holder: b17Holder, Op: "diag.stats"})
		e1, hasE1 := numField(m, "boot_epoch")
		h.check(hasE1 && e1 > 0,
			fmt.Sprintf("L1.2 the baseline epoch, straight from the board (diag.stats): boot_epoch=%.0f reset=%q", e1, strField(m, "reset_reason")))
		leg1Idx := ev.len()

		fmt.Printf("  [op] eval budget_ms=16000 code=%q (the native-call busy loop) - request sent\n", b17BusyLoop)
		t0 := time.Now()
		m, rerr1, err1 := c.call(70*time.Second, server.Request{Type: "eval", Board: board, Holder: b17Holder, Code: b17BusyLoop, BudgetMs: 16000})
		wall1 := time.Since(t0)
		var text1 string
		if rerr1 != nil {
			text1 = rerr1.Error()
		}
		h.check(err1 == nil && rerr1 != nil && m == nil,
			fmt.Sprintf("L1.3 the busy-loop eval FAILED as a structured RPCError (class %q; err=%v, m=%v) - the single reply classifies, zero subsequent calls", b17Class(rerr1), err1, m != nil))
		h.check(strings.Contains(text1, "[rebooted: true reset: task-wdt boot_epoch: ") && strings.Contains(text1, "[lease: "),
			fmt.Sprintf("L1.4 the rendered text carries the reboot triple + the lease word: %s", b17TailPrint(text1, 240)))
		rb := rerr1 != nil && rerr1.Rebooted != nil && *rerr1.Rebooted
		lsOK := rerr1 != nil && (rerr1.LeaseState == "held" || rerr1.LeaseState == "grace")
		epOK := rerr1 != nil && rerr1.BootEpoch != nil && *rerr1.BootEpoch > int64(e1)
		h.check(rb && b17Reset(rerr1) == "task-wdt" && epOK && lsOK,
			fmt.Sprintf("L1.5 the structured fields: rebooted=%v reset=%q boot_epoch=%s (base %.0f) lease=%q cause=%q",
				rb, b17Reset(rerr1), b17Epoch(rerr1), e1, b17Lease(rerr1), b17Cause(rerr1)))
		// the wall bound: the brief's <=40s was a single-cycle estimate,
		// but the daemon's own retry semantics run the eval TWICE — the
		// reply-timeout resend and the redial-once each re-send the
		// idempotent op onto the rebooted board, so the reply waits out
		// TWO full TWDT+coredump cycles (~20s each on this bench;
		// measured 38.5-41.6s). The bound below is the mechanism's true
		// cost: two cycles + the re-sight window + slack.
		h.check(wall1 > 5*time.Second && wall1 <= 50*time.Second,
			fmt.Sprintf("L1.6 the wall time request->reply %.1fs (TWO watchdog cycles — the resend-once + redial-once re-run the idempotent eval; each cycle ~20s of TWDT+coredump; MUST be <=50s)", wall1.Seconds()))

		time.Sleep(600 * time.Millisecond) // the event push ordering drain
		var ep1 int64 = -1
		if rerr1 != nil && rerr1.BootEpoch != nil {
			ep1 = *rerr1.BootEpoch
		}
		taskWdt := true
		linkCarries := false
		for _, e := range ev.since(leg1Idx) {
			if e.src != "board" || e.data == nil {
				continue
			}
			switch e.data["kind"] {
			case "board.reboot":
				if strField(e.data, "reset_reason") != "task-wdt" {
					taskWdt = false
				}
			case "link":
				if rebootFieldsIn(e.data) {
					linkCarries = true
				}
			}
		}
		h.check(ev.rebootCount(leg1Idx, ep1) == 1,
			fmt.Sprintf("L1.7 exactly ONE board.reboot event for the reply's epoch %s (fired by noteBootSighting - the sole reboot authority; %d total in the window)",
				b17Epoch(rerr1), ev.rebootCount(leg1Idx, -1)))
		h.check(taskWdt, "L1.8 every board.reboot event in the window is a task-wdt reboot")
		h.check(!linkCarries, "L1.9 no board.link event carries a reboot field (board.link is pure link state)")

		_, _, _ = c.call(15*time.Second, server.Request{Type: "release", Board: board, Holder: b17Holder})
	}

	// ---------------- L2: the control case (unreachable) ----------------
	if wantLeg(legs, "2") {
		fmt.Println("\n- L2: unreachable, the control case - the paced eval out on the warm link; the kernel-level cable-pull kills the link under it twice; the board stays healthy; the window settles the cause/lease shape -")
		// the FORCED TCP route (found live on the dual-source board,
		// 2026-12-18 attempt-1): right after L1's reboot churn the mdns
		// source lapses (~30s) while the USB lane stays fresh, so a
		// default lease routes over USB and this leg's kill machinery
		// has no TCP 4-tuple to target. The leg's premise is a
		// TCP-routed lease (the cable-pull is the TCP story) — say it
		// explicitly, on every board (on a TCP-only board the forced
		// route is the default route, unchanged).
		res, rerr, err = c.call(30*time.Second, server.Request{Type: "lease", Board: board, Holder: b17Holder, Transport: "tcp"})
		h.check(err == nil && rerr == nil && res["transport"] == "tcp" && res["rebooted"] == false,
			fmt.Sprintf("L2.1 lease, FORCED TCP route (the leg's premise - the kill machinery targets the TCP 4-tuple): transport=%v rebooted=%v", res["transport"], res["rebooted"]))
		m, _, _ := c.call(30*time.Second, server.Request{Type: "op", Board: board, Holder: b17Holder, Op: "diag.stats"})
		e2pre, hasE2 := numField(m, "boot_epoch")
		h.check(hasE2 && e2pre > 0, fmt.Sprintf("L2.2 the leg's entry epoch: boot_epoch=%.0f (the link is warm - the op rode it)", e2pre))
		mwm, rw, ew := c.call(30*time.Second, server.Request{Type: "eval", Board: board, Holder: b17Holder, Code: `return "warm"`})
		h.check(ew == nil && rw == nil && strField(mwm, "value") == "warm",
			fmt.Sprintf("L2.3 the warm-up eval crossed fine (value=%q) - the daemon<->board link is live", strField(mwm, "value")))

		// the warm 4-tuple, located before anything disturbs it
		ip := ""
		if row != nil {
			ip, _ = row["ip"].(string)
		}
		sport, ok := sportOfConn(ip)
		h.check(ok, fmt.Sprintf("L2.4 the daemon's warm 4-tuple located: host:%s -> %s:7777", sport, ip))

		leg2Idx := ev.len()
		// The control case: a pure link death under an in-flight op,
		// with the board HEALTHY throughout (the paced eval — the
		// sanctioned wait, NOT the busy loop: a board that reboots
		// under the op is classified rebooted, found live — that is
		// L1's story, not this one). The deterministic cable-pull is
		// the kernel-level socket abort ss -K (verified live: the
		// aborted socket's next read fails ECONNABORTED, replclient
		// marks the link dead, pending ops wake ErrDead): kill the
		// warm 4-tuple UNDER the eval (death #1 — the daemon redials
		// ~ms later, a redial only follows a real death), then kill
		// the redial's fresh conn too (death #2). Found live (the
		// mechanism, this bench): the kills are SILENT to the board,
		// so its controller slot wedges until its own keepalive
		// frees it (~6-8s) — the redial's hello and the re-sight
		// window's dial rounds all face the wedged slot, nothing
		// recovers, no crossing completes, and the verdict settles
		// through the agentFail compose (the unit-proven shape of
		// TestBoardOpStreamResightTimeoutIsUnreachable) on the plain
		// cause/lease shape — a taxonomy cause ("dial failed" with a
		// live mdns source, "source gone" when the source lapsed
		// mid-window — the post-L1-reboot timing; both observed
		// live), unreachable, never a reboot verdict.
		// Earlier variants were probed live and dropped honestly,
		// recorded in the task report: the registry-pin route never
		// touches a LEASED op's crossing (the lease's route truth is
		// captured at grant time and decides every redial and the
		// window's dial — the pin only re-seams the supervisor), and
		// a silently blackholed 4-tuple lingers as a persist-mode
		// zombie (the daemon's keepalive-sweep pings keep unacked
		// data flowing and suspend the kernel verdict).
		type evalOut struct {
			m    map[string]any
			rerr *server.RPCError
			err  error
			wall time.Duration
		}
		ch := make(chan evalOut, 1)
		fmt.Printf("  [op] eval budget_ms=16000 code=%q - the paced eval goes out on the warm link\n", "for i=1,3 do bench.events.next(3000) end ...")
		t0 := time.Now()
		go func() {
			m, rerr, err := c.call(70*time.Second, server.Request{Type: "eval", Board: board, Holder: b17Holder, Code: b17WaitEval, BudgetMs: 16000})
			ch <- evalOut{m: m, rerr: rerr, err: err, wall: time.Since(t0)}
		}()
		time.Sleep(500 * time.Millisecond) // the request lands + is ACKed; the board paces

		// death #1: the kernel-level abort of the warm 4-tuple under
		// the in-flight op
		kill1 := b17SSKill(ip, sport)
		h.check(kill1, fmt.Sprintf("L2.5 the cable-pull #1: ss -K the warm 4-tuple (host:%s -> %s:7777) under the in-flight eval", sport, ip))

		// the daemon redials (~ms — a redial only follows a real
		// death) and resends the eval on the fresh conn; locate it
		sport2, ok2 := "", false
		for i := 0; i < 100 && !ok2; i++ {
			time.Sleep(50 * time.Millisecond)
			if s2, k2 := sportOfConn(ip); k2 && s2 != sport {
				sport2, ok2 = s2, true
			}
		}
		h.check(ok2, fmt.Sprintf("L2.6 the daemon REDIALED after death #1 (fresh 4-tuple host:%s -> %s:7777 - the ErrDead path: the daemon only redials a dead link; the board's controller slot wedges on the silent kill, holding the redial's hello)", sport2, ip))

		// death #2: the abort of the redial's conn. Found live: after
		// the SILENT kill #1 the board's controller slot stays wedged
		// (ss -K never tells the peer — the board frees it only via
		// its own keepalive, ~6-8s), so the redial's hello cannot
		// complete and the op never re-delivers; whether the kill
		// lands on the held hello or a would-be resent op, attempt-1
		// cannot complete a second crossing — warmController returns
		// errUnreachable and boardOpStream enters the re-sight window
		// (the attempt>0 arm), whose dial rounds face the same wedged
		// slot until the board's keepalive frees it; the dial-through
		// then sights the same epoch and the verdict settles on the
		// plain cause/lease shape. The 600ms wait keeps the kill
		// deterministic regardless of hello speed.
		var kill2 bool
		if ok2 {
			time.Sleep(600 * time.Millisecond)
			kill2 = b17SSKill(ip, sport2)
		}
		h.check(kill2, fmt.Sprintf("L2.7 the cable-pull #2: ss -K the redial's fresh 4-tuple (host:%s) - the second death; no crossing recovers, the window decides", sport2))

		if kill2 {
			out := <-ch
			text2 := ""
			if out.rerr != nil {
				text2 = out.rerr.Error()
			}
			h.check(out.err == nil && out.rerr != nil,
				fmt.Sprintf("L2.8 the paced eval FAILED as a structured RPCError (the link died under it twice; err=%v, value=%v): %.200s",
					out.err, strField(out.m, "value"), text2))
			// the brief's shape, asserted on the STRUCTURED fields
			// (the seat's structured reading — the agentFail compose,
			// unit-proven in TestBoardOpStreamResightTimeoutIsUnreachable,
			// on the real bench): rebooted ABSENT, a taxonomy cause,
			// last_seen present, the lease word present — and the
			// rendered text never a reboot verdict. The cause VALUE is
			// entry-path and source-freshness dependent (boardOpCause,
			// the four-value taxonomy) — both values observed live on
			// this bench, both honest: "dial failed" (the redial and
			// the window's dial rounds face the board's wedged
			// controller slot — "endpoint did not answer within the
			// bounded attempts"), and "source gone" (the mdns source
			// lapsed mid-window — the post-L1-reboot timing; "no live
			// discovery source; refused with zero dial"). The invariant
			// the seat promises: a taxonomy value present, NEVER a
			// reboot verdict
			noRebo := out.rerr != nil && out.rerr.Rebooted == nil && !strings.Contains(text2, "rebooted:")
			causeOK := false
			for _, c := range []string{"source gone", "dial failed", "link dead", "arbitration"} {
				if out.rerr != nil && out.rerr.Cause == c {
					causeOK = true
				}
			}
			seen2 := out.rerr != nil && out.rerr.LastSeenAgeMS != nil
			ls2 := out.rerr != nil && (out.rerr.LeaseState == "held" || out.rerr.LeaseState == "grace")
			h.check(noRebo && causeOK && seen2 && ls2,
				fmt.Sprintf("L2.9 the unreachable shape: NO rebooted field (rebooted=%v), cause=%q, last_seen=%s, lease=%q - never a reboot verdict",
					out.rerr != nil && out.rerr.Rebooted != nil, b17Cause(out.rerr), b17Seen(out.rerr), b17Lease(out.rerr)))
			h.check(out.wall <= 55*time.Second,
				fmt.Sprintf("L2.10 the wall time %.1fs (the two deaths + the redial + the re-sight window rounds; MUST be <=55s)", out.wall.Seconds()))

			time.Sleep(600 * time.Millisecond) // the event push ordering drain
			h.check(ev.rebootCount(leg2Idx, -1) == 0,
				fmt.Sprintf("L2.11 NO board.reboot event in the whole leg - the board never rebooted (the control case; %d events)", ev.rebootCount(leg2Idx, -1)))
			// the flap heals under the op (the la loop's ticks skip
			// while the op runs, and the window's dial-through can
			// leave the link warm) — NO link event at all is the
			// honest common case; if one fired, it must be pure link
			// state
			linkCarries2 := false
			for _, e := range ev.since(leg2Idx) {
				if e.src == "board" && e.data != nil && e.data["kind"] == "link" && rebootFieldsIn(e.data) {
					linkCarries2 = true
				}
			}
			h.check(!linkCarries2, "L2.12 any board.link event in the leg carries NO reboot field (pure link state; none firing is the common case - the flap healed)")
		} else {
			h.check(false, "L2.8..L2.12 skipped: the cable-pull kills never landed")
		}

		// cleanup: release, re-lease, and one op to prove the board
		// healthy and the epoch UNMOVED - the control case ends with
		// the board fine. The op retries briefly: the killed sockets'
		// board-side halves can wedge the controller slot until the
		// board's own keepalive self-release frees it (the b5t8/b5t10
		// measurements).
		_, _, _ = c.call(30*time.Second, server.Request{Type: "release", Board: board, Holder: b17Holder})
		// the same FORCED TCP route as L2.1 (the recovery's story: the
		// TCP route again — on a dual-source board the default may sit
		// on USB while the mdns source re-arms)
		res, rerr, err = c.call(30*time.Second, server.Request{Type: "lease", Board: board, Holder: b17Holder, Transport: "tcp"})
		h.check(err == nil && rerr == nil && res["transport"] == "tcp",
			fmt.Sprintf("L2.13 the recovery re-lease, forced TCP route: transport=%v (the route again)", res["transport"]))
		var e2post float64 = -1
		for i := 0; i < 12; i++ {
			m, _, _ = c.call(30*time.Second, server.Request{Type: "op", Board: board, Holder: b17Holder, Op: "diag.stats"})
			if e, okE := numField(m, "boot_epoch"); okE && e > 0 {
				e2post = e
				break
			}
			h.note("diag.stats retry %d (the killed sockets' board-side zombie slots freeing: the retrans abort / the fresh RST)", i+1)
			time.Sleep(2 * time.Second)
		}
		h.check(e2post == e2pre,
			fmt.Sprintf("L2.14 the epoch UNCHANGED across the whole leg: %.0f -> %.0f (the board never rebooted - the control case; the route recovered)", e2pre, e2post))
		_, _, _ = c.call(15*time.Second, server.Request{Type: "release", Board: board, Holder: b17Holder})
	}

	// ---------------- L3: the counter case (USB) ----------------
	if wantLeg(legs, "3") && usbOK {
		fmt.Println("\n- L3: USB busy-never-dead, never reset - the legal long wait under the USB lease; the loop never touches the board -")
		leg3Idx := ev.len()
		res, rerr, err = c.call(40*time.Second, server.Request{Type: "lease", Board: board, Holder: b17Holder, Transport: "usb"})
		h.check(err == nil && rerr == nil && res["transport"] == "usb" && res["rebooted"] == false,
			fmt.Sprintf("L3.1 the USB lease, no-reset open: transport=%v rebooted=%v note=%q (the ConnectUSBNoReset seam at the lease face)", res["transport"], res["rebooted"], res["transport_note"]))
		m, _, _ := c.call(30*time.Second, server.Request{Type: "op", Board: board, Holder: b17Holder, Op: "diag.stats"})
		e3pre, hasE3 := numField(m, "boot_epoch")
		h.check(hasE3 && e3pre > 0, fmt.Sprintf("L3.2 the entry epoch over USB: boot_epoch=%.0f", e3pre))

		fmt.Printf("  [op] eval budget_ms=16000 code=%q (the sanctioned wait) - request sent\n", b17WaitEval)
		// the L3.5 window starts AT the eval (the plan's wording:
		// "during/after: zero board.link{down}"): the lease-time route
		// switch tcp->usb on a dual-source board closes the old TCP
		// link — an honest down/up pair BEFORE the eval (noted below,
		// not the supervision loop touching a busy board)
		leaseTime3 := ev.since(leg3Idx)
		eval3Idx := ev.len()
		t0 := time.Now()
		m, rerr3, err3 := c.call(70*time.Second, server.Request{Type: "eval", Board: board, Holder: b17Holder, Code: b17WaitEval, BudgetMs: 16000})
		wall3 := time.Since(t0)
		h.check(err3 == nil && rerr3 == nil && strField(m, "value") == "usb-busy-alive",
			fmt.Sprintf("L3.3 the LEGAL ~9s wait SUCCEEDED under the USB lease (value=%q, %.1fs) - the board busy but alive", strField(m, "value"), wall3.Seconds()))
		h.check(wall3 >= 7*time.Second && wall3 <= 30*time.Second,
			fmt.Sprintf("L3.4 the eval actually waited (wall %.1fs - the sanctioned pacing, not a fast path)", wall3.Seconds()))

		for _, e := range leaseTime3 {
			if e.src == "board" && e.data != nil && e.data["kind"] == "link" && strField(e.data, "state") == "down" {
				h.note("L3 lease-time board.link{down}: the route switch closing the old TCP link, BEFORE the eval (the dual-source board's honest shape - disclosed, not the loop touching a busy board)")
				break
			}
		}
		time.Sleep(600 * time.Millisecond)
		down3, _ := ev.waitKind(eval3Idx, "link", 6*time.Second)
		h.check(down3.data == nil || strField(down3.data, "state") != "down",
			fmt.Sprintf("L3.5 NO board.link{down} DURING or AFTER the eval (busy != dead: the loop's ticks skipped while the op ran; first link event since the eval=%v)", down3.data))
		h.check(ev.rebootCount(leg3Idx, -1) == 0,
			fmt.Sprintf("L3.6 NO board.reboot event - the loop never reset the board (%d events)", ev.rebootCount(leg3Idx, -1)))
		m, _, _ = c.call(30*time.Second, server.Request{Type: "op", Board: board, Holder: b17Holder, Op: "diag.stats"})
		e3post, hasE3p := numField(m, "boot_epoch")
		h.check(hasE3p && e3post == e3pre,
			fmt.Sprintf("L3.7 boot_epoch UNCHANGED across the whole leg: %.0f -> %.0f (the no-reset seams + the supervision redial never rebooted it)", e3pre, e3post))
		_, rrel, erel := c.call(15*time.Second, server.Request{Type: "release", Board: board, Holder: b17Holder})
		h.check(erel == nil && rrel == nil, "L3.8 the USB lease released cleanly")
	} else if wantLeg(legs, "3") && !usbOK {
		// per the task rule (board-face unavailability): BLOCKED with
		// the capture when the USB face is a BENCH ABSENCE (node not
		// host-connected); a present-but-broken node already read FAIL
		// at P0e — the two classifications stay split
		fmt.Println("\n- L3: BLOCKED - the P0 USB probe found the board's USB face unavailable (a bench fact, not a daemon verdict; see the P0e/P0g lines) -")
		h.note("L3 BLOCKED: the board's USB node is absent from the host (bench-side) — the USB busy-never-dead leg could not run (a present-but-failing node reads FAIL at P0e, not this)")
	}

	// ---------------- L4: the seat case (MCP) ----------------
	if wantLeg(legs, "4") {
		fmt.Println("\n- L4: the MCP seat - run_lua's error text IS the rendered reply (the agent's own face) -")
		mcp, mcpR, mcpW := startB6MCP(h, bin, sock, "")
		if mcp == nil {
			return finish()
		}
		defer mcp.kill("mcp child")
		cl := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "b17-seat", Version: "1.0"},
			&mcpsdk.ClientOptions{
				ResourceUpdatedHandler: func(_ context.Context, _ *mcpsdk.ResourceUpdatedNotificationRequest) {},
				ToolListChangedHandler: func(context.Context, *mcpsdk.ToolListChangedRequest) {},
			})
		b := &b6Client{h: h}
		cs, cerr := cl.Connect(ctx, &mcpsdk.IOTransport{Reader: mcpR, Writer: mcpW}, nil)
		if cerr != nil {
			h.check(false, "L4.0 MCP initialize over the child's stdio pipes: "+cerr.Error())
			return finish()
		}
		b.cs = cs
		si := cs.InitializeResult()
		h.check(si != nil && si.ServerInfo.Name == "xuansi",
			fmt.Sprintf("L4.0 the seat handshake: server=%s version=%s", initField(si, "name"), initField(si, "ver")))

		m, text, isErr, ok := b.call(ctx, 30*time.Second, "xuansi_lease", map[string]any{"board": board, "holder": b17SeatHld})
		// the default route is the daemon's truth on a dual-source
		// board (tcp when the mdns source is fresh, usb when L2's churn
		// lapsed it — both observed live, 2026-12-18); the L4 story (the
		// seat's single reply carrying the reboot triple) is
		// route-agnostic, so the check accepts either live route
		h.check(ok && !isErr && (m["transport"] == "tcp" || m["transport"] == "usb") && m["rebooted"] == false,
			fmt.Sprintf("L4.1 the seat's lease (the default route - tcp on a TCP-only board, either live route on a dual-source board): transport=%v rebooted=%v", m["transport"], m["rebooted"]))

		fmt.Printf("  [seat] xuansi_run_lua budget_ms=16000 code=%q - the call goes out\n", b17BusyLoop)
		t0 := time.Now()
		m, text, isErr, ok = b.call(ctx, 70*time.Second, "xuansi_run_lua",
			map[string]any{"board": board, "holder": b17SeatHld, "code": b17BusyLoop, "budget_ms": 16000})
		wall4 := time.Since(t0)
		h.check(ok && isErr && strings.Contains(text, "[rebooted: true reset: task-wdt boot_epoch: ") && strings.Contains(text, "[lease: "),
			fmt.Sprintf("L4.2 the SEAT's single reply: a tool error whose text carries the reboot triple + the lease word: %s", b17TailPrint(text, 240)))
		ep4, epOK := epochFromText(text)
		// same mechanism bound as L1.6: the seat's run_lua rides the
		// same eval path (two reboot cycles before the reply)
		h.check(epOK && wall4 <= 50*time.Second,
			fmt.Sprintf("L4.3 the seat's wall time %.1fs (MUST be <=50s - two reboot cycles, the same L1.6 mechanism; the reply's boot_epoch=%d)", wall4.Seconds(), ep4))

		// the events ring at the seat: exactly one board.reboot for
		// the reply's epoch. The WHOLE 10s window is polled — no
		// first-hit break (the B6 minor: a same-epoch repeat reboot
		// landing after an early successful poll would have been
		// missed); the count that decides is the FINAL poll's (the
		// ring's widest view), with the running max catching any
		// mid-window excess.
		forIdx, seatTotal, maxSeen := 0, -1, 0
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			m, _, _, ok = b.call(ctx, 15*time.Second, "xuansi_events_recent",
				map[string]any{"board": board, "source_prefix": "board", "limit": 50})
			if !ok || m == nil {
				continue
			}
			forIdx, seatTotal = 0, 0
			if raw, ok2 := m["events"].([]any); ok2 {
				seatTotal = len(raw)
				for _, e := range raw {
					em, ok3 := e.(map[string]any)
					if !ok3 {
						continue
					}
					d, ok4 := em["data"].(map[string]any)
					if ok4 && d["kind"] == "board.reboot" && (!epOK || num64(d["new_epoch"]) == float64(ep4)) {
						forIdx++
					}
				}
			}
			if forIdx > maxSeen {
				maxSeen = forIdx
			}
			time.Sleep(300 * time.Millisecond)
		}
		h.check(forIdx == 1 && maxSeen == 1,
			fmt.Sprintf("L4.4 the events ring at the seat: exactly ONE board.reboot for the reply's epoch across the whole poll window (final=%d max=%d for epoch %d; %d board events total)",
				forIdx, maxSeen, ep4, seatTotal))

		// ---------------- F: the finale ----------------
		fmt.Println("\n- F: the finale - the board's TCP face returns after the TWDT reboot; the bench ends clean -")
		okF, last := pollUntil(1*time.Second, 90*time.Second, func() (bool, string) {
			conn, derr := net.DialTimeout("tcp", endpoint, 2*time.Second)
			if derr == nil {
				conn.Close()
				return true, "TCP face back"
			}
			return false, "still down (the wifi auto-reconnect window)"
		})
		h.check(okF, fmt.Sprintf("F.1 the board's TCP face came back after L4's reboot (%s)", last))
		_, _, _, _ = b.call(ctx, 30*time.Second, "xuansi_release", map[string]any{"board": board, "holder": b17SeatHld})
		// the direct dial speaks Noise now (the fw refuses plaintext):
		// DialTCPNoise with the B17_PSKFILE-derived provider — the
		// 6s handshake bound keeps a silent board from hanging the
		// finale (its kernel answers keepalive; only the deadline
		// ends the wait)
		if fc, fderr := replclient.DialTCPNoise(endpoint, replclient.DialOpts{HandshakeTimeout: 6 * time.Second}, "b17-final", pskProvider); fderr == nil {
			if fh, fherr := fc.Hello(true, "b17-final"); fherr == nil {
				h.check(fh.BootEpoch > 0 && (!epOK || int64(fh.BootEpoch) == ep4) && fh.ResetReason == "task-wdt",
					fmt.Sprintf("F.2 the final observer hello: boot_epoch=%d (the L4 reply's) reset_reason=%q fw_build=%s - the bench ends clean",
						fh.BootEpoch, fh.ResetReason, fh.FwBuild))
			} else {
				h.check(false, "F.2 the final observer hello: "+fherr.Error())
			}
			fc.Close()
		} else {
			h.check(false, "F.2 the final observer dial: "+fderr.Error())
		}
		cs.Close()
	}

	return finish()
}

// b17Class reads the reply's error class ("" when the reply was not an
// RPCError).
func b17Class(r *server.RPCError) string {
	if r == nil {
		return ""
	}
	return r.Class
}
