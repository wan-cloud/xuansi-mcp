package main

// spawn.go — the client-side auto-spawn: every daemon-client entry
// (dialDaemon for the CLI commands, runMCP for the agent face) first
// guarantees a daemon is listening on the socket — dial through; not
// listening → spawn a DETACHED `xuansi serve` against the same socket
// and retry the dial until it answers. Being the single instance is
// the serve's own guarantee: serve holds an OS lock on a lock file
// beside the socket (internal/instancelock) for its whole lifetime
// and never serves without it. The spawner adds only an advisory hint
// on the same lock: before spawning it takes one non-blocking look —
// held → do not spawn, re-probe every retry tick and spawn the moment
// the lock frees; taken → hold it across startServe's synchronous
// section and release at its return (the child neither inherits the
// lock nor keeps the descriptor); undetermined → spawn anyway: the
// spawner fails OPEN exactly where the serve fails CLOSED. Drop the
// hint and the single-instance guarantee still stands — it comes from
// the serve's lock, not from the spawner; the hint only avoids serves
// a live holder already excludes.
//
// The spawned serve's stdout AND stderr append to
// paths.StateDir()/serve.log — NEVER the client's stdio: the MCP face
// rides stdout, so one stray serve banner in the parent's stream
// would corrupt the protocol. Each spawn first rotates an oversize
// serve.log onto serve.log.1 (two generations, ~8 MiB bound — see
// serveLogMaxBytes), so the append-only log never grows unbounded.

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"xuansi/internal/instancelock"
	"xuansi/internal/paths"
	"xuansi/internal/server"
)

const (
	// serveLogName is the spawned daemon's log file under StateDir().
	serveLogName = "serve.log"
	// serveLogMaxBytes is the spawn-time rotation cap: a serve.log at
	// or past 4 MiB is rotated onto serve.log.1 before the handle is
	// opened, bounding the log at two generations (~8 MiB) so an
	// append-only file cannot grow unbounded across months of spawns.
	serveLogMaxBytes int64 = 4 * 1024 * 1024
	// serveLogTailLines is how many log lines the retry-deadline
	// error quotes.
	serveLogTailLines = 5
	// spawnMaxPerCall bounds the serves one ensureDaemon call may
	// start (the first spawn plus two respawns): one respawn covers a
	// serve that waited out a held lock and lost, a second covers it
	// happening twice; more only adds noise, never recovery.
	spawnMaxPerCall = 3
	// handoffProbeTimeout bounds one version-probe round-trip on the
	// already-open daemon connection (daemon_info / shutdown_if_idle).
	handoffProbeTimeout = 1 * time.Second
	// handoffPollEvery / handoffPollFor bound the post-handoff wait
	// for the socket to close (the old daemon's graceful shutdown
	// removes it).
	handoffPollEvery = 50 * time.Millisecond
	handoffPollFor   = 2 * time.Second
)

// Test seams (package vars; this package's tests never run parallel):
// serveSpawn builds the spawn command, spawnDial is the liveness
// probe, spawnStateDir resolves the serve.log directory (production:
// paths.StateDir; tests inject a sandbox so they never touch the real
// user state dir on any OS), spawnRetryOnStartErr decides whether a
// failed Start is worth one plainer retry (set by spawn_windows.go —
// a kill-on-close job denied the first attempt's breakaway; nil
// elsewhere), spawnRetryEvery/spawnRetryFor bound the post-spawn
// retry loop (defaults: 100ms cadence, 10s window).
var (
	serveSpawn           func(sock, logPath string) *exec.Cmd = buildServeCmd
	spawnDial            func(path string) (net.Conn, error)  = dialUnix
	spawnStateDir                                             = paths.StateDir
	spawnRetryOnStartErr func(startErr error) bool
	spawnRetryEvery      = 100 * time.Millisecond
	spawnRetryFor        = 10 * time.Second
	// spawnExpectedVersion is the version the handoff compares the
	// running daemon against (production: this binary's Version; the
	// dev string and "" stand the version face DOWN — a mismatch
	// check is meaningless without a pinned version).
	spawnExpectedVersion = func() string { return Version }
)

// ensureBeforeDial is the wiring seam: dialDaemon and runMCP call
// through it, so existing CLI/MCP tests no-op it instead of really
// spawning a serve on their dial-failure paths (preflight rule).
var ensureBeforeDial func(sockPath string) error = ensureDaemon

// dialUnix is the real liveness probe behind the spawnDial seam.
func dialUnix(path string) (net.Conn, error) { return net.Dial("unix", path) }

// buildServeCmd is the serveSpawn default: the first spawn attempt.
func buildServeCmd(sock, logPath string) *exec.Cmd {
	return buildServeCmdAttempt(sock, logPath, 0)
}

// buildServeCmdAttempt is the default serveSpawn (attempt 0) and its
// own retry rebuild (attempt 1 — the windows no-breakaway retry):
// re-exec this binary as `serve --sock <sock>`, detached per the
// attempt (see spawn_windows.go), with stdout AND stderr appended to
// the same serve.log handle. The stdio redirect is unconditional —
// a spawned serve must never inherit the client's stdout, where MCP
// traffic may be flowing.
func buildServeCmdAttempt(sock, logPath string, attempt int) *exec.Cmd {
	exe, err := os.Executable()
	if err != nil {
		exe = "" // Start() fails with "exec: no command"; ensureDaemon wraps it
	}
	cmd := exec.Command(exe, "serve", "--sock", sock)
	out := openServeLog(logPath)
	cmd.Stdout = out
	cmd.Stderr = out
	detach(cmd, attempt)
	return cmd
}

// startServe builds (through the serveSpawn seam) and starts the
// spawn command; when the platform's spawnRetryOnStartErr classifies
// the Start error as survivable by a plainer command (windows: the
// parent's kill-on-close job refused the first attempt's
// CREATE_BREAKAWAY_FROM_JOB), it retries ONCE through rebuild —
// attempt 1 carries the plain detach flags. The failed attempt's
// serve-log handles are closed before rebuilding; a second failure
// surfaces with the rebuild's error. The rebuild leg bypasses the
// serveSpawn seam deliberately: an overridden seam is a test's
// stand-in, and only attempt 0 runs through it. The started cmd is
// reaped fire-and-forget (reapSpawnedServe) — on this path the exit
// result is nobody's business.
func startServe(sockPath, logPath string, rebuild func(sock, logPath string, attempt int) *exec.Cmd) (*exec.Cmd, error) {
	return startServeWithReaper(sockPath, logPath, rebuild, reapSpawnedServe)
}

// startServeWithReaper is startServe's body with the post-Start
// reaper as a parameter: startServe passes the fire-and-forget
// reapSpawnedServe, while the spawner gate passes the exit-reporting
// reaper whose Wait result feeds the respawn decision.
func startServeWithReaper(sockPath, logPath string, rebuild func(sock, logPath string, attempt int) *exec.Cmd, reap func(*exec.Cmd)) (*exec.Cmd, error) {
	cmd := serveSpawn(sockPath, logPath)
	err := cmd.Start()
	if err == nil || spawnRetryOnStartErr == nil || !spawnRetryOnStartErr(err) {
		if err == nil {
			reap(cmd)
		}
		return cmd, err
	}
	closeServeLogHandles(cmd)
	cmd = rebuild(sockPath, logPath, 1)
	if err := cmd.Start(); err != nil {
		closeServeLogHandles(cmd)
		return cmd, err
	}
	reap(cmd)
	return cmd, nil
}

// spawnUnderHint is the spawner gate's only spawn entry. A nil hint
// only means this spawn runs without the advisory lock (the lock file
// is missing, or its state was undetermined — the spawner fails
// open); it is not a second code path: with or without a hint the
// spawn runs through the same exit-reporting startServe, so the
// child's exit result is always observed. A non-nil hint is held only
// across startServe's synchronous section and released at its return
// (one deferred, nil-safe release covering success, a Start failure,
// and a failed rebuild — never held across a wait point). done
// receives the child's Wait result once, after it exits (buffered 1);
// it never receives when Start failed.
func spawnUnderHint(hint *instancelock.Lock, sockPath, logPath string) (cmd *exec.Cmd, done <-chan error, err error) {
	defer hint.Release()
	ch := make(chan error, 1)
	cmd, err = startServeWithReaper(sockPath, logPath, buildServeCmdAttempt, func(spawned *exec.Cmd) {
		go func() { ch <- spawned.Wait() }()
	})
	return cmd, ch, err
}

// reapSpawnedServe parks a background Wait on a spawn that actually
// started (a review minor): the serve is detached and outlives its
// spawner, but a LONG-LIVED client — an `xuansi mcp` session parked
// for hours — would otherwise hold the serve's corpse as a zombie from
// the moment it dies (idle exit included) until the client itself
// exits, because nothing ever Waits a cmd ensureDaemon drops on the
// floor. The goroutine is fire-and-forget by design: this reaper
// never reports the exit result — startServe's direct callers have no
// consumer for it — while every spawn through the gate runs under the
// exit-reporting reaper instead. A cmd whose Start failed never gets
// here — no process, nothing to reap.
func reapSpawnedServe(cmd *exec.Cmd) {
	go func() { _ = cmd.Wait() }()
}

// closeServeLogHandles closes the parent's copies of a spawn
// command's serve-log handles — after a successful Start the child
// holds its own, and after a failed Start they were never inherited.
func closeServeLogHandles(cmd *exec.Cmd) {
	if f, ok := cmd.Stdout.(*os.File); ok {
		f.Close()
	}
	if f, ok := cmd.Stderr.(*os.File); ok && cmd.Stdout != cmd.Stderr {
		f.Close()
	}
}

// openServeLog opens logPath O_APPEND|O_CREATE (making its directory
// first, and rotating an oversize previous generation out of the way —
// see serveLogMaxBytes). If the open fails it degrades to os.DevNull
// — still never the parent's stdio — and says so on stderr: a daemon
// without a log is better than no daemon, and an inherited stdout is
// never acceptable. A rotation failure is even softer: the warning is
// logged and the open proceeds in place (see rotateServeLogIfOversize).
func openServeLog(logPath string) *os.File {
	dir := filepath.Dir(logPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		slog.Warn("spawn: cannot create the serve log directory; spawned output goes to devnull", "dir", dir, "err", err)
		return devNullWritable()
	}
	if err := rotateServeLogIfOversize(logPath, serveLogMaxBytes); err != nil {
		slog.Warn("spawn: serve log rotation failed; appending in place", "path", logPath, "err", err)
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		slog.Warn("spawn: cannot open the serve log; spawned output goes to devnull", "path", logPath, "err", err)
		return devNullWritable()
	}
	return f
}

// rotateServeLogIfOversize moves logPath onto logPath+".1" once it has
// reached maxBytes — exactly two generations on disk (the active file
// plus one backup), the old backup replaced by the newer generation.
// The removal before the rename is the Windows discipline (os.Rename
// refuses to overwrite an existing destination there); a non-positive
// maxBytes, a missing log, or an under-cap log is a no-op. The error
// return is advisory: the caller only warns and appends in place, so
// a rotation problem can never block or break a spawn.
func rotateServeLogIfOversize(logPath string, maxBytes int64) error {
	if maxBytes <= 0 {
		return nil
	}
	fi, err := os.Stat(logPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Size() < maxBytes {
		return nil
	}
	bak := logPath + ".1"
	if err := os.Remove(bak); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(logPath, bak)
}

// devNullWritable opens os.DevNull for writing; it panics on failure
// because there is no honest fallback left — inheriting the client's
// stdio is exactly the corruption this path exists to prevent.
func devNullWritable() *os.File {
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		panic(fmt.Sprintf("xuansi: cannot open %s: %v", os.DevNull, err))
	}
	return f
}

// spawnGate is the spawn state of one ensureDaemon call: what it has
// started, what is in flight, the last reaped exit, and what the
// instance-lock probes saw. The retry loop asks it one question per
// tick — spawn, or wait — and the advisory lock it hands to a spawn
// is never held across a wait.
type spawnGate struct {
	sock     string
	logPath  string
	spawns   int          // serves this call started (bounded by spawnMaxPerCall)
	child    *exec.Cmd    // this call's in-flight serve (nil once reaped, or before the first spawn)
	done     <-chan error // the in-flight serve's Wait result
	lastExit int          // the exit code of the last reaped serve
	held     bool         // the last probe saw the lock held
	waiting  bool         // inside the held wait (the Info line logs once per entry)
}

// reap harvests a previous serve's exit without blocking: once the
// child's Wait result has arrived, the exit code is recorded and the
// in-flight slot is freed.
func (g *spawnGate) reap() {
	if g.done == nil {
		return
	}
	select {
	case werr := <-g.done:
		g.lastExit = exitCodeOf(g.child, werr)
		g.child = nil
	default:
	}
}

// probe takes one non-blocking look at the instance lock: every probe
// refreshes the held flag; entering the held wait from not-waiting
// logs one line naming the holder (a later re-entry logs again), and
// a not-held probe leaves the wait state. The taken hint is returned
// for the caller to hold across startServe (nil when the lock file is
// missing or its state is undetermined).
func (g *spawnGate) probe() (*instancelock.Lock, bool) {
	hint, err := instancelock.Probe(g.sock)
	held := err != nil && errors.Is(err, instancelock.ErrHeld)
	g.held = held
	if held {
		if !g.waiting {
			g.waiting = true
			attrs := []any{"sock", g.sock, "lock", instancelock.LockPath(g.sock)}
			if holder := instancelock.ReadHolder(g.sock); holder.OK {
				attrs = append(attrs, "pid", holder.PID)
			} else {
				attrs = append(attrs, "holder", "unreadable")
			}
			slog.Info("instance lock is held — not spawning; waiting for the socket", attrs...)
		}
	} else {
		g.waiting = false
	}
	return hint, held
}

// probeOnce takes one read-only look and reports whether the lock is
// held; a taken lock is dropped at once, within the same tick — the
// deadline's probe must never leak into the next.
func (g *spawnGate) probeOnce() bool {
	hint, err := instancelock.Probe(g.sock)
	if hint != nil {
		hint.Release()
	}
	return err != nil && errors.Is(err, instancelock.ErrHeld)
}

// retry makes one tick's spawn decision: at most one probe and at
// most one spawn. A serve of this call still in flight parks the
// decision (one in-flight serve per spawner). Before the first spawn
// the probe decides: held → wait (no spawn); anything else → spawn
// now, fail open. After a reaped serve, only a non-deterministic exit
// under the per-call bound earns a respawn — and only when the probe
// actually takes the hint lock: held, missing, or undetermined means
// no respawn (the next call, or another spawner, will).
func (g *spawnGate) retry() error {
	if g.child != nil {
		return nil
	}
	if g.spawns == 0 {
		hint, held := g.probe()
		if held {
			return nil
		}
		return g.spawn(hint)
	}
	if !respawnable(g.lastExit) || g.spawns >= spawnMaxPerCall {
		return nil
	}
	hint, _ := g.probe()
	if hint == nil {
		return nil
	}
	return g.spawn(hint)
}

// spawn records the bookkeeping around one spawn and runs it under
// the hint this tick's probe took.
func (g *spawnGate) spawn(hint *instancelock.Lock) error {
	cmd, done, err := spawnUnderHint(hint, g.sock, g.logPath)
	if err != nil {
		return fmt.Errorf("cannot spawn xuansi serve for %s: %w", g.sock, err)
	}
	g.spawns++
	g.child = cmd
	g.done = done
	slog.Info("spawned a detached xuansi serve; waiting for it to listen", "sock", g.sock, "pid", cmd.Process.Pid, "log", g.logPath)
	// The parent's copies of the log fd close now; the child keeps its own.
	closeServeLogHandles(cmd)
	return nil
}

// exitCodeOf renders a reaped serve's exit: a nil wait error (or no
// cmd at all) is a clean exit; an *exec.ExitError reports its own
// code (a signal kill is -1); any other wait failure is an
// undetermined exit.
func exitCodeOf(cmd *exec.Cmd, werr error) int {
	if werr == nil || cmd == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(werr, &exitErr) {
		return exitErr.ExitCode()
	}
	return 99
}

// respawnable reports whether a reaped serve's exit warrants a
// respawn: the graceful loss (exit 0), the lock wait-out (exit 3),
// and a signal kill (-1) are the non-deterministic shapes — a
// construction or usage failure would repeat identically, so one
// spawn is all it gets.
func respawnable(code int) bool {
	return code == 0 || code == exitLocked || code == -1
}

// deadlineError builds the retry-window failure, honest about which
// of its shapes applies: a serve this call spawned but never listened
// quotes the serve log's tail (and appends the holder line when the
// lock is still held at the deadline); a call that never spawned
// names the lock and its holder — or, when the lock freed before the
// deadline's own probe, says the window was used up. The unreachable
// shape (never spawned, never held) mentions no lock at all: naming
// one would be a claim the inputs do not support.
func deadlineError(sockPath, logPath string, window time.Duration, spawned int, finalHeld, heldPrev bool) error {
	if spawned > 0 {
		msg := fmt.Sprintf("daemon not reachable at %s: the spawned xuansi serve never listened within %s — last %d lines of %s:\n%s",
			sockPath, window, serveLogTailLines, logPath, serveLogTail(logPath, serveLogTailLines))
		if finalHeld {
			msg += fmt.Sprintf("\ninstance lock %s is %s",
				instancelock.LockPath(sockPath), instancelock.ReadHolder(sockPath).Describe())
		}
		return errors.New(msg)
	}
	if finalHeld {
		if holder := instancelock.ReadHolder(sockPath); holder.OK {
			return fmt.Errorf("daemon not reachable at %s: no serve was spawned within %s — the instance lock %s is held by pid %d (since %s) and nothing answers at the socket; it stands down by itself within seconds, or ask the host operator to kill the holder, then retry",
				sockPath, window, instancelock.LockPath(sockPath), holder.PID, holder.Since.UTC().Format(time.RFC3339))
		}
		return fmt.Errorf("daemon not reachable at %s: no serve was spawned within %s — the instance lock %s is held (holder record unreadable) and nothing answers at the socket; it stands down by itself within seconds, or ask the host operator to kill the holder, then retry",
			sockPath, window, instancelock.LockPath(sockPath))
	}
	if heldPrev {
		return fmt.Errorf("daemon not reachable at %s: no serve was spawned within %s — the instance lock %s was still held at the previous poll and the window is used up; retry (the next call spawns one at once)",
			sockPath, window, instancelock.LockPath(sockPath))
	}
	return fmt.Errorf("daemon not reachable at %s: no serve was spawned within %s — retry (the next call spawns one at once)",
		sockPath, window)
}

// ensureDaemon guarantees a daemon is listening on sockPath: a dial
// that connects means one is live — and since v0.8.1, a live one of
// the WRONG version is asked to stand down (shutdown_if_idle — the
// idle handoff) so THIS binary can spawn a matching serve in its
// place. A busy daemon (other clients, live captures, held leases) is
// never killed: the mismatch is logged and the old daemon stays
// authoritative. Otherwise the spawn gate runs: every retry tick
// re-dials, harvests the previous serve's exit, checks the window,
// and makes at most one spawn decision — probing the instance lock as
// a hint before each one (see the file comment). The window starts at
// the gate, so the handoff's wait for the old socket never eats into
// it. The window's failure comes in two honest shapes: a serve this
// call spawned but never listened quotes the tail of serve.log; a
// call that never spawned because the lock was held names the lock
// and its holder.
func ensureDaemon(sockPath string) error {
	if conn, err := spawnDial(sockPath); err == nil {
		handoff, herr := maybeHandoffVersionMismatch(sockPath, conn)
		conn.Close()
		if herr != nil {
			return herr
		}
		if !handoff {
			return nil
		}
		// the old daemon promised to stand down: wait for the socket
		// to close, then fall through to the spawn path
		if !waitSockClosed(sockPath) {
			return nil // it never exited (slow shutdown): the old daemon stays
		}
	}

	logPath := filepath.Join(spawnStateDir(), serveLogName)
	g := &spawnGate{sock: sockPath, logPath: logPath}
	gateAt := time.Now()
	// the first spawn decision runs before the retry loop: a held lock
	// parks this call in the wait state; anything else spawns at once
	if err := g.retry(); err != nil {
		return err
	}
	for deadline := gateAt.Add(spawnRetryFor); ; {
		time.Sleep(spawnRetryEvery)
		if conn, err := spawnDial(sockPath); err == nil {
			conn.Close()
			return nil
		}
		g.reap()
		if !time.Now().Before(deadline) {
			// the window is up: one read-only probe picks the honest
			// deadline sentence (a taken probe is dropped at once,
			// within this tick)
			heldPrev := g.held
			finalHeld := g.probeOnce()
			g.held = finalHeld
			return deadlineError(sockPath, logPath, spawnRetryFor, g.spawns, finalHeld, heldPrev)
		}
		if err := g.retry(); err != nil {
			return err
		}
	}
}

// maybeHandoffVersionMismatch probes the ALREADY-CONNECTED daemon's
// version over conn (daemon_info, handoffProbeTimeout). When this
// binary pinned no version ("" or "dev" — a bare/dev build), the
// check stands down: any daemon is acceptable. A matching version
// returns (false, nil) — the daemon stays, the caller rides it.
//
// A MISMATCH (including the pre-0.8.1 daemon's unknown-request
// refusal — it cannot even report a version) tries the idle handoff
// on the same connection: shutdown_if_idle. shutdown:true returns
// (true, nil) — the caller closes the conn and waits for the socket
// to close before spawning a fresh serve. A busy daemon refuses with
// its census: the mismatch is logged (slog.Warn) and (false, nil)
// returned — NEVER a kill, the working daemon stays authoritative.
// An unsupported/failed handoff behaves the same (logged, keep it).
func maybeHandoffVersionMismatch(sockPath string, conn net.Conn) (handoff bool, err error) {
	want := normVersion(spawnExpectedVersion())
	if want == "" || want == "dev" {
		return false, nil // no pinned version: the check is meaningless
	}
	cli := &rpcClient{conn: conn, timeout: handoffProbeTimeout}
	res, rerr, perr := cli.call(server.Request{Type: "daemon_info"}, nil)
	got := ""
	if perr == nil && rerr == nil {
		if v, _ := res["version"].(string); v != "" {
			got = normVersion(v)
		}
	}
	if got == want {
		return false, nil // matching daemon: ride it
	}

	// mismatch (or unknown — pre-0.8.1, a probe error): try the idle
	// handoff on the same connection
	hres, hrerr, herr := cli.call(server.Request{Type: "shutdown_if_idle"}, nil)
	if herr != nil || hrerr != nil {
		// unsupported (another unknown-request refusal) or a dead
		// round-trip: leave the daemon running, say so
		slog.Warn("existing xuansi serve version mismatch; leaving it running",
			"sock", sockPath, "want", want, "got", versionOrUnknown(got, perr, rerr),
			"handoff", "unavailable")
		return false, nil
	}
	if shutdown, _ := hres["shutdown"].(bool); !shutdown {
		// busy: never kill a working daemon. The census includes the
		// seat-window count when any is open (an active maintenance
		// window is work-in-progress the census must name).
		attrs := []any{
			"sock", sockPath, "want", want, "got", versionOrUnknown(got, perr, rerr),
			"clients", intField(hres, "clients"), "leases", intField(hres, "leases"),
			"captures", intField(hres, "captures"),
		}
		if sw := intField(hres, "seat_windows"); sw > 0 {
			attrs = append(attrs, "seat_windows", sw)
		}
		slog.Warn("existing xuansi serve version mismatch; leaving it running", attrs...)
		return false, nil
	}
	return true, nil // the daemon stands down: caller waits + spawns fresh
}

// waitSockClosed polls spawnDial until it FAILS (the old daemon's
// graceful shutdown removed the socket) — bounded by handoffPollFor.
// false means the socket still answers (a slow shutdown raced past
// the bound): the old daemon stays authoritative, no spawn happens.
func waitSockClosed(sockPath string) bool {
	for deadline := time.Now().Add(handoffPollFor); ; {
		if conn, err := spawnDial(sockPath); err != nil {
			return true
		} else {
			conn.Close()
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(handoffPollEvery)
	}
}

// normVersion strips the optional leading "v" (hand builds may carry
// the tag prefix make strips) — the fw face's convention.
func normVersion(v string) string { return strings.TrimPrefix(v, "v") }

// versionOrUnknown renders the probed version for the mismatch log:
// the version, or the honest "unknown" when the daemon could not
// report one (pre-0.8.1 refusal / a probe error).
func versionOrUnknown(got string, perr, rerr error) string {
	if got != "" {
		return got
	}
	if rerr != nil {
		return "unknown (older than 0.8.1)"
	}
	if perr != nil {
		return "unknown (probe failed)"
	}
	return "unknown (unversioned)"
}

// serveLogTail returns the last n lines of the spawn log, or a note
// saying it is unreadable (the error message must stay honest when
// the log never materialized).
func serveLogTail(logPath string, n int) string {
	b, err := os.ReadFile(logPath)
	if err != nil {
		return fmt.Sprintf("(cannot read %s: %v)", logPath, err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
