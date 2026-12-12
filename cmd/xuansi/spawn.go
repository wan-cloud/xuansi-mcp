package main

// spawn.go — the client-side auto-spawn: every daemon-client entry
// (dialDaemon for the CLI commands, runMCP for the agent face) first
// guarantees a daemon is listening on the socket — dial through; not
// listening → spawn a DETACHED `xuansi serve` against the same socket
// and retry the dial until it answers. The serve bind itself is the
// single-instance lock (no flock): concurrent spawners race, the
// loser's serve sees server.ErrAlreadyListening and exits 0 (task 2),
// and every client just keeps dialing until the winner answers —
// ensureDaemon never looks at the spawned serve's exit.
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
// spawning a serve on their dial-failure paths (preflight ruling).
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
// stand-in, and only attempt 0 runs through it.
func startServe(sockPath, logPath string, rebuild func(sock, logPath string, attempt int) *exec.Cmd) (*exec.Cmd, error) {
	cmd := serveSpawn(sockPath, logPath)
	err := cmd.Start()
	if err == nil || spawnRetryOnStartErr == nil || !spawnRetryOnStartErr(err) {
		if err == nil {
			reapSpawnedServe(cmd)
		}
		return cmd, err
	}
	closeServeLogHandles(cmd)
	cmd = rebuild(sockPath, logPath, 1)
	if err := cmd.Start(); err != nil {
		closeServeLogHandles(cmd)
		return cmd, err
	}
	reapSpawnedServe(cmd)
	return cmd, nil
}

// reapSpawnedServe parks a background Wait on a spawn that actually
// started (final-review minor): the serve is detached and outlives its
// spawner, but a LONG-LIVED client — an `xuansi mcp` session parked
// for hours — would otherwise hold the serve's corpse as a zombie from
// the moment it dies (idle exit included) until the client itself
// exits, because nothing ever Waits a cmd ensureDaemon drops on the
// floor. The goroutine is fire-and-forget by design: bind-as-lock
// means the exit status was never interesting ("leaving" is exit 0
// either way), and a cmd whose Start failed never gets here — no
// process, nothing to reap.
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

// ensureDaemon guarantees a daemon is listening on sockPath: a dial
// that connects means one is live — and since v0.8.1, a live one of
// the WRONG version is asked to stand down (shutdown_if_idle — the
// idle handoff) so THIS binary can spawn a matching serve in its
// place. A busy daemon (other clients, live captures, held leases) is
// never killed: the mismatch is logged and the old daemon stays
// authoritative. Otherwise it spawns a detached `xuansi serve`
// against the same socket (bind-as-lock — see the file comment) and
// retries the dial every spawnRetryEvery until spawnRetryFor runs
// out. The deadline error quotes the tail of serve.log so a serve
// that died on startup says why.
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
	cmd, err := startServe(sockPath, logPath, buildServeCmdAttempt)
	if err != nil {
		return fmt.Errorf("cannot spawn xuansi serve for %s: %w", sockPath, err)
	}
	slog.Info("spawned a detached xuansi serve; waiting for it to listen", "sock", sockPath, "pid", cmd.Process.Pid, "log", logPath)
	// The parent's copies of the log fd close now; the child keeps its own.
	closeServeLogHandles(cmd)

	for deadline := time.Now().Add(spawnRetryFor); ; {
		time.Sleep(spawnRetryEvery)
		if conn, err := spawnDial(sockPath); err == nil {
			conn.Close()
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("daemon not reachable at %s: the spawned xuansi serve never listened within %s — last %d lines of %s:\n%s",
				sockPath, spawnRetryFor, serveLogTailLines, logPath, serveLogTail(logPath, serveLogTailLines))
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
