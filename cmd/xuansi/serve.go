package main

// serve.go — `xuansi serve`: the daemon itself — discovery (USB by-id +
// mDNS, mac6-joined), boards.conf aliases, exclusive per-board leases
// with grace-TTL teardown, the startup orphan audit (report only), and
// the unix-socket API.
//
// Ops note (detached-serve hygiene): most serves are not
// started here — every client command auto-spawns a DETACHED serve
// (spawn.go's ensureDaemon) that outlives its spawner. THAT serve's
// life: stdout+stderr append to paths.StateDir()/serve.log (never the
// spawning client's stdio), it self-exits once the idle window passes
// with no API connections and no live captures (idle-exit defaults to
// the grace TTL), and SIGINT/SIGTERM walk the graceful shutdown (board
// links closed — scripts keep running; the socket removed). To manage
// one by hand: read serve.log, check the socket
// ($XDG_RUNTIME_DIR/xuansi/daemon.sock, fallback /tmp/xuansi-daemon.sock),
// and signal by pid.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"xuansi/internal/instancelock"
	"xuansi/internal/lease"
	"xuansi/internal/server"
)

func runServe(stdin io.Reader, stdout, stderr io.Writer, args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sock := fs.String("sock", "", "daemon unix socket (default $XDG_RUNTIME_DIR/xuansi/daemon.sock, fallback /tmp/xuansi-daemon.sock)")
	graceTTL := fs.Duration("grace-ttl", lease.DefaultGraceTTL, "lease grace window after an agent disconnect (e.g. 300s, 10s)")
	idleExit := fs.Duration("idle-exit", -1*time.Nanosecond, "self-exit after D with no clients and no live captures (-1ns = follow --grace-ttl, 0 = never)")
	fwPoll := fs.Duration("fw-poll", 300*time.Second, "fw-manifest reminder poller cadence while serving (0 = off): a behind board's list_boards entry carries fw_update")
	boardLogSync := fs.Duration("board-log-sync", 10*time.Second, "per-board log sync cadence over warm board connections (0 = off): pages the board's log ring into the on-disk history xuansi_board_logs reads")
	boardsFile := fs.String("boards-file", "", "boards.conf path (lines name=mac6[@ip:port] [model=...], `#` comments whole-line or inline, shared by hand and daemon — the alias tools edit only the name field; default user config dir xuansi/boards.conf, missing = zero-config)")
	noProvision := fs.Bool("no-provision", false, "kill the zero-ritual provisioner: never auto-provision cred-less USB boards (default: on — plug in and it works)")
	allowLegacyPlaintext := fs.Bool("allow-legacy-plaintext", false, "allow plaintext TCP with boards that do not speak the Noise channel (default: refused — reconcile such boards over USB, or start with this opt-in)")
	noDiscovery := fs.Bool("no-discovery", false, "stand down all board discovery (no USB by-id scan, no mDNS browse): the registry holds only boards.conf and boards-pin entries — for hermetic daemons (tests, mock seats) that must never touch real boards")
	verbose := fs.Bool("verbose", false, "log at debug level (slog text handler)")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: xuansi serve [--sock S] [--grace-ttl D] [--idle-exit D] [--boards-file F] [--no-provision] [--allow-legacy-plaintext] [--no-discovery] [--verbose]\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "xuansi serve: unexpected arguments: %v\n", fs.Args())
		fs.Usage()
		return exitUsage
	}
	setupLogging(*verbose, stderr)

	opts := server.Opts{
		GraceTTL:   *graceTTL,
		BoardsFile: *boardsFile,
		Log:        slogLogf,
		// The warm-controller keepalive (3s idle cadence, the
		// TCP keepalive idle constant — last_seen stays a reachability
		// fact through agent-idle wifi scans, and a dead CDC link is
		// detected in one window instead of the earlier run's 113s).
		KeepaliveInterval: 3 * time.Second,
		// The lease-period link supervisor (5s cadence): while a lease
		// is live the daemon watches the controller link, speaks
		// board.link down/up, and redials route-aware without ever
		// resetting a busy board (busy-never-dead — the frozen
		// semantics; the strict no-reset USB dial).
		SupervisionInterval: 5 * time.Second,
	}
	// The zero-ritual kill-switch — the flag, or the env var
	// (the env form survives the client auto-spawn, which passes no
	// flags; any non-empty XUANSI_NO_PROVISION stands the flow down).
	if *noProvision || os.Getenv("XUANSI_NO_PROVISION") != "" {
		opts.DisableProvision = true
	}
	// The plaintext-TCP opt-in — same shape as the kill-switch: the
	// flag, or the env var (the auto-spawned serve inherits the env
	// form; any non-empty XUANSI_ALLOW_LEGACY_PLAINTEXT stands the
	// legacy route up).
	if *allowLegacyPlaintext || os.Getenv("XUANSI_ALLOW_LEGACY_PLAINTEXT") != "" {
		opts.AllowLegacyPlaintext = true
	}
	// The discovery stand-down — same shape as the kill-switch: the
	// flag, or the env var (the env form survives the client
	// auto-spawn, which passes no flags; any non-empty
	// XUANSI_NO_DISCOVERY stands discovery down). Hermetic daemons
	// only: the registry loses every discover face — pins and
	// boards.conf entries are all it can hold.
	if *noDiscovery || os.Getenv("XUANSI_NO_DISCOVERY") != "" {
		opts.DisableDiscovery = true
	}
	// --idle-exit resolution: the -1ns default (any negative) follows
	// --grace-ttl; 0 opts out entirely; a positive value is the window.
	if *idleExit < 0 {
		opts.IdleExit = *graceTTL
	} else {
		opts.IdleExit = *idleExit
	}
	if *sock != "" {
		opts.SockPath = *sock
	}
	// The fw distribution face's wiring
	opts.FwPoll = *fwPoll
	// the per-board log sync cadence (boardlog.go): 0 keeps the loop
	// off; the default 10s pages every warm board's log ring into the
	// on-disk history the board_logs face reads.
	opts.BoardLogSyncInterval = *boardLogSync
	// the seat window's persistent state file (seatwindow.go): the
	// serve face opts IN to disk persistence explicitly — Opts' empty
	// default is in-memory (embedded tests must never read or write
	// the host's maintenance state) — so a window opened while the
	// daemon is down is honored from the first millisecond it starts.
	opts.SeatWindowPath = server.DefaultSeatWindowPath()
	opts.Version = Version
	srv, err := server.New(opts)
	if err != nil {
		if errors.Is(err, server.ErrAlreadyListening) {
			fmt.Fprintf(stderr, "xuansi serve: another daemon is already listening — leaving (spawn race or double start)\n")
			return exitOK
		}
		if errors.Is(err, instancelock.ErrInstanceLockHeld) {
			fmt.Fprintf(stderr, "xuansi serve: %v\n", err)
			return exitLocked
		}
		if errors.Is(err, instancelock.ErrUnusable) {
			fmt.Fprintf(stderr, "xuansi serve: %v\n", err)
			return exitError
		}
		fmt.Fprintf(stderr, "xuansi serve: %v\n", err)
		if isAFNXUnsupported(err) { // WSAEAFNOSUPPORT: AF_UNIX needs Windows 10 1803+ (typed, afnxcheck_windows.go)
			fmt.Fprint(stderr, "requires Windows 10 1803+ (AF_UNIX)\n")
		}
		return 1
	}
	if err := srv.Start(); err != nil {
		fmt.Fprintf(stderr, "xuansi serve: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "xuansi daemon serving %s (v%s, grace-ttl %s, Ctrl-C to stop)\n", srv.SockPath(), Version, *graceTTL)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Ctrl-C or the idle exit — whichever comes first. The idle branch
	// only reports; the graceful shutdown below is the same either way
	// (the server never Closes itself on idle).
	select {
	case <-ctx.Done():
	case <-srv.IdleExited():
		if reason := srv.StandDownReason(); reason != "" {
			fmt.Fprintf(stdout, "xuansi: standing down — %s\n", reason)
		} else {
			fmt.Fprintf(stdout, "xuansi: idle exit (no clients for %s)\n", opts.IdleExit)
		}
	}

	fmt.Fprintf(stdout, "xuansi: shutting down (socket removed, board connections closed; board-side scripts keep running — the next start's audit lists them)\n")
	go srv.Close()
	select {
	case <-srv.Done():
	case <-time.After(10 * time.Second):
		fmt.Fprintf(stderr, "xuansi: shutdown did not settle within 10s\n")
		return 1
	}
	fmt.Fprintf(stdout, "xuansi: shutdown complete\n")
	return 0
}
