package main

// version.go — `xuansi version`: the client's own version plus the
// running daemon's, over daemon_info (v0.8.1). The probe dials the
// socket DIRECTLY (a 500ms round-trip budget) and NEVER auto-spawns a
// serve — a version question must not conjure a daemon into
// existence. The three answers:
//
//	daemon: <ver> (pid <pid>, sock <sock>)     — a versioned daemon
//	daemon: unknown (older than 0.8.1, sock …) — a pre-0.8.1 daemon
//	                                              (unknown request type)
//	daemon: not running (sock …)               — nothing answers
//
// The exit code is 0 in all three cases: the command's job is to
// REPORT, and every line above is a successful report.
//
// `xuansi --version` / `xuansi -version` are aliases (main.go's run).

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"time"

	"xuansi/internal/instancelock"
	"xuansi/internal/server"
)

// versionProbeTimeout bounds the whole daemon_info round-trip: the
// dial, the write, the read. A local unix-socket identity answer is
// microseconds; anything slower is a wedged daemon, and the honest
// answer for a wedged daemon is the unknown line.
const versionProbeTimeout = 500 * time.Millisecond

func runVersion(stdin io.Reader, stdout, stderr io.Writer, args []string) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sock := clientFlags(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "xuansi version: unexpected arguments: %v\n", fs.Args())
		fs.Usage()
		return exitUsage
	}
	setupLogging(fsVerbose, stderr)

	fmt.Fprintf(stdout, "xuansi %s\n", Version)
	sockPath := sockFrom(*sock)

	// direct dial — never the auto-spawning dialDaemon: a version
	// probe must not conjure a daemon. DialTimeout so the dial rides
	// the same 500ms budget as the write and the read: a wedged
	// daemon (a full, never-drained accept queue) must never hang
	// the probe at the connect step.
	conn, err := net.DialTimeout("unix", sockPath, versionProbeTimeout)
	if err != nil {
		fmt.Fprintf(stdout, "daemon: not running (sock %s)\n", sockPath)
		lockHolderLine(stdout, sockPath)
		return exitOK
	}
	defer conn.Close()
	cli := &rpcClient{conn: conn, timeout: versionProbeTimeout}
	res, rerr, err := cli.call(server.Request{Type: "daemon_info"}, nil)
	switch {
	case err != nil:
		// transport trouble past the dial (a wedged daemon, a dying
		// one): the version is honestly unknown
		fmt.Fprintf(stdout, "daemon: unknown (sock %s)\n", sockPath)
	case rerr != nil:
		// a structured refusal: the pre-0.8.1 daemon's unknown
		// request type — it cannot know its own version
		fmt.Fprintf(stdout, "daemon: unknown (older than 0.8.1, sock %s)\n", sockPath)
	default:
		fmt.Fprintf(stdout, "daemon: %s (pid %d, sock %s)\n",
			strField(res, "version"), intField(res, "pid"), strField(res, "sock"))
	}
	return exitOK
}

// lockHolderLine reports a held instance lock when nothing answers on sockPath —
// read-only (a momentary take-and-release of the lock; it never creates the lock
// file) and never spawns.
func lockHolderLine(w io.Writer, sockPath string) {
	lock, err := instancelock.Probe(sockPath)
	if err == nil {
		lock.Release() // the lock was free — nothing to report
		return
	}
	if !errors.Is(err, instancelock.ErrHeld) {
		return // no lock file, or an undetermined state — say nothing
	}
	h := instancelock.ReadHolder(sockPath)
	if h.OK {
		fmt.Fprintf(w, "instance lock %s: %s — a daemon holds the lock without answering on the socket; it stands down within seconds, or kill pid %d\n",
			instancelock.LockPath(sockPath), h.Describe(), h.PID)
		return
	}
	fmt.Fprintf(w, "instance lock %s: %s — retry shortly, or ask the host operator to check the holder\n",
		instancelock.LockPath(sockPath), h.Describe())
}

// strField pulls a string out of a daemon_info reply map ("" when
// absent — a bare build's honest empty version).
func strField(res map[string]any, k string) string {
	s, _ := res[k].(string)
	return s
}

// intField pulls an int out of a daemon_info reply map (0 when
// absent — pid 0 renders as "pid 0", honestly unversioned).
func intField(res map[string]any, k string) int {
	switch v := res[k].(type) {
	case float64:
		return int(v)
	case int64:
		return int(v)
	case int:
		return v
	}
	return 0
}
