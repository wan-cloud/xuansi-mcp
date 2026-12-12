package main

// window_test.go — `xuansi window` (open/renew/close/status): the
// live-daemon round-trip against a REAL in-process serve (the RPC
// leg), the zero-spawn offline leg (the disk store answers when
// nothing listens — no serve is ever conjured, the socket never
// materializes), and the usage refusals (target conflicts, TTL
// bounds, stray positionals).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xuansi/internal/board"
	"xuansi/internal/discover"
	"xuansi/internal/server"
	"xuansi/internal/testutil"
)

// startWindowDaemon serves an empty-discovery daemon whose seat-window
// state persists to the given path — the window-by-exact-id shape (no
// board known; window_open still works on a 6-hex mac6 the registry
// cannot resolve).
func startWindowDaemon(t *testing.T, seatWindowPath string) string {
	t.Helper()
	reg := discover.NewRegistry(nil, nil,
		discover.WithUSB(func(ctx context.Context) ([]discover.Board, error) { return nil, nil }),
		discover.WithMDNS(func(ctx context.Context) ([]discover.Board, error) { return nil, nil }),
	)
	srv, err := server.New(server.Opts{
		SockPath:        testutil.ShortSockDir(t) + "/d.sock",
		Registry:        reg,
		GraceTTL:        10 * time.Second,
		RefreshInterval: -1,
		SeatWindowPath:  seatWindowPath,
		NewSupervisor: func(ref board.BoardRef) *board.Supervisor {
			return board.NewSupervisor(ref, board.SupOpts{
				DialTCP: func() (board.Controller, error) { return &cmdFake{}, nil },
				DialUSB: func() (board.Controller, error) { return &cmdFake{}, nil },
			})
		},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	// the empty initial sweep settles
	time.Sleep(100 * time.Millisecond)
	return srv.SockPath()
}

// TestWindowCLILiveDaemonRoundTrip: open → status → renew → close →
// status against a live daemon, the whole cycle riding the window
// RPCs (the daemon owns the store, the state file lands on disk), and
// status's --json leg parsing as the wire shape.
func TestWindowCLILiveDaemonRoundTrip(t *testing.T) {
	dir := t.TempDir()
	sock := startWindowDaemon(t, filepath.Join(dir, "seat-window.json"))

	// open: a 10m per-board window on an exact mac6
	var out, errb bytes.Buffer
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "open", "--sock", sock, "--ttl", "10m", "--reason", "hil", "d75884"}); code != exitOK {
		t.Fatalf("window open exit=%d: %q %q", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "d75884") || !strings.Contains(out.String(), "scope=board") {
		t.Fatalf("window open stdout = %q, want the window line naming d75884 with its scope", out.String())
	}

	// status --json: one active window, the board keyed, the reason riding
	out.Reset()
	errb.Reset()
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "status", "--sock", sock, "--json"}); code != exitOK {
		t.Fatalf("window status --json exit=%d: %q %q", code, out.String(), errb.String())
	}
	var st struct {
		Active int                       `json:"active"`
		Boards map[string]map[string]any `json:"boards"`
	}
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatalf("status --json is not JSON: %v (%q)", err, out.String())
	}
	if st.Active != 1 || st.Boards["d75884"] == nil {
		t.Fatalf("status --json = %+v, want exactly 1 active window on d75884", st)
	}
	if st.Boards["d75884"]["reason"] != "hil" {
		t.Fatalf("status window reason = %v, want hil", st.Boards["d75884"]["reason"])
	}

	// status (human): the board named
	out.Reset()
	errb.Reset()
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "status", "--sock", sock}); code != exitOK {
		t.Fatalf("window status exit=%d: %q %q", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "d75884") {
		t.Fatalf("window status stdout = %q, want the window naming d75884", out.String())
	}

	// renew: the active window renews to 20m
	out.Reset()
	errb.Reset()
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "renew", "--sock", sock, "--ttl", "20m", "d75884"}); code != exitOK {
		t.Fatalf("window renew exit=%d: %q %q", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "d75884") {
		t.Fatalf("window renew stdout = %q, want the window naming d75884", out.String())
	}

	// close: the window ends
	out.Reset()
	errb.Reset()
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "close", "--sock", sock, "d75884"}); code != exitOK {
		t.Fatalf("window close exit=%d: %q %q", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "closed") {
		t.Fatalf("window close stdout = %q, want the closed report", out.String())
	}

	// status: nothing active
	out.Reset()
	errb.Reset()
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "status", "--sock", sock}); code != exitOK {
		t.Fatalf("window status exit=%d: %q %q", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "no active") {
		t.Fatalf("window status stdout = %q, want the no-active report", out.String())
	}

	// the daemon persisted the cycle to its state file
	if _, err := os.Stat(filepath.Join(dir, "seat-window.json")); err != nil {
		t.Fatalf("the daemon never persisted the seat-window state: %v", err)
	}
}

// TestWindowCLIOfflineNeverSpawnsDaemon: nothing answers at the socket
// (a path that never exists), so open/status/close ride the disk store
// directly — the output says the daemon is offline, the window really
// lands in the file, the close really empties it, and NEITHER
// auto-spawn seam ever fires (a maintenance gate must not conjure the
// daemon it gates).
func TestWindowCLIOfflineNeverSpawnsDaemon(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "nowhere.sock")
	store := filepath.Join(dir, "seat-window.json")

	// the seams: the store path points at the sandbox, and both
	// auto-spawn seams are pinned to FAIL
	origPath := windowStorePath
	windowStorePath = func() string { return store }
	t.Cleanup(func() { windowStorePath = origPath })
	origSpawn, origEnsure := serveSpawn, ensureBeforeDial
	serveSpawn = func(sock, logPath string) *exec.Cmd {
		t.Error("xuansi window spawned a serve — the offline leg must never conjure a daemon")
		return noOpCmd()
	}
	ensureBeforeDial = func(string) error {
		t.Error("xuansi window reached the auto-spawn preflight — the offline leg must dial directly")
		return errors.New("unreachable")
	}
	t.Cleanup(func() { serveSpawn, ensureBeforeDial = origSpawn, origEnsure })

	// open offline: the store answers, the output discloses the leg
	var out, errb bytes.Buffer
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "open", "--sock", sock, "--ttl", "15m", "--reason", "offline", "97c1ac"}); code != exitOK {
		t.Fatalf("offline window open exit=%d: %q %q", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "97c1ac") {
		t.Fatalf("offline open stdout = %q, want the window naming 97c1ac", out.String())
	}
	if !strings.Contains(out.String(), "daemon offline") {
		t.Fatalf("offline open stdout = %q, want the offline disclosure", out.String())
	}

	// the window really landed on disk (a fresh store sees it)
	st, err := server.NewSeatWindowStore(store, nil)
	if err != nil {
		t.Fatalf("reopen the store: %v", err)
	}
	snap := st.Snapshot()
	if snap.All != nil || snap.Boards["97c1ac"].Reason != "offline" {
		t.Fatalf("disk snapshot = %+v, want the 97c1ac window with reason offline", snap)
	}

	// status offline reads the same state
	out.Reset()
	errb.Reset()
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "status", "--sock", sock}); code != exitOK {
		t.Fatalf("offline window status exit=%d: %q %q", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "97c1ac") {
		t.Fatalf("offline status stdout = %q, want the window naming 97c1ac", out.String())
	}

	// close offline ends it (and the disk state empties)
	out.Reset()
	errb.Reset()
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "close", "--sock", sock, "97c1ac"}); code != exitOK {
		t.Fatalf("offline window close exit=%d: %q %q", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "closed") {
		t.Fatalf("offline close stdout = %q, want the closed report", out.String())
	}
	st2, err := server.NewSeatWindowStore(store, nil)
	if err != nil {
		t.Fatalf("reopen the store: %v", err)
	}
	if snap2 := st2.Snapshot(); snap2.All != nil || len(snap2.Boards) != 0 {
		t.Fatalf("disk snapshot after close = %+v, want it empty", snap2)
	}

	// the socket never materialized — nothing was spawned anywhere
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("socket %s exists (or stat failed: %v) — nothing may create it", sock, err)
	}
}

// TestWindowCLIUsageErrors: the target rules (exactly one of --all or
// BOARD on open/renew/close), the TTL bounds (negative, over-cap,
// garbage), status's no-argument rule, and the subcommand dispatch —
// all refusals happen BEFORE any socket contact.
func TestWindowCLIUsageErrors(t *testing.T) {
	// a socket that never exists: validation precedes the probe, and
	// even a regression must not reach a live daemon
	sock := filepath.Join(t.TempDir(), "nowhere.sock")
	cases := []struct {
		name string
		args []string
	}{
		{"open with both --all and board", []string{"window", "open", "--sock", sock, "--all", "d75884"}},
		{"open with neither", []string{"window", "open", "--sock", sock}},
		{"renew with both", []string{"window", "renew", "--sock", sock, "--all", "d75884"}},
		{"renew with neither", []string{"window", "renew", "--sock", sock}},
		{"close with both", []string{"window", "close", "--sock", sock, "--all", "d75884"}},
		{"close with neither", []string{"window", "close", "--sock", sock}},
		{"open negative ttl", []string{"window", "open", "--sock", sock, "--ttl", "-5m", "d75884"}},
		{"open over-cap ttl", []string{"window", "open", "--sock", sock, "--ttl", "5h", "d75884"}},
		{"renew over-cap ttl", []string{"window", "renew", "--sock", sock, "--ttl", "9h", "--all"}},
		{"open garbage ttl", []string{"window", "open", "--sock", sock, "--ttl", "soon", "d75884"}},
		{"open extra positional", []string{"window", "open", "--sock", sock, "d75884", "aabbcc"}},
		{"status with a board", []string{"window", "status", "--sock", sock, "d75884"}},
		{"bare window", []string{"window"}},
		{"bare window with flags", []string{"window", "--sock", sock}},
		{"unknown subcommand", []string{"window", "smash"}},
	}
	for _, tc := range cases {
		var stdout, stderr bytes.Buffer
		if code := run(strings.NewReader(""), &stdout, &stderr, tc.args); code != exitUsage {
			t.Errorf("%s: exit = %d, want %d (stdout %q, stderr %q)", tc.name, code, exitUsage, stdout.String(), stderr.String())
			continue
		}
		if stderr.Len() == 0 {
			t.Errorf("%s: refused with an empty stderr", tc.name)
		}
	}
}
