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
	return startWindowDaemonLeased(t, seatWindowPath)
}

// startWindowDaemonLeased is startWindowDaemon plus pre-held leases:
// after Start, each given mac6,holder pair is Acquired in order, so
// the status faces have live leases to list from the first reply.
func startWindowDaemonLeased(t *testing.T, seatWindowPath string, leases ...string) string {
	t.Helper()
	if len(leases)%2 != 0 {
		t.Fatalf("startWindowDaemonLeased: odd leases argument count %d (want mac6, holder pairs)", len(leases))
	}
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
	for i := 0; i+1 < len(leases); i += 2 {
		if err := srv.Leases().Acquire(leases[i], leases[i+1]); err != nil {
			t.Fatalf("pre-hold lease %s=%s: %v", leases[i], leases[i+1], err)
		}
	}
	// poll until the daemon itself answers (a fixed sleep could race a
	// slow machine): window status succeeds on the offline leg too, so
	// the tell is the reply NOT carrying the offline disclosure.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var out, errb bytes.Buffer
		if code := run(strings.NewReader(""), &out, &errb, []string{"window", "status", "--sock", srv.SockPath()}); code == exitOK && !strings.Contains(out.String(), "daemon offline") {
			return srv.SockPath()
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("the window daemon never answered at %s", srv.SockPath())
		}
		time.Sleep(10 * time.Millisecond)
	}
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
	before, err := time.Parse(time.RFC3339, asJSONStr(t, st.Boards["d75884"], "expires_at"))
	if err != nil {
		t.Fatalf("the open's expires_at is not RFC3339: %v", err)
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

	// renew: the active window renews to 20m — the parsed expires_at
	// strictly moves out past the old deadline (the TTL really extended)
	out.Reset()
	errb.Reset()
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "renew", "--sock", sock, "--ttl", "20m", "d75884"}); code != exitOK {
		t.Fatalf("window renew exit=%d: %q %q", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "d75884") {
		t.Fatalf("window renew stdout = %q, want the window naming d75884", out.String())
	}
	out.Reset()
	errb.Reset()
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "status", "--sock", sock, "--json"}); code != exitOK {
		t.Fatalf("window status --json after renew exit=%d: %q %q", code, out.String(), errb.String())
	}
	var st2 struct {
		Active int                       `json:"active"`
		Boards map[string]map[string]any `json:"boards"`
	}
	if err := json.Unmarshal(out.Bytes(), &st2); err != nil {
		t.Fatalf("status --json after renew is not JSON: %v (%q)", err, out.String())
	}
	after, err := time.Parse(time.RFC3339, asJSONStr(t, st2.Boards["d75884"], "expires_at"))
	if err != nil {
		t.Fatalf("the renewed expires_at is not RFC3339: %v", err)
	}
	if !after.After(before) {
		t.Fatalf("renew left the deadline at %v (was %v) — the TTL did not extend", after, before)
	}
	// the RFC3339 wire shape truncates to whole seconds, so an
	// immediate renew moves the deadline by ~10m (old 10m open → 20m
	// renew); a no-op renew would move it by ~0.
	if d := after.Sub(before); d < 9*time.Minute {
		t.Fatalf("renew only moved the deadline by %v — the 20m TTL must extend well past the old 10m deadline", d)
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

// asJSONStr digs a string field out of a decoded JSON object map,
// failing loudly when it is absent or not a string.
func asJSONStr(t *testing.T, m map[string]any, key string) string {
	t.Helper()
	v, ok := m[key]
	if !ok {
		t.Fatalf("window JSON missing %q: %#v", key, m)
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("window JSON %q = %#v, want a string", key, v)
	}
	return s
}

// TestWindowUsageDocumentsOfflineJSONKeyAndFlagOrder: the usage text
// documents the offline leg's additive JSON key and the
// flags-before-positional rule — the two CLI facts a script author
// cannot discover any other way.
func TestWindowUsageDocumentsOfflineJSONKeyAndFlagOrder(t *testing.T) {
	if !strings.Contains(windowUsageText, `"offline": true`) {
		t.Fatal(`windowUsageText must document the offline leg's additive "offline": true JSON key`)
	}
	if !strings.Contains(windowUsageText, "BEFORE the positional") {
		t.Fatal("windowUsageText must document the flags-before-positional ordering")
	}
}

// TestWindowUsageDocumentsYieldedHostSideFact: the usage text must
// say open's "yielded" list is a host-side fact only — the board
// releases its controller slot a moment after the close, so an
// external tool taking the board over in the same instant should
// retry briefly.
func TestWindowUsageDocumentsYieldedHostSideFact(t *testing.T) {
	for _, frag := range []string{`"yielded"`, "host-side fact only", "retry briefly"} {
		if !strings.Contains(windowUsageText, frag) {
			t.Fatalf("windowUsageText must document the yielded host-side fact (%q)", frag)
		}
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

// TestWindowCLIRenewForceIsUsageRefusal: renew never registers --force
// (only open does), so the flag package refuses it at parse time —
// before the socket probe, on the daemon leg and the offline leg alike.
// The pin: the usage exit code, the not-defined error naming the flag,
// no window state change, and neither auto-spawn seam reached.
func TestWindowCLIRenewForceIsUsageRefusal(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "nowhere.sock")
	store := filepath.Join(dir, "seat-window.json")

	// the seams: the store path points at the sandbox, and both
	// auto-spawn seams are pinned to FAIL
	origPath := windowStorePath
	windowStorePath = func() string { return store }
	t.Cleanup(func() { windowStorePath = origPath })
	origSpawn, origEnsure := serveSpawn, ensureBeforeDial
	serveSpawn = func(string, string) *exec.Cmd {
		t.Error("xuansi window renew --force spawned a serve — a usage refusal must stop at the parse")
		return noOpCmd()
	}
	ensureBeforeDial = func(string) error {
		t.Error("xuansi window renew --force reached the auto-spawn preflight — a usage refusal must stop at the parse")
		return errors.New("unreachable")
	}
	t.Cleanup(func() { serveSpawn, ensureBeforeDial = origSpawn, origEnsure })

	for _, args := range [][]string{
		{"window", "renew", "--sock", sock, "--force", "d75884"},
		{"window", "renew", "--sock", sock, "--force", "--all"},
	} {
		var stdout, stderr bytes.Buffer
		// both assertions run for every row: a wrong exit code must
		// not buy the row a skip of the stderr pin
		if code := run(strings.NewReader(""), &stdout, &stderr, args); code != exitUsage {
			t.Errorf("%v: exit = %d, want %d (stdout %q, stderr %q)", args, code, exitUsage, stdout.String(), stderr.String())
		}
		if !strings.Contains(stderr.String(), "not defined: -force") {
			t.Errorf("%v: stderr lacks the not-defined error: %q", args, stderr.String())
		}
	}
	st, err := server.NewSeatWindowStore(store, nil)
	if err != nil {
		t.Fatalf("reopen the store: %v", err)
	}
	if snap := st.Snapshot(); snap.All != nil || len(snap.Boards) != 0 {
		t.Fatalf("a refused renew changed the window state: %+v", snap)
	}
}

// TestWindowCLIStatusListsLeases: status lists the daemon's live
// leases — the JSON key (mac6-keyed, one entry per lease) and the
// human lines, one per lease, mac6 ascending.
func TestWindowCLIStatusListsLeases(t *testing.T) {
	dir := t.TempDir()
	sock := startWindowDaemonLeased(t, filepath.Join(dir, "seat-window.json"), "97c1ac", "h-b", "d75884", "h-a")

	var out, errb bytes.Buffer
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "status", "--sock", sock, "--json"}); code != exitOK {
		t.Fatalf("window status --json exit=%d: %q %q", code, out.String(), errb.String())
	}
	var st struct {
		Active int                       `json:"active"`
		Leases map[string]map[string]any `json:"leases"`
	}
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatalf("status --json is not JSON: %v (%q)", err, out.String())
	}
	if st.Active != 0 || len(st.Leases) != 2 {
		t.Fatalf("status --json = %+v, want 0 active windows and 2 leases", st)
	}
	if st.Leases["d75884"]["holder"] != "h-a" {
		t.Fatalf("leases[d75884] = %v, want holder h-a", st.Leases["d75884"])
	}
	if s, _ := st.Leases["97c1ac"]["since"].(string); s == "" {
		t.Fatalf("leases[97c1ac].since = %#v, want an RFC3339 string", st.Leases["97c1ac"]["since"])
	}

	out.Reset()
	errb.Reset()
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "status", "--sock", sock}); code != exitOK {
		t.Fatalf("window status exit=%d: %q %q", code, out.String(), errb.String())
	}
	for _, frag := range []string{"no active seat windows\n", "  lease 97c1ac: holder=h-b since=", "  lease d75884: holder=h-a since="} {
		if !strings.Contains(out.String(), frag) {
			t.Fatalf("window status stdout = %q, want the line %q", out.String(), frag)
		}
	}
	if strings.Index(out.String(), "lease 97c1ac") >= strings.Index(out.String(), "lease d75884") {
		t.Fatalf("window status stdout = %q, want 97c1ac's lease line before d75884's (mac6 ascending)", out.String())
	}
}

// TestWindowLeaseLine: the status lease summary — holder and since
// always, the grace deadline only while it counts down (the daemon's
// lease summary carries the key on a lease that entered grace; a
// blank field must render no suffix, same as the key's absence).
func TestWindowLeaseLine(t *testing.T) {
	cases := []struct {
		name string
		ls   map[string]any
		want string
	}{
		{"live lease", map[string]any{"holder": "h1", "since": "2026-12-13T14:00:00Z"}, "holder=h1 since=2026-12-13T14:00:00Z"},
		{"grace lease", map[string]any{"holder": "h1", "since": "2026-12-13T14:00:00Z", "grace_deadline": "2026-12-13T14:05:00Z"}, "holder=h1 since=2026-12-13T14:00:00Z (grace until 2026-12-13T14:05:00Z)"},
		{"empty grace deadline", map[string]any{"holder": "h1", "since": "2026-12-13T14:00:00Z", "grace_deadline": ""}, "holder=h1 since=2026-12-13T14:00:00Z"},
	}
	for _, tc := range cases {
		if got := windowLeaseLine(tc.ls); got != tc.want {
			t.Errorf("%s: windowLeaseLine = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestWindowPrintStatusGraceLeaseLine: the grace suffix reaches the
// human status through the full print path (strMap → windowLeaseLine)
// in the same one-line-per-lease, mac6-ascending shape as any live
// lease.
func TestWindowPrintStatusGraceLeaseLine(t *testing.T) {
	var b bytes.Buffer
	windowPrintStatus(&b, 0, nil, nil, map[string]any{
		"97c1ac": map[string]any{"holder": "h1", "since": "2026-12-13T14:00:00Z", "grace_deadline": "2026-12-13T14:05:00Z"},
	}, "")
	want := "no active seat windows\n" +
		"  lease 97c1ac: holder=h1 since=2026-12-13T14:00:00Z (grace until 2026-12-13T14:05:00Z)\n"
	if b.String() != want {
		t.Fatalf("windowPrintStatus = %q, want %q", b.String(), want)
	}
}

// TestWindowCLIStatusNoLeaseOutputUnchanged: with nothing held, the
// human output stays byte-for-byte the pre-lease shape — the lease
// listing must not add a single line.
func TestWindowCLIStatusNoLeaseOutputUnchanged(t *testing.T) {
	dir := t.TempDir()
	sock := startWindowDaemon(t, filepath.Join(dir, "seat-window.json"))

	var out, errb bytes.Buffer
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "status", "--sock", sock}); code != exitOK {
		t.Fatalf("window status exit=%d: %q %q", code, out.String(), errb.String())
	}
	if out.String() != "no active seat windows\n" {
		t.Fatalf("window status stdout = %q, want exactly %q", out.String(), "no active seat windows\n")
	}
}

// TestWindowCLIStatusOfflineOmitsLeases: the offline leg's JSON stays
// exactly its own shape — "offline": true and NO leases key (there is
// no daemon to ask; the disk store knows windows, not leases).
func TestWindowCLIStatusOfflineOmitsLeases(t *testing.T) {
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
		t.Error("xuansi window status spawned a serve — the offline leg must never conjure a daemon")
		return noOpCmd()
	}
	ensureBeforeDial = func(string) error {
		t.Error("xuansi window status reached the auto-spawn preflight — the offline leg must dial directly")
		return errors.New("unreachable")
	}
	t.Cleanup(func() { serveSpawn, ensureBeforeDial = origSpawn, origEnsure })

	var out, errb bytes.Buffer
	if code := run(strings.NewReader(""), &out, &errb, []string{"window", "status", "--sock", sock, "--json"}); code != exitOK {
		t.Fatalf("offline window status --json exit=%d: %q %q", code, out.String(), errb.String())
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil {
		t.Fatalf("offline status --json is not JSON: %v (%q)", err, out.String())
	}
	if m["offline"] != true {
		t.Fatalf("offline status --json = %v, want offline true", m)
	}
	if _, has := m["leases"]; has {
		t.Fatalf("offline status --json carries leases (the offline leg omits the key): %v", m)
	}
}

// TestWindowUsageDocumentsStatusLeases: the usage text documents
// status's leases key — where it comes from, what shape it carries,
// and which leg omits it — the facts a script author cannot discover
// any other way.
func TestWindowUsageDocumentsStatusLeases(t *testing.T) {
	for _, frag := range []string{`"leases"`, "held check", "omits it"} {
		if !strings.Contains(windowUsageText, frag) {
			t.Fatalf("windowUsageText must document status's leases (%q)", frag)
		}
	}
}
