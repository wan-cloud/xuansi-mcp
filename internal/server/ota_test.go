package server

// ota_test.go — the OTA face's server-half boardless legs:
// ota.push through the daemon socket against a scripted fake
// controller (the no-op row, the occupant refusal + force push, the
// era gate), ota.status's verbatim crossing, the hello ota trio's
// passthrough into list_boards, and the ops-face allowlist's five new
// ota entries.

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"xuansi/internal/board"
	"xuansi/internal/discover"
	"xuansi/internal/replclient"
	"xuansi/internal/testutil"
)

// mkOtaBin builds a plausible image: the 0xE9 magic, a 256B app_desc
// at 0x20 (magic 0xABCD5432, version, elf sha) — ota.ParseAppDesc's
// frozen coordinates. Answers (path, elfShaHex, fileSHA).
func mkOtaBin(t *testing.T, ver, elfHex string) (string, string, string) {
	t.Helper()
	sha, err := hex.DecodeString(elfHex)
	if err != nil || len(sha) != 32 {
		t.Fatalf("fixture sha %q: %v", elfHex, err)
	}
	bin := make([]byte, 0x20+256)
	bin[0] = 0xE9
	d := bin[0x20:]
	binary.LittleEndian.PutUint32(d[0:4], 0xABCD5432)
	copy(d[0x10:0x30], ver)
	copy(d[0x90:0xB0], sha)
	p := filepath.Join(t.TempDir(), "app.bin")
	if err := os.WriteFile(p, bin, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(bin)
	return p, elfHex, hex.EncodeToString(sum[:])
}

// armOtaUpload installs the ota lane hook under the fake's lock (the
// script callback runs on whatever goroutine dials first — the startup
// audit's — so the field write must not race the request goroutine's
// locked read).
func (f *fakeCtl) armOtaUpload(fn func(data []byte, sha string) (string, error)) {
	f.mu.Lock()
	f.otaUpload = fn
	f.mu.Unlock()
}

// scriptOtaHello arms the fake's hello with the v10 era + the ota trio.
func scriptOtaHello(f *fakeCtl, proto int64, slot, imgState, otaSha string) {
	f.on("hello", func(args map[string]any) (map[string]any, *replclient.OpError) {
		return map[string]any{
			"protocol_ver": proto, "role": "controller", "fw_build": "t6test",
			"fw_version": "0.6.0", "ota_slot": slot, "ota_img_state": imgState,
			"ota_sha": otaSha, "boot_epoch": int64(1250), "reset_reason": "poweron",
		}, nil
	})
}

// scriptOtaIdle arms the preflight ota.status with a running identity
// DISTINCT from the pushed bin (the transport legs' precondition).
func scriptOtaIdle(f *fakeCtl, runningSha string) {
	f.on("ota.status", func(args map[string]any) (map[string]any, *replclient.OpError) {
		return map[string]any{
			"state": "idle", "running_ver": "0.6.0", "running_slot": "ota_1",
			"running_sha": runningSha, "img_state": "valid",
		}, nil
	})
}

// newOtaEnv builds the env with the board's fake SCRIPTED FROM BIRTH —
// created and scripted eagerly, BEFORE the server starts (the audit's
// own crossing sights the same hello face the tests assert with — no
// tap-race between the audit's default hello and the test's scripting,
// and no lazy-install race against the test body either: tap dedupes
// per controller, so the first connect's hello IS the sighting; making
// it deterministic is the helper's whole job). The one fake instance
// serves every dial of the test. The env also awaits the audit's TAP
// (the boot sighting) — see the tail comment.
func newOtaEnv(t *testing.T, mac, host string, script func(*fakeCtl)) *env {
	e := newOtaEnvLog(t, mac, host, script, newTestLogf(t, "srv: "))
	// Await the audit's TAP, not just the registry sweep (the env's
	// second ordering window): the sweep lands the
	// BOARD, but the boot SIGHTING the era gate and the hello
	// passthroughs read (protocolVer) is the audit's tap hello — racing
	// it let a loaded baseline's push cross unsighted (the gate read
	// unknown-era, passed, and the row refused on occupants instead of
	// the era; reproduced on BASE under load). newOtaEnvLog stays
	// tap-free for envs that DELIBERATELY break a Resync leg (the
	// audit stops at that error — no tap by design, the Disclosure
	// test's premise); every newOtaEnv script keeps Resync healthy, so
	// "sighted" (protocolVer != 0) always comes here.
	deadline := time.Now().Add(5 * time.Second)
	for e.srv.protocolVer(mac) == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if e.srv.protocolVer(mac) == 0 {
		t.Fatalf("startup audit never tapped %s (no boot sighting after 5s) — the ota env's determinism premise broke", mac)
	}
	return e
}

// newOtaEnvLog is newOtaEnv with the server's log seam injectable
// (the occupant-discovery disclosure test asserts
// the daemon log lines).
func newOtaEnvLog(t *testing.T, mac, host string, script func(*fakeCtl), logf func(format string, args ...any)) *env {
	t.Helper()
	e := &env{
		t:         t,
		fakes:     map[string]*fakeCtl{},
		dialed:    map[string]int{},
		usbFakes:  map[string]*fakeCtl{},
		usbDialed: map[string]int{},
	}
	boards := []discover.Board{mkBoard(mac, host)}
	// EAGER fake (the mechanical fix for a latent flake): created and scripted BEFORE the server starts.
	// The lazy DialTCP install raced the test body's fakeOf read —
	// awaitSweep waits only for the REGISTRY sweep, never the audit's
	// dial, so under load a body touching the fake first read nil (the
	// SIGSEGV the clean-baseline flakes rode). "Scripted from birth"
	// now means it literally; the one instance still serves every dial.
	f := newFakeCtl()
	if script != nil {
		script(f)
	}
	e.fakes[mac] = f
	reg := discover.NewRegistry(nil, nil,
		discover.WithUSB(func(ctx context.Context) ([]discover.Board, error) { return boards, nil }),
		discover.WithMDNS(func(ctx context.Context) ([]discover.Board, error) { return boards, nil }),
	)
	e.sock = filepath.Join(testutil.ShortSockDir(t), "d.sock")
	srv, err := New(Opts{
		SockPath:        e.sock,
		Registry:        reg,
		GraceTTL:        10 * time.Second,
		RefreshInterval: -1,
		Log:             logf,
		BootRecordsDir:  filepath.Join(testutil.ShortSockDir(t), "bootrec"),
		// Provisioning is not the ota envs' subject — stand the provisioner down (their
		// subject is the push face; the sweep would only add scheduler
		// noise — the same isolation newEnvFull applies).
		DisableProvision: true,
		VaultDir:         filepath.Join(testutil.ShortSockDir(t), "vault"),
		NewSupervisor: func(ref board.BoardRef) *board.Supervisor {
			return board.NewSupervisor(ref, board.SupOpts{
				Log: newTestLogf(t, "sup: "),
				DialTCP: func() (board.Controller, error) {
					e.dmu.Lock()
					defer e.dmu.Unlock()
					e.dialed[ref.MAC6]++
					f := e.fakes[ref.MAC6]
					if f == nil {
						return nil, fmt.Errorf("no fake for %s", ref.MAC6)
					}
					return f, nil
				},
				DialUSB: func() (board.Controller, error) {
					return nil, fmt.Errorf("no usb fake (OTA policy: never dialed)")
				},
			})
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.srv = srv
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	awaitSweep(t, srv.reg, 1)
	return e
}

// fakeOf reads the env's fake under the dial lock. The fake is
// installed EAGERLY at construction (the lazy install's nil window —
// the second latent flake — is closed), so this never answers nil for
// the env's own board.
func (e *env) fakeOf(mac6 string) *fakeCtl {
	e.dmu.Lock()
	defer e.dmu.Unlock()
	return e.fakes[mac6]
}

// TestOtaEnvFakeInstalledFromBirth (the second
// latent flake): the ota env's fake is EAGER — created and scripted
// BEFORE the server starts. The lazy install (DialTCP creating the
// fake on the first dial, the audit's goroutine) left a nil-deref
// window: awaitSweep waits only for the REGISTRY sweep, never the
// audit's dial, so a test body touching fakeOf before that dial landed
// read nil (the load-dependent flake on clean baselines).
// Pin: the fake exists the moment the env is
// built — zero dials needed.
func TestOtaEnvFakeInstalledFromBirth(t *testing.T) {
	// the RAW env (no tap-await): the pin is the INSTALL ordering —
	// zero dials needed, the fake exists the moment the env is built.
	e := newOtaEnvLog(t, "97c1ac", "bench-ota.local", func(f *fakeCtl) {
		scriptOtaHello(f, 10, "ota_1", "valid", strings.Repeat("aa", 32))
	}, newTestLogf(t, "srv: "))
	if e.fakeOf("97c1ac") == nil {
		t.Fatal("the ota env's fake must exist from construction (eager install) — the lazy install is the nil-deref window")
	}
}

// TestOtaPushNoOpRow: the daemon sights the board at v10, the preflight
// reports the running image already IS the bin's build — one no-op row,
// zero transport, zero activate.
func TestOtaPushNoOpRow(t *testing.T) {
	const mac = "97c1ac"
	path, elf, _ := mkOtaBin(t, "0.6.0", strings.Repeat("bb", 32))
	e := newOtaEnv(t, mac, "bench-ota.local", func(f *fakeCtl) {
		scriptOtaHello(f, 10, "ota_1", "valid", elf)
		scriptOtaIdle(f, elf) // running == the bin
	})

	c := dialSock(t, e.sock)
	// the pusher holds the lease (2026-11-23): the gate demands
	// it before any row can answer, no-op included.
	lrep, _ := c.call(0, map[string]any{"type": "lease", "board": mac, "holder": "bench-agent"})
	if asMap(lrep["error"]) != nil {
		t.Fatalf("lease: %#v", lrep)
	}
	rep, _ := c.call(1, map[string]any{"type": "ota.push", "boards": []string{mac}, "path": path})
	if rerr := asMap(rep["error"]); rerr != nil {
		t.Fatalf("ota.push: %v", rerr)
	}
	rows, _ := rep["result"].(map[string]any)["rows"].([]any)
	if len(rows) != 1 {
		t.Fatalf("rows = %#v, want 1", rep["result"])
	}
	r := asMap(rows[0])
	if asStr(r["outcome"]) != "no-op" || asStr(r["board"]) != mac {
		t.Fatalf("row = %#v, want %s/no-op", r, mac)
	}
	for _, call := range e.fakeOf(mac).got() {
		if call.op == "ota.begin+0x02" || call.op == "ota.activate" {
			t.Fatalf("a no-op crossed %s — nothing may move", call.op)
		}
	}
}

// TestOtaPushRefusedThenForce: the occupants refusal and its force
// override UNDER the lease gate (2026-11-23): the pusher holds
// the board's lease (the gate's requirement — the lease call binds the
// connection), a running script refuses the unforced push with the
// own lease NEVER in the disclosure, and force pushes through
// (transport + activate + the post-reboot hello triple match).
func TestOtaPushRefusedThenForce(t *testing.T) {
	const mac = "97c1ac"
	path, elf, fileSHA := mkOtaBin(t, "0.7.0", strings.Repeat("cc", 32))
	e := newOtaEnv(t, mac, "bench-ota.local", func(f *fakeCtl) {
		scriptOtaHello(f, 10, "ota_0", "valid", elf) // the post-activate hello reports the NEW build
		scriptOtaIdle(f, strings.Repeat("aa", 32))   // running the OLD build
		f.armOtaUpload(func(data []byte, sha string) (string, error) {
			if sha != fileSHA {
				return "", &replclient.OpError{Op: "ota.begin", Class: "api", Msg: "sha pin mismatch"}
			}
			return "ota_0", nil
		})
		f.on("ota.activate", func(args map[string]any) (map[string]any, *replclient.OpError) {
			return map[string]any{"activated": true, "slot": "ota_0", "ver": "0.7.0", "sha": elf, "reboot": true}, nil
		})
		f.on("ota.confirm", func(args map[string]any) (map[string]any, *replclient.OpError) {
			return map[string]any{"confirmed": true}, nil
		})
	})
	f := e.fakeOf(mac)

	c := dialSock(t, e.sock)
	lrep, _ := c.call(1, map[string]any{"type": "lease", "board": mac, "holder": "bench-agent"})
	if asMap(lrep["error"]) != nil {
		t.Fatalf("lease: %#v", lrep)
	}
	rep, _ := c.call(2, map[string]any{"type": "ota.push", "boards": []string{mac}, "path": path})
	if rerr := asMap(rep["error"]); rerr != nil {
		t.Fatalf("ota.push: %v", rerr)
	}
	rows, _ := rep["result"].(map[string]any)["rows"].([]any)
	r := asMap(rows[0])
	if asStr(r["outcome"]) != "refused" {
		t.Fatalf("outcome = %v, want refused (%#v)", r["outcome"], r)
	}
	if !strings.Contains(asStr(r["detail"]), "running scripts") {
		t.Fatalf("detail = %q, want the running-script occupant listed", asStr(r["detail"]))
	}
	if strings.Contains(asStr(r["detail"]), "lease: holder") {
		t.Fatalf("detail = %q — the pusher's own lease must not appear in the occupants list (the gate's authority, not an obstruction)", asStr(r["detail"]))
	}
	for _, call := range f.got() {
		if call.op == "ota.begin+0x02" {
			t.Fatal("the refused push must not transport")
		}
	}

	rep, _ = c.call(3, map[string]any{"type": "ota.push", "boards": []string{mac}, "path": path, "force": true, "confirm": true})
	if rerr := asMap(rep["error"]); rerr != nil {
		t.Fatalf("ota.push(force): %v", rerr)
	}
	rows, _ = rep["result"].(map[string]any)["rows"].([]any)
	r = asMap(rows[0])
	if asStr(r["outcome"]) != "pushed" {
		t.Fatalf("outcome = %v, want pushed (%#v)", r["outcome"], r)
	}
	if !strings.Contains(asStr(r["detail"]), "triple match") {
		t.Fatalf("detail = %q, want the triple-match account", asStr(r["detail"]))
	}
	from, to := asMap(r["from"]), asMap(r["to"])
	if asStr(from["ver"]) != "0.6.0" || asStr(to["ver"]) != "0.7.0" ||
		asStr(from["slot"]) != "ota_1" || asStr(to["slot"]) != "ota_0" {
		t.Fatalf("from/to = %#v → %#v", from, to)
	}
	sawUpload, sawConfirm := false, false
	for _, call := range f.got() {
		switch call.op {
		case "ota.begin+0x02":
			sawUpload = true
		case "ota.confirm":
			sawConfirm = true
		}
	}
	if !sawUpload || !sawConfirm {
		t.Fatalf("force push crossings: upload=%v confirm=%v, want both", sawUpload, sawConfirm)
	}
}

// TestOtaPushEraGate: a board sighted at protocol_ver 9 refuses — the
// ota.* face is a v10 overlay; force does not help, zero board ops.
func TestOtaPushEraGate(t *testing.T) {
	const mac = "97c1ac"
	path, _, _ := mkOtaBin(t, "0.7.0", strings.Repeat("cc", 32))
	e := newOtaEnv(t, mac, "bench-ota9.local", func(f *fakeCtl) {
		scriptOtaHello(f, 9, "", "", "") // a pre-v10 sighting, from birth
		scriptOtaIdle(f, strings.Repeat("aa", 32))
	})

	c := dialSock(t, e.sock)
	// the first crossing (any board-touching request) sights the era
	if rep, _ := c.call(1, map[string]any{"type": "ota.status", "board": mac}); asMap(rep["error"]) != nil {
		t.Fatalf("ota.status (the sighting crossing): %#v", rep)
	}
	rep, _ := c.call(2, map[string]any{"type": "ota.push", "boards": []string{mac}, "path": path})
	rows, _ := rep["result"].(map[string]any)["rows"].([]any)
	r := asMap(rows[0])
	if asStr(r["outcome"]) != "refused" || !strings.Contains(asStr(r["detail"]), "protocol_ver=9") {
		t.Fatalf("row = %#v, want the era refusal", r)
	}
	for _, call := range e.fakeOf(mac).got() {
		if call.op == "ota.status" && len(call.args) == 0 {
			continue // the sighting crossing itself
		}
		if call.op == "ota.begin+0x02" || call.op == "ota.activate" {
			t.Fatalf("an era-gated board saw %s", call.op)
		}
	}
}

// TestOtaStatusVerbatim: the ro request crosses ota.status and returns
// the board's result verbatim plus the resolved board id — no lease.
func TestOtaStatusVerbatim(t *testing.T) {
	const mac = "97c1ac"
	e := newOtaEnv(t, mac, "bench-ota.local", func(f *fakeCtl) {
		scriptOtaHello(f, 10, "ota_1", "valid", strings.Repeat("aa", 32))
		f.on("ota.status", func(args map[string]any) (map[string]any, *replclient.OpError) {
			return map[string]any{"state": "staged", "slot": "ota_0", "staged_len": int64(1521392),
				"staged_sha": strings.Repeat("dd", 32), "running_slot": "ota_1",
				"running_ver": "0.6.0", "running_sha": strings.Repeat("aa", 32), "img_state": "valid"}, nil
		})
	})

	c := dialSock(t, e.sock)
	rep, _ := c.call(7, map[string]any{"type": "ota.status", "board": mac})
	if rerr := asMap(rep["error"]); rerr != nil {
		t.Fatalf("ota.status: %v", rerr)
	}
	res := asMap(rep["result"])
	if asStr(res["board"]) != mac || asStr(res["state"]) != "staged" || asStr(res["slot"]) != "ota_0" {
		t.Fatalf("result = %#v, want the board's status verbatim + board", res)
	}
	if asInt(res["staged_len"]) != 1521392 {
		t.Fatalf("staged_len = %v", res["staged_len"])
	}
}

// TestListBoardsOtaPassthrough: the hello ota trio rides the boot-
// identity passthrough into list_boards (the boot_epoch precedent).
func TestListBoardsOtaPassthrough(t *testing.T) {
	const mac = "97c1ac"
	e := newOtaEnv(t, mac, "bench-ota.local", func(f *fakeCtl) {
		scriptOtaHello(f, 10, "ota_1", "valid", strings.Repeat("ee", 32))
		scriptOtaIdle(f, strings.Repeat("ee", 32))
	})

	c := dialSock(t, e.sock)
	// a crossing first: the tap's hello enriches the registry entry
	if rep, _ := c.call(1, map[string]any{"type": "ota.status", "board": mac}); asMap(rep["error"]) != nil {
		t.Fatalf("ota.status (the sighting crossing): %#v", rep)
	}
	rep, _ := c.call(2, map[string]any{"type": "list_boards"})
	boards, _ := asMap(rep["result"])["boards"].([]any)
	var found bool
	for _, b := range boards {
		m := asMap(b)
		if asStr(m["mac6"]) != mac {
			continue
		}
		found = true
		if asStr(m["ota_slot"]) != "ota_1" || asStr(m["ota_img_state"]) != "valid" || asStr(m["ota_sha"]) != strings.Repeat("ee", 32) {
			t.Fatalf("ota trio = %v/%v/%v, want ota_1/valid/ee…", m["ota_slot"], m["ota_img_state"], m["ota_sha"])
		}
	}
	if !found {
		t.Fatalf("board %s missing from list_boards: %#v", mac, rep["result"])
	}
}

// TestOpAllowlistOta: the five ota ops ride the op face under the lease
// gate; the allowlist renders exactly 27 with all five present (the
// PSK provisioning face added sec.psk_write/sec.psk_status — and the agent-visible
// projection AgentOps renders exactly 25 without them).
func TestOpAllowlistOta(t *testing.T) {
	const mac = "97c1ac"
	e := newOtaEnv(t, mac, "bench-ota.local", func(f *fakeCtl) {
		scriptOtaHello(f, 10, "ota_1", "valid", strings.Repeat("aa", 32))
		f.on("ota.begin", func(args map[string]any) (map[string]any, *replclient.OpError) {
			return nil, &replclient.OpError{Class: "api", Msg: "ota busy: stream owned by another connection (ota.abort on that connection frees it)"}
		})
	})

	c := dialSock(t, e.sock)
	lrep, _ := c.call(1, map[string]any{"type": "lease", "board": mac, "holder": "h1"})
	if asMap(lrep["error"]) != nil {
		t.Fatalf("lease: %#v", lrep)
	}
	rep, _ := c.call(2, map[string]any{"type": "op", "board": mac, "holder": "h1", "op": "ota.begin",
		"args": map[string]any{"len": 1521392, "sha256": strings.Repeat("ab", 32)}})
	if rerr := asMap(rep["error"]); rerr == nil || !strings.Contains(asStr(rerr["msg"]), "another connection") {
		t.Fatalf("op ota.begin = %#v, want the board's refusal verbatim", rep)
	}

	ops := AllowlistedOps()
	if len(ops) != 27 {
		t.Fatalf("allowlist = %d ops (%v), want 27", len(ops), ops)
	}
	for _, want := range []string{"ota.begin", "ota.abort", "ota.status", "ota.activate", "ota.confirm",
		"sec.psk_write", "sec.psk_status"} {
		var hit bool
		for _, op := range ops {
			if op == want {
				hit = true
			}
		}
		if !hit {
			t.Fatalf("allowlist missing %s (%v)", want, ops)
		}
	}
	// the agent projection hides the sec family (the PSK lifecycle is
	// the daemon's — the MCP seat refuses and never lists these)
	agent := AgentOps()
	if len(agent) != 25 {
		t.Fatalf("AgentOps = %d ops (%v), want 25", len(agent), agent)
	}
	for _, hidden := range []string{"sec.psk_write", "sec.psk_status"} {
		for _, op := range agent {
			if op == hidden {
				t.Fatalf("AgentOps lists the agent-hidden op %s (%v)", hidden, agent)
			}
		}
	}
}

// TestOtaOccupantDiscoveryDisclosure: when
// script.list or la.info refuses during occupant discovery, the
// daemon logs one line per broken leg — the under-disclosure edge (a
// dying script could go unlisted) stays visible in the log while the
// push itself proceeds: the pusher's own lease (the gate's
// requirement, 2026-11-23) never counts as an occupant, so a fully
// broken discovery leaves the occupants list empty and the push lands.
func TestOtaOccupantDiscoveryDisclosure(t *testing.T) {
	const mac = "97c1ac"
	path, elf, fileSHA := mkOtaBin(t, "0.7.0", strings.Repeat("cc", 32))
	var mu sync.Mutex
	var lines []string
	logf := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	e := newOtaEnvLog(t, mac, "bench-ota.local", func(f *fakeCtl) {
		scriptOtaHello(f, 10, "ota_0", "valid", elf)
		scriptOtaIdle(f, strings.Repeat("aa", 32)) // running the OLD build — reaches the occupants leg
		f.on("script.list", func(args map[string]any) (map[string]any, *replclient.OpError) {
			return nil, &replclient.OpError{Op: "script.list", Class: "api", Msg: "scripts view unavailable"}
		})
		f.on("la.info", func(args map[string]any) (map[string]any, *replclient.OpError) {
			return nil, &replclient.OpError{Op: "la.info", Class: "api", Msg: "la view unavailable"}
		})
		armGatePushTail(f, elf, fileSHA)
	}, logf)

	c := dialSock(t, e.sock)
	lrep, _ := c.call(1, map[string]any{"type": "lease", "board": mac, "holder": "bench-agent"})
	if asMap(lrep["error"]) != nil {
		t.Fatalf("lease: %#v", lrep)
	}
	rep, _ := c.call(2, map[string]any{"type": "ota.push", "boards": []string{mac}, "path": path})
	if rerr := asMap(rep["error"]); rerr != nil {
		t.Fatalf("ota.push: %v", rerr)
	}
	rows, _ := rep["result"].(map[string]any)["rows"].([]any)
	r := asMap(rows[0])
	if asStr(r["outcome"]) != "pushed" {
		t.Fatalf("row = %#v, want pushed — a broken discovery leg discloses in the log, it does not block the authorized push", r)
	}

	mu.Lock()
	defer mu.Unlock()
	sawScript, sawLA := false, false
	for _, l := range lines {
		if strings.Contains(l, "script.list") {
			sawScript = true
		}
		if strings.Contains(l, "la.info") {
			sawLA = true
		}
	}
	if !sawScript || !sawLA {
		t.Errorf("occupant discovery disclosure: script.list logged=%v la.info logged=%v — a broken discovery leg must not pass silently (lines: %v)", sawScript, sawLA, lines)
	}
}

// TestSecDialOtaLaneVerdictClasses: the OTA lane preserves the
// sec-dial verdicts' typed chains (R40 — otaLane's failure wrap used
// %v, stringifying the inner error, so a Noise PSK mismatch or a
// legacy-plaintext refusal surfacing through the OTA lane read class
// unreachable at the RPC face). Two faces carry the lane's failure:
// ota.status's request error — where the class and hint live — and
// ota.push's per-board row detail, which names the same authored
// story. Both pinned against the secdial fakes: a Noise-capable fake
// holding a different key (psk_mismatch, hint present, never a
// plaintext fallback), and a plaintext-only fake with the flag off
// (legacy_refused).
func TestSecDialOtaLaneVerdictClasses(t *testing.T) {
	t.Run("psk mismatch", func(t *testing.T) {
		log := &secLog{}
		root := t.TempDir()
		vault := filepath.Join(root, "vault")
		_, daemonPSK := secVault(t, vault, "aabbcc")
		// the forged-id fake: speaks the daemon's psk_id, holds another
		// key — the mismatch surfaces at the AEAD check
		r := startSecResponderForgedID(t, daemonPSK, secKey(t), "noise1")
		host, port := r.addr()
		reg := secPinRegistry(t, "aabbcc", host, port)
		srv := newSecEnv(t, reg, vault, false, log)

		c := dialSock(t, srv.SockPath())
		rep, _ := c.call(1, map[string]any{"type": "ota.status", "board": "aabbcc"})
		er := secErrOf(t, rep)
		if er == nil {
			t.Fatalf("ota.status on a mismatched board succeeded: %#v", rep)
		}
		if asStr(er["class"]) != "psk_mismatch" {
			t.Fatalf("ota.status error class = %q, want psk_mismatch (%#v)", asStr(er["class"]), er)
		}
		if hint := asStr(er["hint"]); !strings.Contains(hint, "USB") {
			t.Fatalf("ota.status error hint = %q, want it to coach the USB reconcile", hint)
		}

		// the push face: the lane's failure rides the per-board row
		binPath, _, _ := mkOtaBin(t, "0.9.0", strings.Repeat("11", 32))
		rep, _ = c.call(2, map[string]any{"type": "lease", "board": "aabbcc", "holder": "sec-ota"})
		if er := secErrOf(t, rep); er != nil {
			t.Fatalf("lease failed: %v", er)
		}
		rep, _ = c.call(3, map[string]any{"type": "ota.push", "boards": []any{"aabbcc"}, "path": binPath, "holder": "sec-ota"})
		if er := secErrOf(t, rep); er != nil {
			t.Fatalf("ota.push request failed outright: %v", er)
		}
		res := asMap(rep["result"])
		rows, _ := res["rows"].([]any)
		if len(rows) != 1 {
			t.Fatalf("ota.push rows = %#v, want the one board's row", res["rows"])
		}
		row := asMap(rows[0])
		if asStr(row["outcome"]) != "failed" {
			t.Fatalf("row outcome = %q, want failed (the lane never opened)", asStr(row["outcome"]))
		}
		if detail := asStr(row["detail"]); !strings.Contains(detail, "PSK") {
			t.Fatalf("row detail = %q, want the lane's authored PSK-mismatch story in it", detail)
		}
		noiseN, plain := r.dials()
		if plain != 0 {
			t.Errorf("plaintext dials = %d, want 0 (a mismatch never falls back — the OTA lane included)", plain)
		}
		if noiseN < 1 {
			t.Errorf("noise dials = %d, want the lane's dial attempts", noiseN)
		}
	})

	t.Run("legacy refused", func(t *testing.T) {
		log := &secLog{}
		root := t.TempDir()
		vault := filepath.Join(root, "vault")
		secVault(t, vault, "aabbcc")
		r := startSecResponder(t, secBoardLegacy, secKey(t), "")
		host, port := r.addr()
		reg := secPinRegistry(t, "aabbcc", host, port)
		srv := newSecEnv(t, reg, vault, false, log)

		c := dialSock(t, srv.SockPath())
		rep, _ := c.call(1, map[string]any{"type": "ota.status", "board": "aabbcc"})
		er := secErrOf(t, rep)
		if er == nil {
			t.Fatalf("ota.status on a plaintext board with the flag off succeeded: %#v", rep)
		}
		if asStr(er["class"]) != "legacy_refused" {
			t.Fatalf("ota.status error class = %q, want legacy_refused (%#v)", asStr(er["class"]), er)
		}
		if asStr(er["hint"]) == "" {
			t.Errorf("ota.status error hint empty — the refusal must coach the way out")
		}

		binPath, _, _ := mkOtaBin(t, "0.9.0", strings.Repeat("22", 32))
		rep, _ = c.call(2, map[string]any{"type": "lease", "board": "aabbcc", "holder": "sec-ota"})
		if er := secErrOf(t, rep); er != nil {
			t.Fatalf("lease failed: %v", er)
		}
		rep, _ = c.call(3, map[string]any{"type": "ota.push", "boards": []any{"aabbcc"}, "path": binPath, "holder": "sec-ota"})
		if er := secErrOf(t, rep); er != nil {
			t.Fatalf("ota.push request failed outright: %v", er)
		}
		rows, _ := asMap(rep["result"])["rows"].([]any)
		if len(rows) != 1 {
			t.Fatalf("ota.push rows = %#v, want the one board's row", rep["result"])
		}
		row := asMap(rows[0])
		if asStr(row["outcome"]) != "failed" {
			t.Fatalf("row outcome = %q, want failed (the lane refused before opening)", asStr(row["outcome"]))
		}
		if detail := asStr(row["detail"]); !strings.Contains(detail, "legacy plaintext is not allowed") {
			t.Fatalf("row detail = %q, want the lane's authored refusal story in it", detail)
		}
	})
}
