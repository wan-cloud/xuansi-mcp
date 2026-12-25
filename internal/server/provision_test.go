package server

// provision_test.go — the zero-ritual provisioner's server half
// (the PSK provisioning face): the provision_state column on the board face, the
// sweep's guard behavior over the daemon's own supervisor plumbing
// (zero-contact for cred-present boards by DIAL COUNTER, the
// vault-empty block with the coach log line, the happy path's op
// sequence over the CDC fake, the board.provisioned event, the
// kill-switch), and the redaction vector over the daemon's whole log
// buffer. All credentials/PSKs are dummy.

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"xuansi/internal/board"
	"xuansi/internal/creds"
	"xuansi/internal/discover"
	"xuansi/internal/replclient"
	"xuansi/internal/testutil"
)

const (
	provDummySSID = "bench-ap-dummy"
	provDummyPSK  = "dummy-wifi-pass-29-bytes-1234"
)

// provEnv is a server env with the provisioner's knobs injectable:
// the vault dir, the kill-switch, and a CAPTURABLE daemon log (the
// no-material vector reads every line the daemon emitted). logNotify
// is the log's wakeup channel (capacity 1): every logf line leaves a
// pending token in it, so sweep's condition loop never sleeps past a
// line that already fired — a fixed poll cadence would flake under
// -race load when the awaited line lands between polls. obsDial
// counts the reconcile lane's usbLaneDial seam (the temporary CDC
// connection — distinct from the supervisor's own DialUSB counter).
type provEnv struct {
	t    *testing.T
	srv  *Server
	sock string

	fakes    map[string]*fakeCtl
	usbFakes map[string]*fakeCtl

	dmu     sync.Mutex
	dialed  map[string]int
	usbDial map[string]int
	obsDial map[string]int

	logMu     sync.Mutex
	logs      []string
	logNotify chan struct{}

	// ctx is the sweep context — the first call and every re-issue ride
	// it. cancel stops any in-flight sweep attempt before the teardown
	// starts, and the env's cleanup then waits for the server's
	// goroutines to drain, so no attempt outlives its env.
	ctx    context.Context
	cancel context.CancelFunc
}

func (e *provEnv) logf(format string, args ...any) {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	e.logs = append(e.logs, fmt.Sprintf(format, args...))
	// non-blocking: the token is a wakeup hint, not a queue — one
	// pending token says "re-check the log", which the condition
	// pass before the select already does
	select {
	case e.logNotify <- struct{}{}:
	default:
	}
}

func (e *provEnv) logText() string {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	return strings.Join(e.logs, "\n")
}

func (e *provEnv) dialedTCP(mac6 string) int {
	e.dmu.Lock()
	defer e.dmu.Unlock()
	return e.dialed[mac6]
}

func (e *provEnv) dialedUSB(mac6 string) int {
	e.dmu.Lock()
	defer e.dmu.Unlock()
	return e.usbDial[mac6]
}

// observerDials reads the reconcile lane's temporary-CDC dial counter
// (usbLaneDial) race-free.
func (e *provEnv) observerDials(mac6 string) int {
	e.dmu.Lock()
	defer e.dmu.Unlock()
	return e.obsDial[mac6]
}

// helloNet scripts a fake's hello reply to carry a net section (the
// sighting's cred source).
func helloNet(f *fakeCtl, ssid, state string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops["hello"] = func(args map[string]any) (map[string]any, *replclient.OpError) {
		return map[string]any{
			"protocol_ver": int64(10), "role": "controller", "fw_build": "dummy123",
			"net": map[string]any{"state": state, "ssid": ssid},
		}, nil
	}
}

// armProvisionOps scripts the USB fake's provisioning legs: wifi.status
// answers cred-less until wifi.setup crosses, then associates (state
// up) after settle. sec.psk_write answers the frozen v10 shape.
func armProvisionOps(f *fakeCtl) {
	var mu sync.Mutex
	setupSeen := false
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops["wifi.status"] = func(args map[string]any) (map[string]any, *replclient.OpError) {
		mu.Lock()
		defer mu.Unlock()
		if setupSeen {
			return map[string]any{"state": "up", "ssid": provDummySSID, "ip": "192.0.2.191", "port": int64(7777)}, nil
		}
		return map[string]any{"state": "off", "ssid": ""}, nil
	}
	f.ops["wifi.setup"] = func(args map[string]any) (map[string]any, *replclient.OpError) {
		mu.Lock()
		setupSeen = true
		mu.Unlock()
		return map[string]any{"state": "connecting"}, nil
	}
	f.ops["sec.psk_write"] = func(args map[string]any) (map[string]any, *replclient.OpError) {
		return map[string]any{"stored": true, "bytes": int64(32)}, nil
	}
}

// armSecReconcileOps scripts the honest multi-slot board's sec face
// (newProvEnv's DEFAULT arming — an arm callback may override): an
// empty slots array (present:false — the just-cleared board) and a
// sec.psk_write that echoes the psk_hex it received as the reply's
// psk_id (computed exactly as the fw does), slot 0, changed:true. The
// reconcile crossing then lands psk-stored.
func armSecReconcileOps(f *fakeCtl) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops["sec.psk_status"] = func(args map[string]any) (map[string]any, *replclient.OpError) {
		return map[string]any{"present": false, "slots": []any{}}, nil
	}
	f.ops["sec.psk_write"] = func(args map[string]any) (map[string]any, *replclient.OpError) {
		id, ok := secIDOfHex(args["psk_hex"])
		if !ok {
			return nil, &replclient.OpError{Op: "sec.psk_write", Class: "api", Msg: "bad psk_hex shape"}
		}
		return map[string]any{"stored": true, "bytes": int64(32), "psk_id": id, "slot": int64(0), "changed": true}, nil
	}
}

// slotState is one fake board's PSK slot count — the state the sec ops
// handlers own and the opt-in hello mirroring answers from. The
// firmware contract: zero slots answers "none" at hello, any slot
// "noise1" (the board re-reads its slot table at every hello).
type slotState struct {
	mu sync.Mutex
	n  int
}

func newSlotState(n int) *slotState { return &slotState{n: n} }

// set replaces the slot count (a wipe writes 0, a key write 1).
func (s *slotState) set(n int) {
	s.mu.Lock()
	s.n = n
	s.mu.Unlock()
}

// word is the hello's sec word the count dictates.
func (s *slotState) word() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n == 0 {
		return "none"
	}
	return "noise1"
}

// mirrorHelloSec opts one fake's hello into the firmware's sec
// contract: the reply gains the "sec" word the fake's own slot table
// dictates — "none" at zero slots, "noise1" otherwise — wrapping
// whatever hello face the fake already carries. Opt-in only: a fake
// without mirroring never answers a sec word (its hellos stay
// byte-identical).
func mirrorHelloSec(f *fakeCtl, slots *slotState) {
	f.mu.Lock()
	base := f.ops["hello"]
	f.mu.Unlock()
	f.on("hello", func(args map[string]any) (map[string]any, *replclient.OpError) {
		res, err := base(args)
		if res != nil {
			res["sec"] = slots.word()
		}
		return res, err
	})
}

// armSecReconcileOpsMirror is armSecReconcileOps with the opt-in hello
// sec mirroring over a shared slot table: the board starts at ZERO
// slots (the externally-cleared shape — an observer hello landing
// inside that window honestly answers "none"), sec.psk_write fills the
// table (later hellos answer "noise1"), and the status handler tracks
// the stored key honestly (present after the write).
func armSecReconcileOpsMirror(f *fakeCtl) {
	slots := newSlotState(0)
	var mu sync.Mutex
	storedID := ""
	f.on("sec.psk_status", func(args map[string]any) (map[string]any, *replclient.OpError) {
		mu.Lock()
		id := storedID
		mu.Unlock()
		if id == "" {
			return map[string]any{"present": false, "slots": []any{}}, nil
		}
		return map[string]any{"present": true, "slots": []any{map[string]any{"slot": int64(0), "psk_id": id}}}, nil
	})
	f.on("sec.psk_write", func(args map[string]any) (map[string]any, *replclient.OpError) {
		id, ok := secIDOfHex(args["psk_hex"])
		if !ok {
			return nil, &replclient.OpError{Op: "sec.psk_write", Class: "api", Msg: "bad psk_hex shape"}
		}
		mu.Lock()
		storedID = id
		mu.Unlock()
		slots.set(1)
		return map[string]any{"stored": true, "bytes": int64(32), "psk_id": id, "slot": int64(0), "changed": true}, nil
	})
	mirrorHelloSec(f, slots)
}

// secIDOfHex computes the psk_id one master hex derives to — the dummy
// echo path the fake's write reply rides (the same formula as the
// production PSKID(DerivePSK(master)); the value never reaches a log
// line, only op replies, as the contract allows).
func secIDOfHex(v any) (string, bool) {
	masterHex, _ := v.(string)
	raw, err := hex.DecodeString(masterHex)
	if err != nil {
		return "", false
	}
	sub, err := replclient.DerivePSK(raw)
	if err != nil {
		return "", false
	}
	id := replclient.PSKID(sub)
	return hex.EncodeToString(id[:]), true
}

// helloCount reads a fake's hello counter race-free.
func (f *fakeCtl) helloCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hellos
}

// newProvEnv builds a serving Server over usb-only boards (the
// zero-ritual's habitat) with the provisioner's Opts injectable. arm
// (optional) scripts the fakes BEFORE Start — the startup audit's own
// provision sweep rides the armed handlers from the first crossing.
func newProvEnv(t *testing.T, vaultDir string, disable bool, arm func(b discover.Board, tcp, usb *fakeCtl), boards ...discover.Board) *provEnv {
	t.Helper()
	e := &provEnv{
		t: t, fakes: map[string]*fakeCtl{}, usbFakes: map[string]*fakeCtl{},
		dialed: map[string]int{}, usbDial: map[string]int{}, obsDial: map[string]int{},
		logNotify: make(chan struct{}, 1),
	}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	t.Cleanup(e.cancel) // no cancel leak when New or Start fails below
	for _, b := range boards {
		e.fakes[b.MAC6] = newFakeCtl()
		e.usbFakes[b.MAC6] = newFakeCtl()
		helloNet(e.fakes[b.MAC6], "", "off")
		helloNet(e.usbFakes[b.MAC6], "", "off")
		// the honest multi-slot sec face rides every fake by default
		// (an arm callback may override either op): the reconcile
		// crossing on a provisioned board lands instead of tripping on
		// an unknown op.
		armSecReconcileOps(e.fakes[b.MAC6])
		armSecReconcileOps(e.usbFakes[b.MAC6])
	}
	if arm != nil {
		for _, b := range boards {
			arm(b, e.fakes[b.MAC6], e.usbFakes[b.MAC6])
		}
	}
	reg := discover.NewRegistry(nil, nil,
		discover.WithUSB(func(ctx context.Context) ([]discover.Board, error) {
			return boards, nil
		}),
		discover.WithMDNS(func(ctx context.Context) ([]discover.Board, error) {
			// only boards that actually carry an mdns source answer mDNS
			// (the usb-only habitat stays mdns-silent)
			var out []discover.Board
			for _, b := range boards {
				if hasSource(b, discover.SourceMDNS) {
					out = append(out, b)
				}
			}
			return out, nil
		}),
	)
	e.sock = filepath.Join(testutil.ShortSockDir(t), "p.sock")
	srv, err := New(Opts{
		SockPath:         e.sock,
		Registry:         reg,
		GraceTTL:         10 * time.Second,
		RefreshInterval:  -1,
		Log:              e.logf,
		BootRecordsDir:   filepath.Join(testutil.ShortSockDir(t), "bootrec"),
		VaultDir:         vaultDir,
		DisableProvision: disable,
		ProvisionWait:    1500 * time.Millisecond, // a Consider goroutine never outlives its env (the 30s production window would shadow later tests under -race load)
		NewSupervisor: func(ref board.BoardRef) *board.Supervisor {
			return board.NewSupervisor(ref, board.SupOpts{
				Log: e.logf,
				DialTCP: func() (board.Controller, error) {
					e.dmu.Lock()
					e.dialed[ref.MAC6]++
					f := e.fakes[ref.MAC6]
					e.dmu.Unlock()
					if f == nil {
						return nil, fmt.Errorf("no fake for %s", ref.MAC6)
					}
					return f, nil
				},
				DialUSB: func() (board.Controller, error) {
					e.dmu.Lock()
					e.usbDial[ref.MAC6]++
					f := e.usbFakes[ref.MAC6]
					e.dmu.Unlock()
					if f == nil {
						return nil, fmt.Errorf("no usb fake for %s", ref.MAC6)
					}
					return f, nil
				},
			})
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.srv = srv
	// the reconcile lane's CDC seam: the usb fake answers the temporary
	// observer connection (a warm CDC controller is the supervisor's
	// own usb fake and never reaches this seam). Overridden between
	// New and Start — nothing dials before Start.
	srv.usbLaneDial = func(ctx context.Context, b discover.Board) (board.Controller, error) {
		e.dmu.Lock()
		e.obsDial[b.MAC6]++
		f := e.usbFakes[b.MAC6]
		e.dmu.Unlock()
		if f == nil {
			return nil, fmt.Errorf("no usb fake for %s", b.MAC6)
		}
		return f, nil
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		// ordered teardown: stop the sweep attempts first (their ops and
		// the association wait are ctx-aware), then close, then hold the
		// env until every server goroutine has exited.
		e.cancel()
		srv.Close()
		select {
		case <-srv.done:
		case <-time.After(5 * time.Second):
			e.t.Errorf("server goroutines did not drain within 5s of Close")
		}
	})
	awaitSweep(t, srv.reg, len(boards))
	return e
}

// sweep runs a provision sweep and waits for the evidence: awaitOp
// non-empty polls BOTH fakes for the op (the lane reuses a warm
// controller when one is live); awaitOp "" waits on the daemon log for
// awaitLog instead; both "" is the pure zero-contact quiet window.
// The wait is event-shaped: the condition is checked FIRST, then the
// select parks on logNotify (a log line), a 5ms ticker (the fake
// counters move without a log line), or the 10s deadline timer. A log
// line that lands between the condition check and the select leaves
// its token in the capacity-1 channel — no wakeup is ever lost.
//
// While evidence is awaited the sweep RE-ISSUES every 25ms: the
// startup audit's own Consider goroutine (an unsighted board, or an
// attempt already in flight) may still hold the provisioner's
// per-board busy lock when the first call lands, and a call that loses
// the lock is dropped as a silent OutcomeSkip (newProvEnv sets
// RefreshInterval=-1, so no refresh loop would ever re-sweep). A
// re-issue is harmless: an attempt in flight keeps the lock and the
// duplicate skips the same way; a provisioned board skips on its
// sighting before the lock.
func (e *provEnv) sweep(awaitOp, awaitLog string) {
	e.t.Helper()
	e.srv.provisionSweep(e.ctx)
	if awaitOp == "" && awaitLog == "" {
		time.Sleep(200 * time.Millisecond) // zero-contact quiet window
		return
	}
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	resweep := time.NewTicker(25 * time.Millisecond)
	defer resweep.Stop()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for {
		if awaitOp != "" && (e.usbFakes["d75884"].called(awaitOp) > 0 || e.fakes["d75884"].called(awaitOp) > 0) {
			return
		}
		if awaitLog != "" && strings.Contains(e.logText(), awaitLog) {
			return
		}
		select {
		case <-e.logNotify: // a new log line — re-check
		case <-resweep.C: // re-issue: an earlier call may have lost the busy lock
			e.srv.provisionSweep(e.ctx)
		case <-tick.C: // the fake counters move without a log line
		case <-timer.C: // the deadline backstop
			if awaitOp != "" {
				e.t.Fatalf("provision sweep never crossed %s on any fake (log: %s)", awaitOp, e.logText())
			}
			if awaitLog != "" {
				e.t.Fatalf("provision sweep never logged %q (log: %s)", awaitLog, e.logText())
			}
		}
	}
}

func usbBoard(mac6 string) discover.Board {
	return discover.Board{
		MAC6: mac6, Sources: []string{discover.SourceUSB},
		USBPath: "/dev/serial/by-id/fake-" + mac6,
	}
}

// ---------------------------------------------------------------------------
// provision_state on the board face
// ---------------------------------------------------------------------------

func TestProvisionStateInView(t *testing.T) {
	vdir := t.TempDir()
	if err := creds.SaveWiFi(vdir, provDummySSID, provDummyPSK); err != nil {
		t.Fatal(err)
	}
	// cred-less sighting + armed vault → credless
	e := newProvEnv(t, vdir, true, nil, usbBoard("d75884")) // kill-switch on: no sweep side effects
	helloNet(e.usbFakes["d75884"], "", "off")
	e.srv.reg.Enrich("d75884", &replclient.HelloInfo{Net: map[string]any{"state": "off", "ssid": ""}})
	view := e.srv.boardView(e.srv.reg.Snapshot()[0])
	if got := view["provision_state"]; got != "credless" {
		t.Fatalf("provision_state = %v, want credless", got)
	}
	// the same sighting against an EMPTY vault → vault-empty (the daemon
	// wanted to provision but couldn't)
	e2 := newProvEnv(t, t.TempDir(), true, nil, usbBoard("d75884"))
	e2.srv.reg.Enrich("d75884", &replclient.HelloInfo{Net: map[string]any{"state": "off", "ssid": ""}})
	if got := e2.srv.boardView(e2.srv.reg.Snapshot()[0])["provision_state"]; got != "vault-empty" {
		t.Fatalf("provision_state = %v, want vault-empty", got)
	}
	// a cred-showing sighting → ok
	e3 := newProvEnv(t, t.TempDir(), true, nil, usbBoard("d75884"))
	e3.srv.reg.Enrich("d75884", &replclient.HelloInfo{Net: map[string]any{"state": "up", "ssid": "set-already"}})
	if got := e3.srv.boardView(e3.srv.reg.Snapshot()[0])["provision_state"]; got != "ok" {
		t.Fatalf("provision_state = %v, want ok", got)
	}
	// never sighted → honestly absent
	e4 := newProvEnv(t, t.TempDir(), true, nil, usbBoard("d75884"))
	if _, ok := e4.srv.boardView(e4.srv.reg.Snapshot()[0])["provision_state"]; ok {
		t.Fatal("provision_state must be absent before any sighting (the daemon cannot know without a crossing)")
	}
}

// TestProvisionStateIgnoresLegacyPSKHex pins the pairwise vault's
// state contract: the legacy host-wide psk.hex is UNUSED state — even
// a corrupt one beside a healthy creds.json must NOT render
// vault-error (Load reads only creds.json now). The board face sees
// the honest credless state; a corrupt PER-BOARD key file surfaces
// where it is used (a dial or a provisioning log line naming the
// file), never as a provision_state. A genuinely broken vault (a
// malformed creds.json) is still vault-error — the split the original
// provisioning review triage pinned.
func TestProvisionStateIgnoresLegacyPSKHex(t *testing.T) {
	vdir := t.TempDir()
	if err := creds.SaveWiFi(vdir, provDummySSID, provDummyPSK); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vdir, "psk.hex"), []byte("corrupt-not-hex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newProvEnv(t, vdir, true, nil, usbBoard("d75884")) // kill-switch on: the view only, no sweep side effects
	e.srv.reg.Enrich("d75884", &replclient.HelloInfo{Net: map[string]any{"state": "off", "ssid": ""}})
	got, _ := e.srv.boardView(e.srv.reg.Snapshot()[0])["provision_state"].(string)
	if got != "credless" {
		t.Fatalf("provision_state = %q, want credless (a corrupt legacy psk.hex is unused state, not a vault read failure)", got)
	}

	// a genuinely broken vault (malformed creds.json) IS vault-error —
	// NOT vault-empty, whose coach (`xuansi creds set`) is the fix for
	// exactly this corruption
	broken := t.TempDir()
	if err := os.WriteFile(filepath.Join(broken, "creds.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	e2 := newProvEnv(t, broken, true, nil, usbBoard("d75884"))
	e2.srv.reg.Enrich("d75884", &replclient.HelloInfo{Net: map[string]any{"state": "off", "ssid": ""}})
	if got := e2.srv.boardView(e2.srv.reg.Snapshot()[0])["provision_state"]; got != "vault-error" {
		t.Fatalf("provision_state = %v, want vault-error (a malformed creds.json is a broken vault, not an empty one)", got)
	}

	// the ok verdict still outranks a broken vault: a cred-showing
	// sighting needs no vault read at all.
	e5 := newProvEnv(t, vdir, true, nil, usbBoard("d75884"))
	e5.srv.reg.Enrich("d75884", &replclient.HelloInfo{Net: map[string]any{"state": "up", "ssid": "set-already"}})
	if got := e5.srv.boardView(e5.srv.reg.Snapshot()[0])["provision_state"]; got != "ok" {
		t.Fatalf("provision_state = %v, want ok (a cred-showing sighting needs no vault)", got)
	}
}

// ---------------------------------------------------------------------------
// GUARD HARD: cred-present boards receive zero contact
// ---------------------------------------------------------------------------

func TestProvisionSweepZeroTouchCredPresent(t *testing.T) {
	vdir := t.TempDir()
	if err := creds.SaveWiFi(vdir, provDummySSID, provDummyPSK); err != nil {
		t.Fatal(err)
	}
	// (a) a live mDNS source: the board is ON the WiFi — zero
	// PROVISIONING contact: no supervisor dial on either route, no
	// wifi.* op. The reconcile's one observer crossing now runs (the
	// USB transport carries the PSK ops' authority): the temporary CDC
	// lane, sec ops only.
	e := newProvEnv(t, vdir, false, nil, discover.Board{
		MAC6: "d75884", Sources: []string{discover.SourceUSB, discover.SourceMDNS},
		USBPath: "/dev/serial/by-id/fake-d75884", // no Host: mdns-live but not TCP-dialable — the startup audit skips it, isolating the sweep's dials
	})
	// settle the startup audit's own reconcile crossing before
	// asserting: its completion line is the deterministic signal that
	// the crossing has run (a fixed quiet window could assert
	// observerDials before a slow machine's crossing opened the lane).
	// The wait's re-issued sweeps skip on the crossing's memo, so the
	// zero-contact counters stay exact.
	e.sweep("", "reconciled over USB")
	if n := e.dialedUSB("d75884"); n != 0 {
		t.Fatalf("usb dials = %d, want 0 (a WiFi-live board is zero-contact for the setup flow)", n)
	}
	if n := e.dialedTCP("d75884"); n != 0 {
		t.Fatalf("tcp dials = %d, want 0", n)
	}
	if n := e.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials = %d, want 1 (one observer crossing per sighting)", n)
	}
	for _, c := range e.usbFakes["d75884"].snapshotCalls() {
		if strings.HasPrefix(c.op, "wifi.") {
			t.Fatalf("the reconcile crossed %s — WiFi credentials are out of the reconcile's scope", c.op)
		}
	}

	// (b) a cred-showing sighting on a usb-only board: same contract.
	// The vault starts EMPTY (the startup sweep blocks with zero
	// contact); the daemon's OWN crossing (watch_events warming the
	// controller) lands a cred-showing sighting; only then is the vault
	// armed live — the sweep must not provision (no supervisor USB
	// dial, no wifi.* op); the reconcile crosses once on its own
	// temporary lane instead.
	e2 := newProvEnv(t, t.TempDir(), false, func(_ discover.Board, tcp, _ *fakeCtl) {
		helloNet(tcp, "still-there", "fail") // the warm controller's hello sighting shows creds
	}, usbBoard("d75884"))
	w := dialSock(t, e2.sock)
	if rep, _ := w.call(1, map[string]any{"type": "watch_events", "board": "d75884"}); asMap(rep["error"]) != nil {
		t.Fatalf("watch: %#v", rep)
	}
	if err := creds.SaveWiFi(vdir, provDummySSID, provDummyPSK); err != nil {
		t.Fatal(err)
	}
	// settle this sweep's own reconcile crossing before asserting
	// (the startup sweep already skipped the unsighted board — this
	// call is the crossing's only trigger): the completion line is the
	// deterministic signal that the lane has opened, where a fixed
	// quiet window could assert observerDials before a slow machine's
	// crossing opened it. Re-issues never reach a lane: they lose the
	// busy lock mid-crossing, and past the write-back the cred-less
	// sighting meets the empty vault's blocked line before any dial.
	e2.sweep("", "reconciled over USB")
	if n := e2.dialedUSB("d75884"); n != 0 {
		t.Fatalf("usb dials = %d, want 0 (a cred-sighted board is zero-contact for the setup flow)", n)
	}
	if n := e2.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials = %d, want 1 (one observer crossing per sighting)", n)
	}
	for _, c := range e2.usbFakes["d75884"].snapshotCalls() {
		if strings.HasPrefix(c.op, "wifi.") {
			t.Fatalf("the reconcile crossed %s — WiFi credentials are out of the reconcile's scope", c.op)
		}
	}
}

// ---------------------------------------------------------------------------
// vault empty: blocked, coached, zero contact
// ---------------------------------------------------------------------------

func TestProvisionSweepVaultEmptyBlocked(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, nil, usbBoard("d75884")) // empty vault dir
	e.srv.reg.Enrich("d75884", &replclient.HelloInfo{Net: map[string]any{"state": "off", "ssid": ""}})
	e.sweep("", "zero-ritual blocked")
	if n := e.dialedUSB("d75884"); n != 0 {
		t.Fatalf("usb dials = %d, want 0 (nothing to provision with — no pointless reboot)", n)
	}
	log := e.logText()
	if !strings.Contains(log, "xuansi creds set") {
		t.Fatalf("the blocked leg must log the coach line: %q", log)
	}
}

// ---------------------------------------------------------------------------
// the happy path over the daemon's own supervisor plumbing
// ---------------------------------------------------------------------------

func TestProvisionSweepProvisionsCredlessUSBBoard(t *testing.T) {
	vdir := t.TempDir()
	if err := creds.SaveWiFi(vdir, provDummySSID, provDummyPSK); err != nil {
		t.Fatal(err)
	}
	psk, err := creds.EnsureBoardPSK(vdir, "d75884") // the board's own pairwise key
	if err != nil {
		t.Fatal(err)
	}
	e := newProvEnv(t, vdir, false, func(_ discover.Board, _, usb *fakeCtl) { armProvisionOps(usb) }, usbBoard("d75884"))

	// the startup audit's own sweep (armed from the start) provisions
	// the board — the plug-in-and-it-works entry, no test-driven sweep
	// needed; this one waits for it.
	e.sweep("sec.psk_write", "")

	f := e.usbFakes["d75884"]
	// the sequence: wifi.status (cred-less verdict) → wifi.setup (the
	// vault pair) → sec.psk_write (the board's own per-board key)
	calls := f.snapshotCalls()
	var status1, setup, pskW = -1, -1, -1
	for i, c := range calls {
		switch c.op {
		case "wifi.status":
			if status1 == -1 {
				status1 = i
			}
		case "wifi.setup":
			if setup == -1 {
				setup = i
			}
		case "sec.psk_write":
			if pskW == -1 {
				pskW = i
			}
		}
	}
	if status1 == -1 || setup == -1 || pskW == -1 || !(status1 < setup && setup < pskW) {
		t.Fatalf("op order wrong (want wifi.status → wifi.setup → sec.psk_write): %v", callNames(calls))
	}
	if a := findCall(calls, "wifi.setup"); a["ssid"] != provDummySSID || a["pass"] != provDummyPSK {
		t.Fatalf("wifi.setup args = %v, want the vault pair", a)
	}
	if a := findCall(calls, "sec.psk_write"); a["psk_hex"] != psk {
		t.Fatalf("sec.psk_write psk_hex = %v, want the board's ensured per-board key", a["psk_hex"])
	}

	// the redaction vector over the daemon's WHOLE log buffer: the
	// sweep + provisioning crossed wifi.setup/sec.psk_write with the
	// vault's material, and none of it may appear in any log line.
	log := e.logText()
	for _, secret := range []string{provDummyPSK, psk} {
		if strings.Contains(log, secret) {
			t.Fatalf("daemon log leaked secret material: %q", log)
		}
	}
}

// the board.provisioned event leg: a watcher is subscribed (which
// pre-warms a controller — the gentle lane reuses it instead of
// opening CDC), the sweep provisions over that warm link, and the
// event reaches the watcher with zero secret fields.
func TestProvisionSweepEmitsProvisionedEvent(t *testing.T) {
	// the vault starts EMPTY (the startup sweep blocks with zero
	// contact), a watcher subscribes (pre-warming a controller the
	// gentle lane must REUSE — no CDC open), then the owner arms the
	// vault LIVE and the sweep provisions: the event reaches the
	// watcher with zero secret fields.
	vdir := t.TempDir()
	e := newProvEnv(t, vdir, false, func(_ discover.Board, tcp, usb *fakeCtl) { armProvisionOps(tcp); armProvisionOps(usb) }, usbBoard("d75884"))
	w := dialSock(t, e.sock)
	if rep, _ := w.call(1, map[string]any{"type": "watch_events", "board": "d75884"}); asMap(rep["error"]) != nil {
		t.Fatalf("watch: %#v", rep)
	}
	beforeUSB := e.dialedUSB("d75884")
	if err := creds.SaveWiFi(vdir, provDummySSID, provDummyPSK); err != nil {
		t.Fatal(err)
	}

	e.sweep("sec.psk_write", "")

	// the warm (TCP-route) controller was reused — no CDC open happened
	if n := e.dialedUSB("d75884"); n != beforeUSB {
		t.Fatalf("usb dials moved %d → %d — a warm controller must be reused, not CDC-opened", beforeUSB, n)
	}
	// the event (the tap may also deliver bookkeeping events first —
	// scan for the provisioned kind, bounded)
	var data map[string]any
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ev := w.recv()
		inner := asMap(asMap(ev["event"])["data"])
		if asStr(inner["kind"]) == "board.provisioned" {
			data = inner
			break
		}
	}
	if data == nil {
		t.Fatal("board.provisioned event never reached the watcher")
	}
	if asStr(data["board"]) != "d75884" || asStr(data["ssid"]) != provDummySSID {
		t.Fatalf("event board/ssid = %v/%v", data["board"], data["ssid"])
	}
	if _, leaked := data["psk"]; leaked {
		t.Fatal("the provisioned event must carry no psk field (zero secret fields)")
	}
	if asStr(data["ip"]) != "192.0.2.191" {
		t.Fatalf("event ip = %v, want the association's address", data["ip"])
	}
	if log := e.logText(); strings.Contains(log, provDummyPSK) {
		t.Fatalf("daemon log leaked the wifi psk: %q", log)
	}
}

// A sweep that loses the provisioner's busy lock is dropped silently,
// and nothing else re-sweeps this environment (no refresh loop) — so
// the awaited sweep must be RE-ISSUED until the evidence lands. The
// collision is forced here on the op-awaited path: the startup audit's
// own attempt parks inside a fake op while holding the per-board lock
// when the test-driven call lands, and is then released to FAIL (the
// vault changes with it, so the failure ledger re-arms). From that
// point only a re-issued sweep can deliver the op — a single-shot
// sweep waits out its whole deadline. Its own ordering is timing-based
// (a silent lock loss leaves nothing to wait on): a runner that stalls
// the first spawned goroutine past the release still passes it without
// exercising the re-issue — TestProvisionSweepAwaitedOpIsReissued pins
// the contract with no timing assumption.
func TestProvisionSweepAwaitedOpSurvivesBusyLockCollision(t *testing.T) {
	vdir := t.TempDir()
	if err := creds.SaveWiFi(vdir, "ssid-before", provDummyPSK); err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	e := newProvEnv(t, vdir, false, func(_ discover.Board, tcp, usb *fakeCtl) {
		armProvisionOps(tcp)
		armProvisionOps(usb)
		usb.on("wifi.status", func(map[string]any) (map[string]any, *replclient.OpError) {
			<-gate
			return nil, &replclient.OpError{Op: "wifi.status", Class: "api", Msg: "forced failure: the parked startup attempt"}
		})
	}, usbBoard("d75884"))
	defer release()

	// the startup attempt is parked inside the op, holding the lock
	usb := e.usbFakes["d75884"]
	deadline := time.Now().Add(5 * time.Second)
	for usb.called("wifi.status") == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if usb.called("wifi.status") == 0 {
		t.Fatal("the startup attempt never reached wifi.status")
	}

	// once the test-driven first call has landed (and lost the lock):
	// let the parked attempt fail, then re-arm with a changed vault
	go func() {
		time.Sleep(500 * time.Millisecond)
		release()
		time.Sleep(200 * time.Millisecond)
		usb.on("wifi.status", func(map[string]any) (map[string]any, *replclient.OpError) {
			return map[string]any{"state": "up", "ssid": "", "ip": "192.0.2.191", "port": int64(7777)}, nil
		})
		_ = creds.SaveWiFi(vdir, "ssid-after", provDummyPSK)
	}()
	e.sweep("sec.psk_write", "")

	// the re-issued sweep did the work against the changed vault
	if a := findCall(usb.snapshotCalls(), "wifi.setup"); a["ssid"] != "ssid-after" {
		t.Fatalf("wifi.setup args = %v, want the re-armed vault's pair", a)
	}
}

// The re-issue contract on the op-awaited path with no timing
// assumption: the first sweep provably RAN and provably could not
// deliver — the vault is empty, so the sighted cred-less board is
// blocked and the coach line lands in the log — and only once that
// is on record is the vault armed. With RefreshInterval=-1 the env
// holds exactly TWO non-re-issue provisionSweep calls: the startup
// audit's tail sweep and e.sweep's initial call. A Consider that
// finds the empty vault logs the blocked line and returns at once,
// never touching the board in that run, so every blocked line on
// record is one Consider run finished against the empty vault. The
// pivot waits for TWO such lines: under a single-shot e.sweep only
// those two calls can produce them, so both must have finished and
// no Consider run is left that could observe the armed vault — a
// delivery cannot happen under any goroutine schedule (no vacuous
// pass). The startup audit's tail sweep landing BEFORE the sighting
// skips silently and contributes no line; a re-issue then supplies
// the second.
func TestProvisionSweepAwaitedOpIsReissued(t *testing.T) {
	vdir := t.TempDir() // starts EMPTY
	e := newProvEnv(t, vdir, false, func(_ discover.Board, tcp, usb *fakeCtl) {
		armProvisionOps(tcp)
		armProvisionOps(usb)
	}, usbBoard("d75884"))
	e.srv.reg.Enrich("d75884", &replclient.HelloInfo{Net: map[string]any{"state": "off", "ssid": ""}}) // sighted, cred-less

	// the ordering pivot: arm the vault only once BOTH sweeps are on
	// record as blocked (two coach lines). The pivot has no arbitrary
	// timeout of its own — CI starvation cannot spuriously fail it —
	// and its lifecycle is tied to the main flow: if sec.psk_write
	// lands before the pivot armed the vault, the pivot never engaged
	// and that is a FAILURE (an arming not ordered behind blocked
	// sweeps would let a single-shot sweep deliver, so a pass would
	// prove nothing).
	armed := make(chan bool, 1)
	var saveErr error
	stopPivot := make(chan struct{})
	pivotDone := make(chan struct{})
	var stopOnce sync.Once
	stopPivotFn := func() { stopOnce.Do(func() { close(stopPivot) }) }
	defer func() { stopPivotFn(); <-pivotDone }() // the pivot goroutine never outlives the test, the Fatalf path included
	go func() {
		defer close(pivotDone)
		tick := time.NewTicker(5 * time.Millisecond) // e.logNotify belongs to e.sweep
		defer tick.Stop()
		for {
			if strings.Count(e.logText(), "zero-ritual blocked") >= 2 {
				saveErr = creds.SaveWiFi(vdir, provDummySSID, provDummyPSK)
				armed <- saveErr == nil
				return
			}
			select {
			case <-stopPivot:
				armed <- false
				return
			case <-tick.C:
			}
		}
	}()

	e.sweep("sec.psk_write", "")
	// arming precedes the op by construction — and the pivot must have
	// engaged for that ordering to hold
	stopPivotFn()
	ok := <-armed // synchronizes with the pivot's write to saveErr
	if saveErr != nil {
		t.Fatalf("arming the vault failed: %v", saveErr)
	}
	if !ok {
		t.Fatal("sec.psk_write landed without the ordering pivot arming the vault")
	}

	// a sweep issued AFTER the arming did the work
	if a := findCall(e.usbFakes["d75884"].snapshotCalls(), "wifi.setup"); a["ssid"] != provDummySSID {
		t.Fatalf("wifi.setup args = %v, want the armed vault's pair", a)
	}
}

// a leased board is the holder's — the sweep must not reboot under them.
func TestProvisionSweepSkipsLeasedBoard(t *testing.T) {
	vdir := t.TempDir()
	if err := creds.SaveWiFi(vdir, provDummySSID, provDummyPSK); err != nil {
		t.Fatal(err)
	}
	// the vault starts EMPTY (the startup sweep blocks with zero
	// contact), the LEASE is taken (the lease itself opens CDC once),
	// and only THEN is the vault armed live — the sweep must refuse to
	// open CDC a second time under the holder.
	e := newProvEnv(t, t.TempDir(), false, nil, usbBoard("d75884"))
	c := dialSock(t, e.sock)
	rep, _ := c.call(1, map[string]any{"type": "lease", "board": "d75884", "holder": "agent-x"})
	if asMap(rep["error"]) != nil {
		t.Fatalf("lease: %#v", rep)
	}
	leaseDials := e.dialedUSB("d75884") // the lease itself opened CDC
	if err := creds.SaveWiFi(vdir, provDummySSID, provDummyPSK); err != nil {
		t.Fatal(err)
	}
	e.sweep("", "")
	if n := e.dialedUSB("d75884"); n != leaseDials {
		t.Fatalf("usb dials = %d after sweep, want unchanged %d (a leased board is the holder's)", n, leaseDials)
	}
}

// the kill-switch: a disabled sweep never touches anything.
func TestProvisionSweepKillSwitch(t *testing.T) {
	vdir := t.TempDir()
	if err := creds.SaveWiFi(vdir, provDummySSID, provDummyPSK); err != nil {
		t.Fatal(err)
	}
	e := newProvEnv(t, vdir, true, nil, usbBoard("d75884")) // DisableProvision
	e.sweep("", "")
	if n := e.dialedUSB("d75884"); n != 0 {
		t.Fatalf("usb dials = %d, want 0 (kill-switch)", n)
	}
	if log := e.logText(); strings.Contains(log, "provision") {
		t.Fatalf("a disabled provisioner must not even log provisioning lines: %q", log)
	}
}

// helpers: the fake's call log, names, one op's args, and a per-op
// call counter (the zero-ritual sweep's await seam).

func (f *fakeCtl) called(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c.op == op {
			n++
		}
	}
	return n
}

func (f *fakeCtl) snapshotCalls() []mockCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]mockCall, len(f.calls))
	copy(out, f.calls)
	return out
}

func callNames(cs []mockCall) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.op
	}
	return out
}

func findCall(cs []mockCall, op string) map[string]any {
	for _, c := range cs {
		if c.op == op {
			return c.args
		}
	}
	return nil
}

// the kill-switch's SECOND layer (the review's fix finding 2): the
// Opts flag wires into the provisioner's own Deps.Disabled — a
// Consider reached AROUND the sweep (a future caller, a direct drive)
// stays stood-down too, not just swept around.
func TestProvisionKillSwitchWiredIntoDeps(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), true, nil, usbBoard("d75884"))
	if out := e.srv.prov.Consider(context.Background(), "d75884", creds.Sight{Sighted: true}); out != creds.OutcomeSkip {
		t.Fatalf("direct Consider under DisableProvision = %s, want skip (Deps.Disabled must be wired from Opts)", out)
	}
	if n := e.dialedUSB("d75884"); n != 0 {
		t.Fatalf("usb dials = %d, want 0", n)
	}
}

// ---------------------------------------------------------------------------
// the reconcile's observer lane (provisionObserverLane)
// ---------------------------------------------------------------------------

// the warm controller is the CDC link: the lane reuses it VERBATIM —
// no usbLaneDial, no hello (an observer hello would demote the
// controller session — the lane structurally refuses instead), and
// the lane is not a Releaser (the controller is not the lane's to
// release).
func TestProvisionObserverLaneReusesWarmCDC(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, nil, usbBoard("d75884"))
	// install a warm CDC controller without crossing it (the
	// endpoint-drift carry-over's adopt seam): hello count zero.
	b, ok := e.srv.lookupExact("d75884")
	if !ok {
		t.Fatal("board missing from the registry")
	}
	db := e.srv.supervisor(b)
	db.connectMu.Lock()
	db.sup.AdoptUSBController(e.usbFakes["d75884"])
	db.connectMu.Unlock()

	lane, err := e.srv.provisionObserverLane(e.ctx, "d75884")
	if err != nil {
		t.Fatalf("provisionObserverLane: %v", err)
	}
	if n := e.observerDials("d75884"); n != 0 {
		t.Fatalf("usbLaneDial calls = %d, want 0 (a warm CDC controller is reused, never re-opened)", n)
	}
	if h := e.usbFakes["d75884"].helloCount(); h != 0 {
		t.Fatalf("warm controller hellos = %d, want 0 before the lane is driven", h)
	}
	if _, herr := lane.Hello(true, "x"); herr == nil {
		t.Fatal("Hello on the warm-controller lane must refuse (an observer hello would demote the controller session)")
	}
	if h := e.usbFakes["d75884"].helloCount(); h != 0 {
		t.Fatalf("warm controller hellos = %d, want 0 (the lane's Hello refusal sends nothing)", h)
	}
	if _, isRel := lane.(creds.Releaser); isRel {
		t.Fatal("the warm-controller lane must not implement Releaser (the controller is not the lane's to release)")
	}
}

// the warm controller is TCP: the reconcile opens its own temporary
// CDC connection (usbLaneDial, exactly once) and leaves the TCP
// controller untouched — no close, no route switch, no
// board.transport event. The temp lane IS a Releaser: Release closes
// the temporary connection, never the TCP one.
//
// The mdns face that warms the controller also licenses the startup
// audit's tail sweep to reconcile this board: its Consider goroutine
// crosses the observer lane once (this env arms the multi-slot sec
// face, and the memo holds every later sweep silent — the
// once-per-USB-sighting contract), its dial landing right after the
// audit's Resync releases connectMu. The test must not race that
// goroutine for the dial counter: the dash after Resync's release is
// microseconds wide, and under full-suite CPU saturation the
// crossing's dial can land between the test's own dial and the read.
// So the crossing is AWAITED first (its completion line is durable in
// the log; the memo pins the total — the env has no refresh loop, so
// nothing later can dial), the lane call's dial is asserted as the
// increment over the settled count, and the awaited shape observes
// the flow-level promise too: the REAL sweep's crossing left the warm
// TCP link exactly as the audit wired it.
func TestProvisionObserverLaneKeepsWarmTCPController(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, nil, discover.Board{
		MAC6: "d75884", Sources: []string{discover.SourceUSB, discover.SourceMDNS},
		USBPath: "/dev/serial/by-id/fake-d75884", Host: "xuansi-d75884.local", Port: 7777,
	})
	// the startup audit warms the TCP controller (Resync over the
	// mdns-faced board); wait for it.
	b, ok := e.srv.lookupExact("d75884")
	if !ok {
		t.Fatal("board missing from the registry")
	}
	db := e.srv.supervisor(b)
	deadline := time.Now().Add(5 * time.Second)
	for db.sup.Transport() != "tcp" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := db.sup.Transport(); got != "tcp" {
		t.Fatalf("warm controller transport = %q, want tcp (the audit never warmed it)", got)
	}
	tcpDials := e.dialedTCP("d75884")
	if tcpDials == 0 {
		t.Fatal("the audit's TCP dial never happened — the warm-controller premise is gone")
	}

	// settle the audit's own reconcile crossing (it runs after the
	// Resync leg, and its completion line is the settle signal): a
	// plain poll is enough — the line is durable in the log, so a
	// missed wakeup costs one 5ms tick, never the verdict.
	deadline = time.Now().Add(10 * time.Second)
	for !strings.Contains(e.logText(), "reconciled over USB") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(e.logText(), "reconciled over USB") {
		t.Fatalf("the startup sweep's reconcile crossing never landed: %q", e.logText())
	}
	// the flow-level promise on that real crossing: the warm TCP link
	// is exactly as the audit left it — no close, no re-dial, no
	// route switch (the observer lane's whole contract).
	if e.fakes["d75884"].Dead() {
		t.Fatal("the warm TCP controller was closed by the sweep's reconcile crossing")
	}
	if got := e.dialedTCP("d75884"); got != tcpDials {
		t.Fatalf("tcp dials = %d after the reconcile crossing, want unchanged %d", got, tcpDials)
	}
	if got := db.sup.Transport(); got != "tcp" {
		t.Fatalf("transport after the reconcile crossing = %q, want tcp (no route switch)", got)
	}

	// the crossing's Release closed the shared usb fake (a temp lane
	// owns its connection); a fresh one isolates THIS call's temporary
	// connection so the Release assertions below keep their teeth.
	e.dmu.Lock()
	e.usbFakes["d75884"] = newFakeCtl()
	e.dmu.Unlock()

	settled := e.observerDials("d75884")
	lane, err := e.srv.provisionObserverLane(e.ctx, "d75884")
	if err != nil {
		t.Fatalf("provisionObserverLane: %v", err)
	}
	if n := e.observerDials("d75884") - settled; n != 1 {
		t.Fatalf("usbLaneDial calls for this lane call = %d, want 1 (the temporary CDC lane)", n)
	}
	tcp := e.fakes["d75884"]
	if tcp.Dead() {
		t.Fatal("the warm TCP controller was closed by the reconcile lane")
	}
	if got := e.dialedTCP("d75884"); got != tcpDials {
		t.Fatalf("tcp dials = %d, want unchanged %d", got, tcpDials)
	}
	if got := db.sup.Transport(); got != "tcp" {
		t.Fatalf("transport after the lane = %q, want tcp (no route switch)", got)
	}
	if log := e.logText(); strings.Contains(log, "board.transport") {
		t.Fatalf("the reconcile lane must never emit a board.transport event: %q", log)
	}
	rel, isRel := lane.(creds.Releaser)
	if !isRel {
		t.Fatal("the temporary lane must implement Releaser (it owns its connection)")
	}
	rel.Release()
	if tcp.Dead() {
		t.Fatal("Release closed the TCP controller — it must close the temporary CDC connection only")
	}
	if !e.usbFakes["d75884"].Dead() {
		t.Fatal("Release must close the temporary CDC connection")
	}
}

// a windowed board is never given an observer lane: refusal at entry,
// zero dials (the sweep skips windowed boards too — this is the lane's
// own guard against a caller around the sweep).
func TestProvisionObserverLaneRefusesWindowedBoard(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, nil, usbBoard("d75884"))
	if _, err := e.srv.seatWindows.Open("d75884", false, time.Minute, "test window", false); err != nil {
		t.Fatalf("open window: %v", err)
	}
	if _, err := e.srv.provisionObserverLane(e.ctx, "d75884"); err == nil {
		t.Fatal("provisionObserverLane must refuse a windowed board")
	}
	if n := e.observerDials("d75884"); n != 0 {
		t.Fatalf("usbLaneDial calls = %d, want 0", n)
	}
	if n := e.dialedUSB("d75884"); n != 0 {
		t.Fatalf("supervisor usb dials = %d, want 0", n)
	}
}

// a registry entry with a USB source but no USBPath has no lane to
// open: the refusal names it, and nothing dials.
func TestProvisionObserverLaneNoUSBPath(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, nil, discover.Board{
		MAC6: "d75884", Sources: []string{discover.SourceUSB},
	})
	if _, err := e.srv.provisionObserverLane(e.ctx, "d75884"); err == nil {
		t.Fatal("provisionObserverLane must refuse a board with no USB path")
	}
	if n := e.observerDials("d75884"); n != 0 {
		t.Fatalf("usbLaneDial calls = %d, want 0", n)
	}
}

// ---------------------------------------------------------------------------
// the sweep's reconcile leg
// ---------------------------------------------------------------------------

// a provisioned, LEASED, USB-sighted board: the sweep considers it
// (the reconcile lane is non-disturbing), the reconcile rides the
// leased WARM CDC controller (the lease's own link — no temporary
// lane), and the TCP fake is never touched.
func TestProvisionSweepReconcilesLeasedUSBBoard(t *testing.T) {
	vdir := t.TempDir()
	if err := creds.SaveWiFi(vdir, provDummySSID, provDummyPSK); err != nil {
		t.Fatal(err)
	}
	e := newProvEnv(t, vdir, false, nil, usbBoard("d75884"))
	// Fence the startup audit's own sweep BEFORE the premise below
	// lands. That sweep considers the not-yet-sighted board on the
	// setup path (the vault is armed, the fake's wifi.setup is
	// unscripted — its crossing always ends at the refusal line), and
	// unfenced it races this test two ways: the crossing's hello
	// write-back lands after the Enrich and erases the ssid premise
	// (every later Consider sees a leased, credless sighting, silently
	// skips, and the reconcile below times out), or a sweep lands
	// between the Enrich and the lease, reconciles over a temporary
	// lane, and its Release closes the usb fake the lease is about to
	// dial. Waiting for the refusal pins the crossing's end; the
	// re-issues this wait spawns lose the busy lock or hit the
	// failed-vault fingerprint — silent skips, never a dial.
	e.sweep("", "wifi.setup refused")
	// the sighting shows credentials: the board is provisioned.
	e.srv.reg.Enrich("d75884", &replclient.HelloInfo{Net: map[string]any{"state": "up", "ssid": "provisioned-ap"}})
	// the lease (usb-only board → the lease opens CDC and holds the
	// warm USB controller).
	c := dialSock(t, e.sock)
	rep, _ := c.call(1, map[string]any{"type": "lease", "board": "d75884", "holder": "agent-x"})
	if asMap(rep["error"]) != nil {
		t.Fatalf("lease: %#v", rep)
	}
	leaseDials := e.dialedUSB("d75884")
	if leaseDials == 0 {
		t.Fatal("the lease itself never opened CDC — the warm-controller premise is gone")
	}
	tcpBefore := len(e.fakes["d75884"].snapshotCalls())

	e.sweep("sec.psk_status", "")

	if n := e.usbFakes["d75884"].called("sec.psk_status"); n == 0 {
		t.Fatal("the reconcile never crossed sec.psk_status on the leased board's USB controller")
	}
	if n := e.observerDials("d75884"); n != 0 {
		t.Fatalf("temporary lane opened %d times — the leased warm CDC controller must be reused (zero disturbance)", n)
	}
	if n := e.dialedUSB("d75884"); n != leaseDials {
		t.Fatalf("supervisor usb dials = %d after the sweep, want unchanged %d", n, leaseDials)
	}
	if got := len(e.fakes["d75884"].snapshotCalls()); got != tcpBefore {
		t.Fatalf("tcp fake calls = %d after the sweep, want unchanged %d (the TCP controller is untouched)", got, tcpBefore)
	}
	if e.fakes["d75884"].Dead() {
		t.Fatal("the TCP controller was closed under the reconcile")
	}
}

// once per USB sighting: two sweeps, one lane opening — the memo holds
// the second sweep silent.
func TestProvisionSweepReconcileOncePerSighting(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, nil, usbBoard("d75884"))
	e.srv.reg.Enrich("d75884", &replclient.HelloInfo{Net: map[string]any{"state": "up", "ssid": "set-already"}})
	e.sweep("", "psk stored") // the first crossing writes the key
	if n := e.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials = %d, want 1", n)
	}
	e.sweep("", "") // the second sweep: the memo holds — no new lane
	if n := e.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials = %d after the second sweep, want 1 (once per USB sighting)", n)
	}
}

// the sweep's reconcile leaves no stale sec word either: the crossing's
// observer hello lands inside the board's zero-slot window (the
// mirror-armed fake answers "none" there — the externally-cleared
// shape), the write-back re-stores this host's key, and the board view
// must carry the reconcile's truth (sec noise1, psk ok) — not the
// pre-write hello's word.
func TestProvisionSweepReconcileCorrectsStaleSecNone(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, func(_ discover.Board, _, usb *fakeCtl) {
		armSecReconcileOpsMirror(usb)
	}, reconcileBoard("d75884"))
	e.sweep("sec.psk_write", "") // the write-back's own evidence

	// the correction is the crossing's tail (after the verdict): await
	// its one log line — on a daemon without the correction the line
	// never comes, the deadline passes, and the view assertions below
	// fail on the stale word.
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(e.logText(), "hello sec snapshot corrected") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	b, ok := e.srv.lookupExact("d75884")
	if !ok {
		t.Fatal("board missing from the registry")
	}
	v := e.srv.boardView(b)
	if v["sec"] != "noise1" {
		t.Fatalf("board view sec = %#v, want noise1 (the write-back's word, not the zero-slot window's)", v["sec"])
	}
	if v["psk"] != "ok" {
		t.Fatalf("board view psk = %#v, want ok (the reconcile verdict)", v["psk"])
	}
	if got := strings.Count(e.logText(), "hello sec snapshot corrected"); got != 1 {
		t.Fatalf("correction log lines = %d, want 1 (only the actual correction logs): %q", got, e.logText())
	}
}

// ---------------------------------------------------------------------------
// the event-driven reconcile re-arms: a seat window's end, an observed
// mismatch dial verdict
// ---------------------------------------------------------------------------

// sweepUntil re-issues the sweep until cond holds. The sweep helper's
// awaitOp/awaitLog watch the FIRST crossing's evidence — already on
// record by the time a re-arm test waits for its SECOND crossing — so
// the re-arm tests wait on their own condition (a lane count, a log
// count). Same re-issue discipline and wakeups as sweep.
func (e *provEnv) sweepUntil(cond func() bool, what string) {
	e.t.Helper()
	e.srv.provisionSweep(e.ctx)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	resweep := time.NewTicker(25 * time.Millisecond)
	defer resweep.Stop()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for {
		if cond() {
			return
		}
		select {
		case <-e.logNotify: // a new log line — re-check
		case <-resweep.C: // re-issue: an earlier call may have lost the busy lock
			e.srv.provisionSweep(e.ctx)
		case <-tick.C: // the fake counters move without a log line
		case <-timer.C: // the deadline backstop
			e.t.Fatalf("provision sweep never delivered %s (log: %s)", what, e.logText())
		}
	}
}

// windowClose RPC drives hWindowClose over the socket (the handler the
// re-arm hook lives in).
func windowClose(t *testing.T, e *provEnv, id int64, req map[string]any) {
	t.Helper()
	c := dialSock(t, e.sock)
	rep, _ := c.call(id, req)
	if er := asMap(rep["error"]); er != nil {
		t.Fatalf("window_close %v: %v", req, er)
	}
}

// reconcileBoard is the re-arm tests' board shape: USB-sighted (the
// reconcile's gate) plus a live mDNS source — WifiLive keeps every
// sweep's Consider on the reconcile path even after the observer
// hello's sighting refresh, so the memo (not a cred-less block) is
// what holds the silent sweeps. No Host: the startup audit's TCP leg
// skips it, isolating the sweep's dials.
func reconcileBoard(mac6 string) discover.Board {
	return discover.Board{
		MAC6: mac6, Sources: []string{discover.SourceUSB, discover.SourceMDNS},
		USBPath: "/dev/serial/by-id/fake-" + mac6,
	}
}

// a window that closed re-arms the reconcile: the sweep inside the
// window is zero-contact (the board still counts as USB-present, its
// bookkeeping survives), the close ends the external tool's seat, and
// the next sweep crosses again.
func TestProvisionSweepRearmsAfterWindowClose(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, nil, reconcileBoard("d75884"))
	e.sweep("", "psk stored") // the memoizing crossing
	if n := e.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials = %d, want 1 (the memoizing crossing)", n)
	}
	if _, err := e.srv.seatWindows.Open("d75884", false, time.Minute, "external tool", false); err != nil {
		t.Fatalf("open window: %v", err)
	}
	e.sweep("", "") // zero contact inside the window
	if n := e.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials inside the window = %d, want 1 (zero contact inside a seat window)", n)
	}
	windowClose(t, e, 30, map[string]any{"type": "window_close", "board": "d75884"})
	if !strings.Contains(e.logText(), "seat window ended — reconcile memo re-armed") {
		t.Fatalf("the close must re-arm the stale bookkeeping: %q", e.logText())
	}
	e.sweepUntil(func() bool { return e.observerDials("d75884") >= 2 },
		"the reconcile lane to re-open after the window closed")
	if n := e.observerDials("d75884"); n != 2 {
		t.Fatalf("reconcile lane dials = %d, want 2 (the window close re-armed the memo)", n)
	}
}

// a window that ended by TTL expiry (no close request ever fires) is
// seen by the sweep as a windowed→not-windowed edge — the same re-arm
// without any request.
func TestProvisionSweepRearmsAfterWindowExpiry(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, nil, reconcileBoard("d75884"))
	e.sweep("", "psk stored") // the memoizing crossing
	if n := e.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials = %d, want 1 (the memoizing crossing)", n)
	}
	// a short-TTL window: the sweep inside it records the windowed
	// state (zero contact), then the TTL lapses — lazy expiry prunes
	// on the next window read, which is the sweep's own.
	if _, err := e.srv.seatWindows.Open("d75884", false, 250*time.Millisecond, "external tool", false); err != nil {
		t.Fatalf("open window: %v", err)
	}
	e.sweep("", "")
	if n := e.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials inside the window = %d, want 1 (zero contact inside a seat window)", n)
	}
	time.Sleep(400 * time.Millisecond)
	e.sweepUntil(func() bool { return e.observerDials("d75884") >= 2 },
		"the reconcile lane to re-open after the window expired")
	if n := e.observerDials("d75884"); n != 2 {
		t.Fatalf("reconcile lane dials = %d, want 2 (the expiry edge re-armed the memo)", n)
	}
	if !strings.Contains(e.logText(), "seat window ended — reconcile memo re-armed") {
		t.Fatalf("the expiry re-arm must leave its log line: %q", e.logText())
	}
}

// a window that opens AND closes between two sweeps: the sweep never
// observed the windowed state, so the windowed→not-windowed edge
// cannot fire — only the close request's own re-arm covers this shape.
func TestProvisionSweepShortWindowRearmsViaClose(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, nil, reconcileBoard("d75884"))
	e.sweep("", "psk stored") // the memoizing crossing
	if n := e.observerDials("d75884"); n != 1 {
		t.Fatalf("reconcile lane dials = %d, want 1 (the memoizing crossing)", n)
	}
	// open + close between sweeps — no sweep ever saw the window.
	if _, err := e.srv.seatWindows.Open("d75884", false, time.Minute, "external tool", false); err != nil {
		t.Fatalf("open window: %v", err)
	}
	windowClose(t, e, 31, map[string]any{"type": "window_close", "board": "d75884"})
	if !strings.Contains(e.logText(), "seat window ended — reconcile memo re-armed") {
		t.Fatalf("the close must re-arm while the sweep was away: %q", e.logText())
	}
	e.sweepUntil(func() bool { return e.observerDials("d75884") >= 2 },
		"the reconcile lane to re-open after the short window closed")
	if n := e.observerDials("d75884"); n != 2 {
		t.Fatalf("reconcile lane dials = %d, want 2 (the short window's close re-armed the memo)", n)
	}
}

// the fleet window's board set is not tracked per board: close{all}
// re-arms EVERY USB-sighted board, and the next sweep re-crosses each.
func TestWindowCloseAllRearmsEveryUSBBoard(t *testing.T) {
	macs := []string{"d75884", "a1b2c4", "a1b2c3"}
	var boards []discover.Board
	for _, m := range macs {
		boards = append(boards, reconcileBoard(m))
	}
	e := newProvEnv(t, t.TempDir(), false, nil, boards...)
	e.sweepUntil(func() bool {
		for _, m := range macs {
			if e.observerDials(m) < 1 {
				return false
			}
		}
		return true
	}, "every board's memoizing crossing")
	for _, m := range macs {
		if n := e.observerDials(m); n != 1 {
			t.Fatalf("board %s reconcile lane dials = %d, want 1 (the memoizing crossing)", m, n)
		}
	}
	// the fleet window opens: the sweep inside it is zero-contact.
	if _, err := e.srv.seatWindows.Open("", true, time.Minute, "fleet maintenance", false); err != nil {
		t.Fatalf("open fleet window: %v", err)
	}
	e.sweep("", "")
	for _, m := range macs {
		if n := e.observerDials(m); n != 1 {
			t.Fatalf("board %s reconcile lane dials inside the fleet window = %d, want 1 (zero contact)", m, n)
		}
	}
	// close{all} re-arms every USB-sighted board: one log line each
	// (their bookkeeping exists); the sweep-side edge lands afterwards
	// as a silent no-op.
	windowClose(t, e, 32, map[string]any{"type": "window_close", "all": true})
	if got := strings.Count(e.logText(), "seat window ended — reconcile memo re-armed"); got != len(macs) {
		t.Fatalf("window-exit re-arm lines = %d, want %d (one per USB-sighted board): %q", got, len(macs), e.logText())
	}
	e.sweepUntil(func() bool {
		for _, m := range macs {
			if e.observerDials(m) < 2 {
				return false
			}
		}
		return true
	}, "every board's re-armed crossing")
	for _, m := range macs {
		if n := e.observerDials(m); n != 2 {
			t.Fatalf("board %s reconcile lane dials = %d, want 2 (the fleet close re-armed it)", m, n)
		}
	}
}
