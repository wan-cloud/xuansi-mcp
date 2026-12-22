package server

// pskclear_test.go — `creds.psk_clear`: the owner's board-side PSK
// wipe over USB and the immediate self-reconcile. The op order and
// the reply shape ride BOTH lane shapes the observer lane takes (the
// warm CDC controller and the temporary CDC lane of
// provision_test.go's provEnv); the refusals (a board not on USB, a
// seat window) prove
// zero ops; the reconcile's busy case answers "failed" with one log
// line; the reply and the log never carry a psk_id value or key
// material. All PSKs here are test material: the cross-repo dummy
// id bf9b8225 / master "aa"×32 appear only as op-reply values or
// assertion needles, never as production constants.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"xuansi/internal/board"
	"xuansi/internal/creds"
	"xuansi/internal/discover"
	"xuansi/internal/replclient"
)

// armPSKClearOps scripts one fake's psk-clear round: sec.psk_clear
// answers {cleared: n} and empties the slot state (the wipe); the
// status and write handlers track that state honestly (empty slots
// after the clear; the written key's id after the write) so the
// reconcile crossing lands "stored" with the write reply's slot 1.
func armPSKClearOps(f *fakeCtl, cleared int64) {
	armPSKClearOpsSlots(f, cleared, nil)
}

// armPSKClearOpsSlots is armPSKClearOps with the OPT-IN hello sec
// mirroring: slots non-nil models the board's key table — the hello
// answers its word ("none" at zero slots, "noise1" otherwise, the fw
// contract; the wipe empties it, the write re-fills it), so a hello
// landing inside the clear→write window honestly reports "none", the
// stale shape the write-back's verdict must correct. nil keeps the
// fake's hello exactly as previously armed (the default fakes'
// byte-identical behaviour).
func armPSKClearOpsSlots(f *fakeCtl, cleared int64, slots *slotState) {
	var mu sync.Mutex
	storedID := ""
	f.on("sec.psk_clear", func(args map[string]any) (map[string]any, *replclient.OpError) {
		mu.Lock()
		storedID = ""
		mu.Unlock()
		if slots != nil {
			slots.set(0)
		}
		return map[string]any{"cleared": cleared}, nil
	})
	f.on("sec.psk_status", func(args map[string]any) (map[string]any, *replclient.OpError) {
		mu.Lock()
		id := storedID
		mu.Unlock()
		res := map[string]any{"present": id != "", "slots": []any{}}
		if id != "" {
			res["slots"] = []any{map[string]any{"slot": int64(1), "psk_id": id}}
		}
		return res, nil
	})
	f.on("sec.psk_write", func(args map[string]any) (map[string]any, *replclient.OpError) {
		id, ok := secIDOfHex(args["psk_hex"])
		if !ok {
			return nil, &replclient.OpError{Op: "sec.psk_write", Class: "api", Msg: "bad psk_hex shape"}
		}
		mu.Lock()
		storedID = id
		mu.Unlock()
		if slots != nil {
			slots.set(1)
		}
		return map[string]any{"stored": true, "bytes": int64(32), "psk_id": id, "slot": int64(1), "changed": true}, nil
	})
	if slots != nil {
		mirrorHelloSec(f, slots)
	}
}

// adoptWarmCDC installs the supervisor's warm CDC controller (the
// leased-USB shape) without crossing it: the observer lane then
// reuses it verbatim — no usbLaneDial, no hello, no release.
func adoptWarmCDC(t *testing.T, e *provEnv, mac6 string) {
	t.Helper()
	b, ok := e.srv.lookupExact(mac6)
	if !ok {
		t.Fatal("board missing from the registry")
	}
	db := e.srv.supervisor(b)
	db.connectMu.Lock()
	db.sup.AdoptUSBController(e.usbFakes[mac6])
	db.connectMu.Unlock()
}

// freshLaneLog is the fresh-per-dial observer-lane harness: the real
// DialUSB opens a NEW CDC connection per lane, but the env's shared
// usb fake dies at the first temporary lane's Release — so each dial
// mints its own fake. Close is recorded (the lane's Release) next to
// the dials, proving the release-before-redial sequencing: the clear
// lane's release lands BEFORE the reconcile lane's dial.
type freshLaneLog struct {
	mu    sync.Mutex
	ev    []string
	fakes []*fakeCtl
}

func (l *freshLaneLog) event(s string) {
	l.mu.Lock()
	l.ev = append(l.ev, s)
	l.mu.Unlock()
}

func (l *freshLaneLog) snapshot() ([]string, []*fakeCtl) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ev := append([]string(nil), l.ev...)
	fs := append([]*fakeCtl(nil), l.fakes...)
	return ev, fs
}

// countingCtl wraps one minted fake so its Close (the temporary
// lane's Release) lands in the event log exactly as dialled.
type countingCtl struct {
	*fakeCtl
	log *freshLaneLog
	n   int
}

func (c *countingCtl) Close() error {
	err := c.fakeCtl.Close()
	c.log.event(fmt.Sprintf("release:%d", c.n))
	return err
}

// pskFreshLanes overrides usbLaneDial (post-Start, before any dial —
// the env's unsighted board crossed nothing) with the per-dial mint.
// wedgeFirstStatus scripts dial 1's sec.psk_status to wedge — the
// in-flight-crossing shape the busy test needs.
func pskFreshLanes(e *provEnv, wedgeFirstStatus bool) *freshLaneLog {
	return pskFreshLanesArmed(e, wedgeFirstStatus, func(dial int, f *fakeCtl) {
		helloNet(f, "", "off")
		armPSKClearOps(f, 2)
	})
}

// pskFreshLanesArmed is pskFreshLanes with the minted fakes' arming
// injectable per dial (dial 1 is the clear lane's board — its key
// still on; dial 2 the reconcile lane's — the post-wipe zero-slot
// board the write re-keys): the stale-sec test mints mirror-capable
// fakes whose hellos answer the word their own slot table dictates.
func pskFreshLanesArmed(e *provEnv, wedgeFirstStatus bool, arm func(dial int, f *fakeCtl)) *freshLaneLog {
	l := &freshLaneLog{}
	dial := 0
	e.srv.usbLaneDial = func(ctx context.Context, b discover.Board) (board.Controller, error) {
		e.dmu.Lock()
		e.obsDial[b.MAC6]++
		e.dmu.Unlock()
		l.mu.Lock()
		dial++
		n := dial
		l.mu.Unlock()
		f := newFakeCtl()
		helloNet(f, "", "off")
		arm(n, f)
		if wedgeFirstStatus && n == 1 {
			f.wedgeOn("sec.psk_status")
		}
		l.mu.Lock()
		l.fakes = append(l.fakes, f)
		l.mu.Unlock()
		l.event(fmt.Sprintf("dial:%d", n))
		return &countingCtl{fakeCtl: f, log: l, n: n}, nil
	}
	return l
}

// the happy path over the warm CDC controller: the request clears
// every PSK (sec.psk_clear), then the immediate reconcile re-stores
// this host's own key — exactly those three ops, in that order, and
// the reply carries board/cleared/reconciled/slot.
func TestCredsPSKClearSendsOpThenReconciles(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, func(b discover.Board, tcp, usb *fakeCtl) {
		armPSKClearOps(usb, 2)
	}, usbBoard("d75884"))
	adoptWarmCDC(t, e, "d75884")

	c := dialSock(t, e.sock)
	rep, _ := c.call(1, map[string]any{"type": "creds.psk_clear", "board": "d75884"})
	res := asMap(rep["result"])
	if res == nil {
		t.Fatalf("creds.psk_clear errored: %#v", rep)
	}
	if asStr(res["board"]) != "d75884" || asInt(res["cleared"]) != 2 || asStr(res["reconciled"]) != "stored" {
		t.Fatalf("reply = %#v, want board d75884 / cleared 2 / reconciled stored", res)
	}
	if asInt(res["slot"]) != 1 {
		t.Fatalf("slot = %#v, want the write reply's slot 1 (%#v)", res["slot"], res)
	}
	names := callNames(e.usbFakes["d75884"].snapshotCalls())
	want := "sec.psk_clear,sec.psk_status,sec.psk_write"
	if got := strings.Join(names, ","); got != want {
		t.Fatalf("ops = [%s], want [%s] (the clear, then the reconcile's status+write)", got, want)
	}
}

// the kill-switch: provisioning disabled means the clear runs but the
// reconcile does not — exactly one op, reconciled "disabled".
func TestCredsPSKClearProvisioningDisabled(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), true, func(b discover.Board, tcp, usb *fakeCtl) {
		armPSKClearOps(usb, 2)
	}, usbBoard("d75884"))
	adoptWarmCDC(t, e, "d75884")

	c := dialSock(t, e.sock)
	rep, _ := c.call(1, map[string]any{"type": "creds.psk_clear", "board": "d75884"})
	res := asMap(rep["result"])
	if res == nil {
		t.Fatalf("creds.psk_clear errored: %#v", rep)
	}
	if asStr(res["reconciled"]) != "disabled" || asInt(res["cleared"]) != 2 {
		t.Fatalf("reply = %#v, want cleared 2 / reconciled disabled", res)
	}
	if _, has := res["slot"]; has {
		t.Fatalf("the disabled reply must not carry a slot: %#v", res)
	}
	names := callNames(e.usbFakes["d75884"].snapshotCalls())
	if got := strings.Join(names, ","); got != "sec.psk_clear" {
		t.Fatalf("ops = [%s], want exactly [sec.psk_clear] (no reconcile under the kill-switch)", got)
	}
}

// a board that is not on USB (mDNS-only) is refused before any lane:
// class "server", the plug-it-in message, zero ops, zero dials.
func TestCredsPSKClearRefusesBoardNotOnUSB(t *testing.T) {
	md := discover.Board{MAC6: "aa0002", Sources: []string{discover.SourceMDNS},
		Host: "xuansi-aa0002.local", IP: "192.0.2.2", Port: 7777}
	reg := discover.NewRegistry(nil, nil,
		discover.WithUSB(func(context.Context) ([]discover.Board, error) { return nil, nil }),
		discover.WithMDNS(func(context.Context) ([]discover.Board, error) { return []discover.Board{md}, nil }),
	)
	e := newEnvReg(t, 10*time.Second, 0, reg, md)
	c := dialSock(t, e.sock)
	rep, _ := c.call(1, map[string]any{"type": "creds.psk_clear", "board": "aa0002"})
	er := errOf(t, rep)
	if asStr(er["class"]) != "server" {
		t.Fatalf("class = %q, want server (%#v)", er["class"], er)
	}
	msg := asStr(er["msg"])
	if !strings.Contains(msg, "aa0002") || !strings.Contains(msg, "not on USB") || !strings.Contains(msg, "plug it in") {
		t.Fatalf("msg must name the board and the USB-only remedy: %q", msg)
	}
	for name, f := range map[string]*fakeCtl{"tcp": e.fakes["aa0002"], "usb": e.usbFakes["aa0002"]} {
		if f.called("sec.psk_clear") != 0 {
			t.Fatalf("the %s fake crossed sec.psk_clear — the refusal is zero-contact", name)
		}
	}
	if n := e.dialedUSB("aa0002"); n != 0 {
		t.Fatalf("supervisor usb dials = %d, want 0", n)
	}
}

// a windowed board is refused by the STRUCTURAL gate before the
// handler runs: class busy, the message carrying the window's
// scope/expiry/reason — the same refusal every board-touching request
// gets — and zero dials, zero ops.
func TestCredsPSKClearRefusesWindowedBoard(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, nil, usbBoard("d75884"))
	if _, err := e.srv.seatWindows.Open("d75884", false, time.Minute, "test window", false); err != nil {
		t.Fatalf("open window: %v", err)
	}
	c := dialSock(t, e.sock)
	rep, _ := c.call(1, map[string]any{"type": "creds.psk_clear", "board": "d75884"})
	er := errOf(t, rep)
	if asStr(er["class"]) != "busy" {
		t.Fatalf("class = %q, want busy (the structural seat-window gate, before the handler)", er["class"])
	}
	msg := asStr(er["msg"])
	if !strings.Contains(msg, "d75884") || !strings.Contains(msg, "maintenance window") || !strings.Contains(msg, "expires_at") {
		t.Fatalf("msg must carry the window's details like every gate refusal: %q", msg)
	}
	if n := e.observerDials("d75884"); n != 0 {
		t.Fatalf("usbLaneDial calls = %d, want 0", n)
	}
	if n := e.dialedUSB("d75884"); n != 0 {
		t.Fatalf("supervisor usb dials = %d, want 0", n)
	}
	if n := e.usbFakes["d75884"].called("sec.psk_clear"); n != 0 {
		t.Fatalf("sec.psk_clear calls = %d, want 0", n)
	}
}

// the handler WITHOUT the gate (called directly): the observer lane's
// own entry check still refuses a windowed board — class "server"
// naming the seat window — zero dials, zero ops. The second layer
// behind the structural gate.
func TestCredsPSKClearHandlerRefusesWindowedBoardWithoutGate(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, nil, usbBoard("d75884"))
	if _, err := e.srv.seatWindows.Open("d75884", false, time.Minute, "test window", false); err != nil {
		t.Fatalf("open window: %v", err)
	}
	res, err := e.srv.hCredsPSKClear(e.ctx, nil, &Request{Type: "creds.psk_clear", Board: "d75884"})
	if err == nil {
		t.Fatalf("handler answered %#v, want the lane's own window refusal", res)
	}
	rpc, ok := err.(*RPCError)
	if !ok {
		t.Fatalf("error = %T (%v), want *RPCError", err, err)
	}
	if rpc.Class != "server" {
		t.Fatalf("class = %q, want server (the lane's entry check, not the gate)", rpc.Class)
	}
	if !strings.Contains(rpc.Msg, "d75884") || !strings.Contains(rpc.Msg, "seat window") {
		t.Fatalf("msg must name the board and the seat window: %q", rpc.Msg)
	}
	if n := e.observerDials("d75884"); n != 0 {
		t.Fatalf("usbLaneDial calls = %d, want 0", n)
	}
	if n := e.dialedUSB("d75884"); n != 0 {
		t.Fatalf("supervisor usb dials = %d, want 0", n)
	}
	if n := e.usbFakes["d75884"].called("sec.psk_clear"); n != 0 {
		t.Fatalf("sec.psk_clear calls = %d, want 0", n)
	}
}

// the reply never carries the write's psk_id or any key material —
// the op replies carry them (the contract allows that), the daemon's
// reply and log do not.
func TestCredsPSKClearReplyCarriesNoID(t *testing.T) {
	vdir := t.TempDir()
	e := newProvEnv(t, vdir, false, func(b discover.Board, tcp, usb *fakeCtl) {
		armPSKClearOps(usb, 1)
	}, usbBoard("d75884"))
	adoptWarmCDC(t, e, "d75884")

	c := dialSock(t, e.sock)
	rep, _ := c.call(1, map[string]any{"type": "creds.psk_clear", "board": "d75884"})
	res := asMap(rep["result"])
	if res == nil || asStr(res["reconciled"]) != "stored" {
		t.Fatalf("reply = %#v, want a stored reconcile (%#v)", res, rep)
	}
	blob, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	text := string(blob)
	// the vault's own key for the board (test material) and its id —
	// plus the cross-repo dummy id, pinned.
	key, kerr := creds.EnsureBoardPSK(vdir, "d75884")
	if kerr != nil {
		t.Fatal(kerr)
	}
	id, _ := secIDOfHex(key)
	for _, secret := range []string{key, id, "bf9b8225", "psk_id"} {
		if strings.Contains(text, secret) {
			t.Fatalf("the reply leaked %q: %s", secret, text)
		}
	}
	if log := e.logText(); strings.Contains(log, key) || strings.Contains(log, id) ||
		strings.Contains(log, "bf9b8225") || strings.Contains(log, "psk_id") {
		t.Fatalf("the daemon log leaked key material or a psk_id value: %q", log)
	}
}

// the memo the reconcile set is no obstacle: after a memoized
// crossing (a second sweep crosses nothing), the clear forgets it and
// ReconcileNow crosses through the holding memo — the same sight
// reconciles again right after the wipe.
func TestCredsPSKClearForgetsMemo(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, func(b discover.Board, tcp, usb *fakeCtl) {
		armPSKClearOps(usb, 2)
	}, usbBoard("d75884"))
	adoptWarmCDC(t, e, "d75884")
	// the sighting shows credentials: the sweep's reconcile crosses
	// once over the warm lane and memoizes it.
	e.srv.reg.Enrich("d75884", &replclient.HelloInfo{Net: map[string]any{"state": "up", "ssid": "provisioned-ap"}})
	e.sweep("", "psk stored")
	if n := e.usbFakes["d75884"].called("sec.psk_write"); n != 1 {
		t.Fatalf("write ops = %d, want 1 (the memoizing crossing)", n)
	}
	// the memo holds: a second sweep crosses nothing.
	e.sweep("", "")
	if n := e.usbFakes["d75884"].called("sec.psk_status"); n != 1 {
		t.Fatalf("status ops = %d after the second sweep, want 1 (the memo holds)", n)
	}

	c := dialSock(t, e.sock)
	rep, _ := c.call(1, map[string]any{"type": "creds.psk_clear", "board": "d75884"})
	res := asMap(rep["result"])
	if res == nil || asStr(res["reconciled"]) != "stored" || asInt(res["slot"]) != 1 {
		t.Fatalf("reply = %#v, want stored with the write's slot (%#v)", res, rep)
	}
	if n := e.usbFakes["d75884"].called("sec.psk_clear"); n != 1 {
		t.Fatalf("sec.psk_clear calls = %d, want 1", n)
	}
	// the clear's own reconcile re-crossed: status and write again,
	// through the memo that held the second sweep silent.
	if n := e.usbFakes["d75884"].called("sec.psk_status"); n != 2 {
		t.Fatalf("status ops = %d, want 2 (the explicit crossing is not muted by the memo)", n)
	}
	if n := e.usbFakes["d75884"].called("sec.psk_write"); n != 2 {
		t.Fatalf("write ops = %d, want 2 (the wiped board re-stored this host's key)", n)
	}
}

// the TEMPORARY-lane shape: no warm CDC controller, so the clear and
// the reconcile each open their own temporary CDC connection — exactly
// two observer hellos (one per lane), each lane released exactly once,
// and the clear lane's release lands BEFORE the reconcile lane dials.
func TestCredsPSKClearTempLaneHellosAndReleases(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, nil, usbBoard("d75884"))
	l := pskFreshLanes(e, false)

	c := dialSock(t, e.sock)
	rep, _ := c.call(1, map[string]any{"type": "creds.psk_clear", "board": "d75884"})
	res := asMap(rep["result"])
	if res == nil || asStr(res["reconciled"]) != "stored" {
		t.Fatalf("reply = %#v (log: %s)", res, e.logText())
	}

	if n := e.observerDials("d75884"); n != 2 {
		t.Fatalf("usbLaneDial calls = %d, want 2 (the clear lane and the reconcile lane)", n)
	}
	ev, fakes := l.snapshot()
	if len(fakes) != 2 {
		t.Fatalf("minted lanes = %d, want 2", len(fakes))
	}
	for i, f := range fakes {
		if h := f.helloCount(); h != 1 {
			t.Fatalf("lane %d hellos = %d, want exactly 1 (the observer hello)", i, h)
		}
		if a := findCall(f.got(), "hello"); a == nil || a["observer"] != true {
			t.Fatalf("lane %d's hello must be an observer hello: %#v", i, a)
		}
		if !f.Dead() {
			t.Fatalf("lane %d's connection was not released (closed)", i)
		}
	}
	// the clear op and the reconcile's ops each rode their OWN lane.
	if ops := callNames(fakes[0].snapshotCalls()); strings.Join(ops, ",") != "hello,sec.psk_clear" {
		t.Fatalf("clear lane ops = %v", ops)
	}
	if ops := callNames(fakes[1].snapshotCalls()); strings.Join(ops, ",") != "hello,sec.psk_status,sec.psk_write" {
		t.Fatalf("reconcile lane ops = %v", ops)
	}
	// the clear lane is fully released before the
	// reconcile lane is dialled — two CDC connections never hold the
	// same tty at once.
	if got, want := strings.Join(ev, ","), "dial:1,release:1,dial:2,release:2"; got != want {
		t.Fatalf("lane events = [%s], want [%s] (release before the reconcile dial)", got, want)
	}
}

// the WARM-lane shape: a warm CDC controller is reused verbatim —
// zero hellos, zero usbLaneDial calls, and the controller is never
// closed (it is the supervisor's, never the lane's).
func TestCredsPSKClearWarmLaneNoHelloNoRelease(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, func(b discover.Board, tcp, usb *fakeCtl) {
		armPSKClearOps(usb, 2)
	}, usbBoard("d75884"))
	adoptWarmCDC(t, e, "d75884")

	c := dialSock(t, e.sock)
	rep, _ := c.call(1, map[string]any{"type": "creds.psk_clear", "board": "d75884"})
	res := asMap(rep["result"])
	if res == nil || asStr(res["reconciled"]) != "stored" {
		t.Fatalf("reply = %#v (log: %s)", res, e.logText())
	}
	if n := e.observerDials("d75884"); n != 0 {
		t.Fatalf("usbLaneDial calls = %d, want 0 (the warm CDC controller is reused)", n)
	}
	if h := e.usbFakes["d75884"].helloCount(); h != 0 {
		t.Fatalf("warm controller hellos = %d, want 0 (a reused controller is never hello'd)", h)
	}
	if e.usbFakes["d75884"].Dead() {
		t.Fatal("the warm controller was closed — it is the supervisor's, never the lane's")
	}
}

// a reconcile already in flight for the board (the provisioner's
// per-board busy lock, held by a wedged crossing): the clear itself
// succeeds, the reconcile answers "failed" with exactly one log line
// naming the in-flight case — and no psk_id value or key material
// reaches that log.
func TestCredsPSKClearBusyIsFailed(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, nil, usbBoard("d75884"))
	l := pskFreshLanes(e, true) // dial 1's sec.psk_status wedges

	// a cred-showing sighting: the sweep's reconcile crosses, wedges on
	// sec.psk_status, and holds the busy lock for as long as it wedges.
	e.srv.reg.Enrich("d75884", &replclient.HelloInfo{Net: map[string]any{"state": "up", "ssid": "provisioned-ap"}})
	e.srv.provisionSweep(e.ctx)
	// await the wedge's start (the op is recorded before it blocks).
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, fakes := l.snapshot()
		if len(fakes) >= 1 && fakes[0].called("sec.psk_status") >= 1 {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatal("the in-flight crossing never reached sec.psk_status")
		}
		time.Sleep(5 * time.Millisecond)
	}

	c := dialSock(t, e.sock)
	rep, _ := c.call(1, map[string]any{"type": "creds.psk_clear", "board": "d75884"})
	res := asMap(rep["result"])
	if res == nil {
		t.Fatalf("creds.psk_clear errored: %#v", rep)
	}
	if asStr(res["reconciled"]) != "failed" {
		t.Fatalf("reconciled = %q, want failed (the busy Skip is the in-flight case)", asStr(res["reconciled"]))
	}
	if asInt(res["cleared"]) != 2 {
		t.Fatalf("cleared = %#v, want 2 (the clear itself succeeded)", res["cleared"])
	}
	if got := strings.Count(e.logText(), "already in flight"); got != 1 {
		t.Fatalf("in-flight log lines = %d, want exactly 1: %q", got, e.logText())
	}
	if strings.Contains(e.logText(), "bf9b8225") || strings.Contains(e.logText(), "psk_id") {
		t.Fatalf("the log leaked a psk_id value or key material: %q", e.logText())
	}
}

// the stale-sec verdict: the CLI's clear-then-reconcile over temporary
// lanes leaves a hello that landed inside the board's zero-slot window
// (the mirror-armed fake honestly answers "none" there — the last
// cache write before the write-back). After the reconcile re-stores
// this host's key, the board view must carry the reconcile's truth
// (sec noise1, psk ok), not the pre-write word; the op orders stay
// pinned — zero NEW hellos, exactly one observer hello per lane.
func TestPSKClearReconcileCorrectsStaleSecNone(t *testing.T) {
	e := newProvEnv(t, t.TempDir(), false, nil, usbBoard("d75884"))
	l := pskFreshLanesArmed(e, false, func(dial int, f *fakeCtl) {
		// dial 1's mint: the board still holds its key (the clear lane
		// hellos before the wipe); dial 2's: the post-wipe zero-slot
		// board the reconcile re-keys.
		n := 1
		if dial == 2 {
			n = 0
		}
		armPSKClearOpsSlots(f, 2, newSlotState(n))
	})

	c := dialSock(t, e.sock)
	rep, _ := c.call(1, map[string]any{"type": "creds.psk_clear", "board": "d75884"})
	res := asMap(rep["result"])
	if res == nil || asStr(res["reconciled"]) != "stored" {
		t.Fatalf("reply = %#v (log: %s)", res, e.logText())
	}

	// the zero-slot window's hello is the last cache write before the
	// verdict — the view must not keep its word.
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
	// the correction fired exactly once — the reconcile's own crossing.
	if got := strings.Count(e.logText(), "hello sec snapshot corrected"); got != 1 {
		t.Fatalf("correction log lines = %d, want 1 (only the actual correction logs): %q", got, e.logText())
	}
	// the pinned op orders (the frozen hello rule: exactly one observer
	// hello per lane — the fix adds no hello).
	_, fakes := l.snapshot()
	if ops := callNames(fakes[0].snapshotCalls()); strings.Join(ops, ",") != "hello,sec.psk_clear" {
		t.Fatalf("clear lane ops = %v, want [hello,sec.psk_clear]", ops)
	}
	if ops := callNames(fakes[1].snapshotCalls()); strings.Join(ops, ",") != "hello,sec.psk_status,sec.psk_write" {
		t.Fatalf("reconcile lane ops = %v, want [hello,sec.psk_status,sec.psk_write]", ops)
	}
}
