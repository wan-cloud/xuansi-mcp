package creds

// provision_test.go — the zero-ritual provisioner's boardless face:
// the provision_state derivation table, the
// GUARD-HARD zero-provisioning proofs (boards WITH credentials
// receive zero SETUP dials — the dial-counter discipline of the ota
// package's TestPushZeroContactRefusals — while the USB-sighting
// reconcile crosses them once over the observer lane), the
// vault-empty block, and the happy path's op sequence over a mock
// board (wifi.setup THEN sec.psk_write, materials never in any log
// line). All credentials/PSKs are dummy.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"xuansi/internal/replclient"
)

// ---------------------------------------------------------------------------
// mock board + counting source
// ---------------------------------------------------------------------------

// mockBoard scripts the provisioning-relevant board face: what
// wifi.status answers (ssid/state), what state wifi.setup lands in,
// per-op scripted failures, and a post-op hook for timed transitions.
// The reconcile face: pskSlots scripts sec.psk_status's slots reply
// (nil = the reply carries NO slots key = pre-multi-slot firmware),
// writeID scripts sec.psk_write's psk_id reply ("" = the old
// {stored,bytes} shape), observer records every hello's observer flag,
// and releases counts the temp lane's Release calls.
type mockBoard struct {
	mu        sync.Mutex
	ops       []string         // op names in call order
	args      []map[string]any // each call's args, same order
	wifiSS    string           // wifi.status's ssid answer
	wifiST    string           // wifi.status's state answer
	postSet   string           // state wifi.setup lands the board in
	fail      map[string]error // one-shot scripted failures
	hellos    int
	observer  []bool          // each Hello's observer flag, in call order
	pskSlots  func() []any    // sec.psk_status's slots reply; nil = no slots key
	writeID   string          // sec.psk_write reply's psk_id; "" = old shape
	writeSlot int64           // sec.psk_write reply's slot (0 = a valid slot; only sent when writeID != "")
	releases  int             // temp-lane Release calls (releaseLane)
	onOp      func(op string) // post-canned-handler hook
}

func newMockBoard() *mockBoard {
	return &mockBoard{wifiST: "off", postSet: "connecting", fail: map[string]error{}}
}

func (m *mockBoard) Op(_ context.Context, op string, args map[string]any) (map[string]any, error) {
	m.mu.Lock()
	a := map[string]any{}
	for k, v := range args {
		a[k] = v
	}
	m.ops = append(m.ops, op)
	m.args = append(m.args, a)
	st, ss := m.wifiST, m.wifiSS
	wid := m.writeID
	wslot := m.writeSlot
	slotsFn := m.pskSlots
	err := m.fail[op]
	if err != nil {
		delete(m.fail, op)
	}
	hook := m.onOp
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	var res map[string]any
	switch op {
	case "wifi.status":
		res = map[string]any{"state": st, "ssid": ss}
		if st == "up" {
			res["ip"] = "192.0.2.191"
			res["port"] = int64(7777)
		}
	case "wifi.setup":
		m.mu.Lock()
		m.wifiSS, _ = args["ssid"].(string)
		m.wifiST = m.postSet
		ps := m.postSet
		m.mu.Unlock()
		res = map[string]any{"state": ps}
	case "sec.psk_status":
		res = map[string]any{}
		if slotsFn != nil {
			slots := slotsFn()
			res["slots"] = slots
			res["present"] = len(slots) > 0
		}
	case "sec.psk_write":
		res = map[string]any{"stored": true, "bytes": int64(32)}
		if wid != "" {
			res["psk_id"] = wid
			res["slot"] = wslot
			res["changed"] = true
		}
	default:
		res = map[string]any{}
	}
	if hook != nil {
		hook(op)
	}
	return res, nil
}

func (m *mockBoard) Hello(observer bool, _ string) (*replclient.HelloInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hellos++
	m.observer = append(m.observer, observer)
	return &replclient.HelloInfo{Role: "controller", ProtocolVer: 10, FwBuild: "dummy123",
		Net: map[string]any{"state": m.wifiST, "ssid": m.wifiSS}}, nil
}

func (m *mockBoard) called(op string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, o := range m.ops {
		if o == op {
			n++
		}
	}
	return n
}

func (m *mockBoard) opsOf() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.ops))
	copy(out, m.ops)
	return out
}

func (m *mockBoard) argOf(op string) map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, o := range m.ops {
		if o == op {
			return m.args[i]
		}
	}
	return nil
}

// lastArgOf returns the LAST call's args for one op — the key-change
// tests read the second crossing's write.
func (m *mockBoard) lastArgOf(op string) map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out map[string]any
	for i, o := range m.ops {
		if o == op {
			out = m.args[i]
		}
	}
	return out
}

func (m *mockBoard) releasesOf() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.releases
}

// mockSource counts dials per board — the zero-contact proof's
// counter. USB is the cred-less path's lane; USBObserver is the
// reconcile path's lane: temp[mac6] true answers a lane that OWNS its
// connection (releaseLane — it implements Releaser, so the
// provisioner hellos it observer and releases it); false answers the
// board itself, the reused-warm-controller shape (no Release, no
// hello). failObs scripts a one-shot observer-lane OPEN failure (the
// unplug-mid-crossing / held-tty shapes).
type mockSource struct {
	mu       sync.Mutex
	boards   map[string]*mockBoard
	dials    map[string]int
	obsDials map[string]int
	temp     map[string]bool
	failObs  map[string]error
}

func newMockSourceAt(mac6 string, mb *mockBoard) *mockSource {
	return &mockSource{boards: map[string]*mockBoard{mac6: mb}, dials: map[string]int{}, obsDials: map[string]int{}, temp: map[string]bool{}, failObs: map[string]error{}}
}

func newMockSource(mb *mockBoard) *mockSource {
	return newMockSourceAt("board00", mb)
}

func (s *mockSource) USB(_ context.Context, mac6 string) (Board, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dials[mac6]++
	b, ok := s.boards[mac6]
	if !ok {
		return nil, fmt.Errorf("no mock board %s", mac6)
	}
	return b, nil
}

func (s *mockSource) USBObserver(_ context.Context, mac6 string) (Board, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.obsDials[mac6]++
	if err, ok := s.failObs[mac6]; ok {
		delete(s.failObs, mac6) // one-shot: the lane-open failure the next re-arm retried past
		return nil, err
	}
	b, ok := s.boards[mac6]
	if !ok {
		return nil, fmt.Errorf("no mock board %s", mac6)
	}
	if s.temp[mac6] {
		return &releaseLane{b: b}, nil
	}
	return b, nil
}

func (s *mockSource) dialsOf(mac6 string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dials[mac6]
}

func (s *mockSource) obsDialsOf(mac6 string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.obsDials[mac6]
}

// releaseLane models the reconcile path's temporary CDC lane: it owns
// its connection, so it implements Releaser — the provisioner hellos
// it exactly once (observer) and releases it exactly once at the
// crossing's end. The hello and op records land on the wrapped board.
type releaseLane struct {
	b *mockBoard
}

func (l *releaseLane) Op(ctx context.Context, op string, args map[string]any) (map[string]any, error) {
	return l.b.Op(ctx, op, args)
}

func (l *releaseLane) Hello(observer bool, name string) (*replclient.HelloInfo, error) {
	return l.b.Hello(observer, name)
}

func (l *releaseLane) Release() {
	l.b.mu.Lock()
	l.b.releases++
	l.b.mu.Unlock()
}

// harness wires a Provisioner's Deps around one source/vault pair and
// captures the log + event seams (the no-material vector reads these).
// psk is the BoardPSK answer (dummy material; the reconcile tests pin
// "aa"×32, whose channel subkey's psk_id is bf9b8225 — the cross-repo
// dummy); verdicts captures the PSKVerdict calls.
type harness struct {
	src      *mockSource
	vault    Vault
	mu       sync.Mutex
	logs     []string
	events   []string
	pskGen   int
	psk      string
	verdicts []string
}

func newHarness(src *mockSource, v Vault) *harness {
	return &harness{src: src, vault: v, psk: strings.Repeat("cd", 32)}
}

func (h *harness) logf(format string, args ...any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logs = append(h.logs, fmt.Sprintf(format, args...))
}

func (h *harness) logText() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.logs, "\n")
}

func (h *harness) firedEvents() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, len(h.events))
	copy(out, h.events)
	return out
}

func (h *harness) firedVerdicts() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, len(h.verdicts))
	copy(out, h.verdicts)
	return out
}

func (h *harness) setPSK(masterHex string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.psk = masterHex
}

func (h *harness) deps() Deps {
	return Deps{
		Source: h.src,
		Vault: func() (Vault, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.vault, nil
		},
		BoardPSK: func(mac6 string) (string, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.pskGen++
			return h.psk, nil
		},
		PSKVerdict: func(mac6 string, ok bool) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.verdicts = append(h.verdicts, fmt.Sprintf("%s %v", mac6, ok))
		},
		Logf: h.logf,
		Emit: func(mac6, ssid, ip string) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.events = append(h.events, mac6+" "+ssid+" "+ip)
		},
		AssocWait: 2 * time.Second,
		Poll:      5 * time.Millisecond,
	}
}

// settleUp flips the mock to state up d after the afterOp crossing
// (the association's asynchronous landing — the wait provably polls
// instead of succeeding first-probe lucky).
func (m *mockBoard) settleUp(afterOp string, d time.Duration) {
	var once sync.Once
	m.mu.Lock()
	m.onOp = func(op string) {
		if op != afterOp {
			return
		}
		once.Do(func() {
			go func() {
				time.Sleep(d)
				m.mu.Lock()
				m.wifiST = "up"
				m.mu.Unlock()
			}()
		})
	}
	m.mu.Unlock()
}

// ---------------------------------------------------------------------------
// provision_state derivation
// ---------------------------------------------------------------------------

func TestStateOf(t *testing.T) {
	cases := []struct {
		name  string
		sight Sight
		vault VaultHealth
		want  State
	}{
		{"wifi live is ok", Sight{Sighted: true, WifiLive: true}, VaultHealth{}, StateOK},
		{"sighted with ssid is ok", Sight{Sighted: true, SSID: "some-ssid"}, VaultHealth{}, StateOK},
		{"credless + vault wifi = credless", Sight{Sighted: true}, VaultHealth{WiFi: true}, StateCredless},
		{"credless + empty vault = vault-empty", Sight{Sighted: true}, VaultHealth{}, StateVaultEmpty},
		{"never sighted = no state (honest absence)", Sight{}, VaultHealth{}, ""},
		{"never sighted even with vault = no state", Sight{}, VaultHealth{WiFi: true}, ""},
		// the Load-error split (an earlier cleanup pass): a BROKEN vault
		// read is vault-error once the sighting is cred-less — never
		// vault-empty (the coach there names a remedy that cannot fix
		// real corruption; Load's only errors now come from creds.json).
		{"credless + broken vault = vault-error", Sight{Sighted: true},
			VaultHealth{Err: errors.New("creds: malformed creds.json")}, StateVaultError},
		{"credless + broken vault even with wifi read = vault-error", Sight{Sighted: true},
			VaultHealth{WiFi: true, Err: errors.New("creds: malformed creds.json")}, StateVaultError},
		{"wifi-live outranks a broken vault", Sight{Sighted: true, WifiLive: true},
			VaultHealth{Err: errors.New("creds: malformed creds.json")}, StateOK},
		{"cred-showing sighting outranks a broken vault", Sight{Sighted: true, SSID: "set"},
			VaultHealth{Err: errors.New("creds: malformed creds.json")}, StateOK},
		{"never sighted + broken vault = still absent", Sight{},
			VaultHealth{Err: errors.New("creds: read")}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := StateOf(c.sight, c.vault); got != c.want {
				t.Fatalf("StateOf(%+v, vault=%+v) = %q, want %q", c.sight, c.vault, got, c.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// GUARD HARD: cred-present boards = zero PROVISIONING contact
// ---------------------------------------------------------------------------

// The guard's amended contract: a cred-present board gets ZERO
// PROVISIONING contact (no wifi.status/setup crossing, no event, the
// cred-less lane never opens) — but the USB-sighting reconcile now
// crosses ONCE (the board's PSK ops are USB-authority): the observer
// lane opens, sec.psk_status runs, and the once-per-sighting memo
// holds the second sighting silent.
func TestConsiderCredPresentGetsReconcileNotProvisioning(t *testing.T) {
	mb := newMockBoard()
	src := newMockSource(mb)
	h := newHarness(src, Vault{WiFiSSID: dummySSID, WiFiPSK: dummyPSK})
	p := NewProvisioner(h.deps())

	// a sighting that shows credentials — the daemon KNOWS the board is
	// provisioned: no provisioning crossing, ever (the guard's contact
	// discipline for the SETUP flow); the reconcile's ONE crossing runs
	// instead (the dummy board is pre-multi-slot — no write, honest
	// blind).
	if out := p.Consider(context.Background(), "board00", Sight{Sighted: true, SSID: "already-set"}); out != OutcomePSKBlind {
		t.Fatalf("outcome = %s, want psk-blind (log: %s)", out, h.logText())
	}
	ops := mb.opsOf()
	if len(ops) != 1 || ops[0] != "sec.psk_status" {
		t.Fatalf("ops = %v, want exactly [sec.psk_status] (status only on a pre-multi-slot dummy)", ops)
	}
	if ev := h.firedEvents(); len(ev) != 0 {
		t.Fatalf("cred-present sighting fired provisioning events: %v", ev)
	}
	if n := src.dialsOf("board00"); n != 0 {
		t.Fatalf("cred-less lane dials = %d, want 0 (the setup flow never crosses a cred-present board)", n)
	}
	if n := src.obsDialsOf("board00"); n != 1 {
		t.Fatalf("observer lane opens = %d, want 1 (the reconcile crosses once per sighting)", n)
	}

	// a live WiFi source (mDNS) — the board is ON the network now: the
	// same verdict, and the first crossing's memo keeps this sighting
	// silent (zero NEW contact).
	if out := p.Consider(context.Background(), "board00", Sight{Sighted: true, WifiLive: true}); out != OutcomeSkip {
		t.Fatalf("outcome = %s, want skip (the sighting already reconciled — the memo)", out)
	}
	if n := src.obsDialsOf("board00"); n != 1 {
		t.Fatalf("observer lane opens after wifi-live sighting = %d, want 1 (once per sighting)", n)
	}
	if n := src.dialsOf("board00"); n != 0 {
		t.Fatalf("dials after wifi-live sighting = %d, want 0", n)
	}
}

// ---------------------------------------------------------------------------
// vault empty: blocked, coached, zero contact
// ---------------------------------------------------------------------------

func TestConsiderBlockedVaultEmpty(t *testing.T) {
	mb := newMockBoard()
	src := newMockSource(mb)
	h := newHarness(src, Vault{}) // empty vault
	p := NewProvisioner(h.deps())

	out := p.Consider(context.Background(), "board00", Sight{Sighted: true}) // credless sighting
	if out != OutcomeBlocked {
		t.Fatalf("outcome = %s, want blocked", out)
	}
	if n := src.dialsOf("board00"); n != 0 {
		t.Fatalf("dials = %d, want 0 (nothing to provision with — the board must not be rebooted pointlessly)", n)
	}
	log := h.logText()
	if !strings.Contains(log, "xuansi creds set") {
		t.Fatalf("the blocked log line must coach the owner to the CLI: %q", log)
	}
}

// an unknown board (never crossed) with an empty vault: no knowledge,
// nothing to give — no dial either (the reboot buys nothing).
func TestConsiderUnknownBoardEmptyVaultZeroContact(t *testing.T) {
	mb := newMockBoard()
	src := newMockSource(mb)
	h := newHarness(src, Vault{})
	p := NewProvisioner(h.deps())
	if out := p.Consider(context.Background(), "board00", Sight{}); out != OutcomeSkip {
		t.Fatalf("outcome = %s, want skip", out)
	}
	if n := src.dialsOf("board00"); n != 0 {
		t.Fatalf("dials = %d, want 0", n)
	}
}

// ---------------------------------------------------------------------------
// the happy path
// ---------------------------------------------------------------------------

func TestConsiderProvisionsCredlessBoard(t *testing.T) {
	mb := newMockBoard()
	mb.settleUp("wifi.setup", 20*time.Millisecond) // the association lands mid-poll
	src := newMockSource(mb)
	h := newHarness(src, Vault{WiFiSSID: dummySSID, WiFiPSK: dummyPSK})
	p := NewProvisioner(h.deps())

	out := p.Consider(context.Background(), "board00", Sight{Sighted: true}) // credless sighting, full vault
	if out != OutcomeProvisioned {
		t.Fatalf("outcome = %s, want provisioned (log: %s)", out, h.logText())
	}
	ops := mb.opsOf()
	var setup, pskW, status1 int = -1, -1, -1
	for i, op := range ops {
		switch op {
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
	if status1 == -1 || setup == -1 || pskW == -1 {
		t.Fatalf("ops missing a provisioning leg: %v", ops)
	}
	if !(status1 < setup && setup < pskW) {
		t.Fatalf("op order wrong: want wifi.status → wifi.setup → sec.psk_write, got %v", ops)
	}
	if mb.called("sec.psk_write") != 1 {
		t.Fatalf("sec.psk_write calls = %d, want 1", mb.called("sec.psk_write"))
	}
	// the materials crossed the wire to the board...
	if a := mb.argOf("wifi.setup"); a["ssid"] != dummySSID || a["pass"] != dummyPSK {
		t.Fatalf("wifi.setup args = %v, want the vault pair", a)
	}
	if a := mb.argOf("sec.psk_write"); a["psk_hex"] != strings.Repeat("cd", 32) {
		t.Fatalf("sec.psk_write psk_hex = %v, want the ensured dummy", a["psk_hex"])
	}
	// ...and NEVER into a log line (the xscreds host-side no-log discipline)
	log := h.logText()
	for _, secret := range []string{dummyPSK, strings.Repeat("cd", 32)} {
		if strings.Contains(log, secret) {
			t.Fatalf("log leaked material: %q", log)
		}
	}
	// the completion event fired exactly once
	if ev := h.firedEvents(); len(ev) != 1 || !strings.Contains(ev[0], "board00") {
		t.Fatalf("provisioned events = %v, want exactly one naming the board", ev)
	}
}

func TestConsiderWaitsForAssociation(t *testing.T) {
	mb := newMockBoard()
	mb.settleUp("wifi.setup", 25*time.Millisecond) // association lands after the polls started
	h := newHarness(newMockSource(mb), Vault{WiFiSSID: dummySSID, WiFiPSK: dummyPSK})
	p := NewProvisioner(h.deps())
	if out := p.Consider(context.Background(), "board00", Sight{Sighted: true}); out != OutcomeProvisioned {
		t.Fatalf("outcome = %s, want provisioned (log: %s)", out, h.logText())
	}
	if n := mb.called("wifi.status"); n < 2 {
		t.Fatalf("wifi.status polls = %d, want ≥2 (the wait provably polled, not first-probe lucky)", n)
	}
}

// a board that reports credentials once actually crossed (stale
// sighting): zero PROVISIONING ops — the guard's in-flight half.
func TestConsiderStopsOnCredfulBoard(t *testing.T) {
	mb := newMockBoard()
	mb.mu.Lock()
	mb.wifiSS = "meanwhile-provisioned"
	mb.mu.Unlock()
	h := newHarness(newMockSource(mb), Vault{WiFiSSID: dummySSID, WiFiPSK: dummyPSK})
	p := NewProvisioner(h.deps())

	// unsighted board: the provisioner may cross once to learn; finding
	// credentials present it must stop with zero provisioning ops.
	out := p.Consider(context.Background(), "board00", Sight{})
	if out != OutcomeCredful {
		t.Fatalf("outcome = %s, want credful", out)
	}
	for _, op := range []string{"wifi.setup", "sec.psk_write"} {
		if n := mb.called(op); n != 0 {
			t.Fatalf("%s crossed %d times on a credful board — zero provisioning contact required", op, n)
		}
	}
	if h.pskGen != 0 {
		t.Fatal("BoardPSK must not be called when no provisioning happens")
	}
	if ev := h.firedEvents(); len(ev) != 0 {
		t.Fatalf("credful stop emitted events: %v", ev)
	}
}

// association never lands: honest failure, no event.
func TestConsiderAssociationTimeout(t *testing.T) {
	mb := newMockBoard()
	mb.mu.Lock()
	mb.postSet = "fail" // setup "succeeds" but the board parks at fail
	mb.mu.Unlock()
	h := newHarness(newMockSource(mb), Vault{WiFiSSID: dummySSID, WiFiPSK: dummyPSK})
	p := NewProvisioner(h.deps())
	out := p.Consider(context.Background(), "board00", Sight{Sighted: true})
	if out != OutcomeFailed {
		t.Fatalf("outcome = %s, want failed (log: %s)", out, h.logText())
	}
	if ev := h.firedEvents(); len(ev) != 0 {
		t.Fatal("no provisioned event may fire on a failed association")
	}
}

// a failed attempt must not retry the same board against the same
// vault on the next sweep (the reboot-loop guard) — but a CHANGED
// vault re-arms it (the owner fixed the credentials).
func TestConsiderNoRebootLoopAndRearmOnVaultChange(t *testing.T) {
	mb := newMockBoard()
	mb.mu.Lock()
	mb.fail["wifi.setup"] = fmt.Errorf("api: wifi.setup: pass too long")
	mb.mu.Unlock()
	h := newHarness(newMockSource(mb), Vault{WiFiSSID: dummySSID, WiFiPSK: dummyPSK})
	p := NewProvisioner(h.deps())
	if out := p.Consider(context.Background(), "board00", Sight{Sighted: true}); out != OutcomeFailed {
		t.Fatalf("outcome = %s, want failed", out)
	}
	if out := p.Consider(context.Background(), "board00", Sight{Sighted: true}); out != OutcomeSkip {
		t.Fatalf("second Consider outcome = %s, want skip (same vault, same board — no reboot loop)", out)
	}
	if n := h.src.dialsOf("board00"); n != 1 {
		t.Fatalf("dials = %d, want exactly 1 (the failed attempt; no retry)", n)
	}
	// the owner fixes the vault: the next sweep retries and lands
	delete(mb.fail, "wifi.setup")
	mb.settleUp("wifi.setup", 20*time.Millisecond)
	h.mu.Lock()
	h.vault = Vault{WiFiSSID: dummySSID, WiFiPSK: "fixed-dummy-pass"}
	h.mu.Unlock()
	if out := p.Consider(context.Background(), "board00", Sight{Sighted: true}); out != OutcomeProvisioned {
		t.Fatalf("outcome = %s, want provisioned after the vault changed (log: %s)", out, h.logText())
	}
}

// kill-switch: a disabled provisioner never considers anything.
func TestConsiderDisabledNeverTouches(t *testing.T) {
	mb := newMockBoard()
	src := newMockSource(mb)
	h := newHarness(src, Vault{WiFiSSID: dummySSID, WiFiPSK: dummyPSK})
	d := h.deps()
	d.Disabled = true
	p := NewProvisioner(d)
	if out := p.Consider(context.Background(), "board00", Sight{Sighted: true}); out != OutcomeSkip {
		t.Fatalf("outcome = %s, want skip", out)
	}
	if n := src.dialsOf("board00"); n != 0 {
		t.Fatalf("dials = %d, want 0", n)
	}
}

// ---------------------------------------------------------------------------
// the USB-sighting reconcile (per-board key, observer lane, memo)
// ---------------------------------------------------------------------------
//
// The reconcile tests' dummy material: master "aa"×32 (64 hex chars),
// whose channel subkey's psk_id is bf9b8225 — the cross-repo dummy
// pinned in replclient's noise vectors. The board's mac6 is aa0001.

// newMaster is the second dummy key (the key-change tests): "bb"×32
// bytes as hex, a different key from ownMaster with a different id.
func newMaster() string { return strings.Repeat("bb", 32) }

// ownMaster is the reconcile tests' dummy master (no real key ever).
const ownMaster = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// newReconcileEnv builds one provisioned-board reconcile scenario: the
// sighting shows credentials, the own key is the dummy master, and the
// source answers the observer lane (temp=true gives the temp-lane
// shape with Release; false the reused-warm-controller shape).
func newReconcileEnv(tempLane bool, arm func(mb *mockBoard)) (*mockBoard, *mockSource, *harness, *Provisioner) {
	mb := newMockBoard()
	if arm != nil {
		arm(mb)
	}
	src := newMockSourceAt("aa0001", mb)
	src.temp["aa0001"] = tempLane
	h := newHarness(src, Vault{WiFiSSID: dummySSID, WiFiPSK: dummyPSK})
	h.setPSK(ownMaster)
	return mb, src, h, NewProvisioner(h.deps())
}

// reconcileSight is the provisioned sighting the reconcile runs on.
func reconcileSight() Sight {
	return Sight{Sighted: true, SSID: "net"}
}

// the own key is already in a slot: one status op, zero writes, zero
// WiFi ops — the reconciled board is not provisioned again.
func TestReconcileAlreadyPresentZeroWrite(t *testing.T) {
	mb, src, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any {
			return []any{map[string]any{"slot": int64(0), "psk_id": "bf9b8225"}}
		}
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKPresent {
		t.Fatalf("outcome = %s, want psk-present (log: %s)", out, h.logText())
	}
	ops := mb.opsOf()
	if len(ops) != 1 || ops[0] != "sec.psk_status" {
		t.Fatalf("ops = %v, want exactly [sec.psk_status] — an already-present key is a zero-write crossing", ops)
	}
	for _, op := range ops {
		if strings.HasPrefix(op, "wifi.") {
			t.Fatalf("reconcile crossed %s — WiFi credentials are out of the reconcile's scope", op)
		}
	}
	if n := src.dialsOf("aa0001"); n != 0 {
		t.Fatalf("cred-less lane dials = %d, want 0 (the reconcile rides the observer lane)", n)
	}
}

// the own key is absent (another host's key sits in the slot): the
// crossing writes THIS host's master and the reply's psk_id must name
// it back — the verdict lands in PSKVerdict.
func TestReconcileAbsentWritesAndVerifiesID(t *testing.T) {
	mb, _, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any {
			return []any{map[string]any{"slot": int64(1), "psk_id": "00112233"}} // another host's key
		}
		mb.writeID = "bf9b8225" // the write lands our key
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("outcome = %s, want psk-stored (log: %s)", out, h.logText())
	}
	if a := mb.argOf("sec.psk_write"); a["psk_hex"] != ownMaster {
		t.Fatalf("sec.psk_write psk_hex = %v, want the own master hex", a["psk_hex"])
	}
	vs := h.firedVerdicts()
	if len(vs) != 1 || vs[0] != "aa0001 true" {
		t.Fatalf("PSKVerdict calls = %v, want exactly [aa0001 true]", vs)
	}
}

// the write reply names a DIFFERENT fingerprint than this host's own:
// the key on the board is not ours — an honest failure, no memo, and
// no key material in any log line. The no-memo half is proven by the
// skip that follows coming from the failure LEDGER (its own log line)
// — a memo hit would have skipped silently before the ledger check.
func TestReconcileWriteReplyIDMismatchFails(t *testing.T) {
	_, _, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
		mb.writeID = "deadbeef" // the board stored something else
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeFailed {
		t.Fatalf("outcome = %s, want failed (log: %s)", out, h.logText())
	}
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip {
		t.Fatalf("second outcome = %s, want skip", out)
	}
	if !strings.Contains(h.logText(), "not retrying") {
		t.Fatalf("the skip must be the failure ledger's (its log line) — a memo hit would skip silently: %q", h.logText())
	}
	if strings.Contains(h.logText(), ownMaster) {
		t.Fatalf("log leaked key material: %q", h.logText())
	}
}

// multi-slot firmware with zero occupied slots (the just-cleared
// board): the slots key is present and empty — the write proceeds.
func TestReconcileEmptySlotsWrites(t *testing.T) {
	mb, _, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
		mb.writeID = "bf9b8225"
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("outcome = %s, want psk-stored (log: %s)", out, h.logText())
	}
	if n := mb.called("sec.psk_write"); n != 1 {
		t.Fatalf("sec.psk_write calls = %d, want 1", n)
	}
}

// firmware with no slots key predates multi-slot PSK: there is no
// fingerprint to compare, so the reconcile writes NOTHING (a blind
// write could stomp another host's only key) and says so.
func TestReconcileBlindOldFirmwareNoWrite(t *testing.T) {
	mb, src, h, p := newReconcileEnv(false, nil) // pskSlots nil = no slots key
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKBlind {
		t.Fatalf("outcome = %s, want psk-blind (log: %s)", out, h.logText())
	}
	ops := mb.opsOf()
	if len(ops) != 1 || ops[0] != "sec.psk_status" {
		t.Fatalf("ops = %v, want exactly [sec.psk_status] — a blind board is a zero-write crossing", ops)
	}
	if !strings.Contains(h.logText(), "predates multi-slot") {
		t.Fatalf("the blind log line must point at the firmware upgrade: %q", h.logText())
	}
	if n := src.obsDialsOf("aa0001"); n != 1 {
		t.Fatalf("observer lane opens = %d, want 1", n)
	}
}

// the TEMPORARY lane owns its connection (Releaser): exactly one hello
// — observer — and exactly one Release at the crossing's end.
func TestReconcileHelloIsObserver(t *testing.T) {
	mb, _, _, p := newReconcileEnv(true, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("outcome = %s, want psk-stored", out)
	}
	if mb.hellos != 1 {
		t.Fatalf("hellos = %d, want exactly 1 (the temp lane hellos once)", mb.hellos)
	}
	if len(mb.observer) != 1 || !mb.observer[0] {
		t.Fatalf("hello observer flags = %v, want exactly [true]", mb.observer)
	}
	if n := mb.releasesOf(); n != 1 {
		t.Fatalf("Release calls = %d, want exactly 1 (the temp lane is released at the crossing's end)", n)
	}
}

// the REUSED warm-controller lane (no Releaser): zero hellos — the
// connection is already identified, and an observer re-hello would
// demote a controller connection — zero releases, and the ops are
// exactly the reconcile's own.
func TestReconcileReusedLaneNeverHellos(t *testing.T) {
	mb, _, _, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any {
			return []any{map[string]any{"slot": int64(0), "psk_id": "bf9b8225"}}
		}
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKPresent {
		t.Fatalf("outcome = %s, want psk-present", out)
	}
	if mb.hellos != 0 {
		t.Fatalf("hellos = %d, want 0 (a reused controller is never re-hello'd)", mb.hellos)
	}
	if n := mb.releasesOf(); n != 0 {
		t.Fatalf("Release calls = %d, want 0 (the warm controller is not the lane's to release)", n)
	}
	ops := mb.opsOf()
	if len(ops) != 1 || ops[0] != "sec.psk_status" {
		t.Fatalf("ops = %v, want exactly [sec.psk_status] (the lane carries the reconcile's ops, nothing else)", ops)
	}
}

// once per USB sighting: the same sight twice crosses once — the memo
// holds the lane closed.
func TestReconcileMemoSkipsSecondSweep(t *testing.T) {
	_, src, _, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatal("first crossing must store")
	}
	n := src.obsDialsOf("aa0001")
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip {
		t.Fatalf("second outcome = %s, want skip (the memo)", out)
	}
	if got := src.obsDialsOf("aa0001"); got != n {
		t.Fatalf("observer lane opens = %d after the second sweep, want unchanged %d", got, n)
	}
}

// a hello sighting that says sec:"none" (an external tool cleared the
// board's slots) invalidates the memo: the next consideration
// re-reconciles.
func TestReconcileMemoInvalidatedByHelloNone(t *testing.T) {
	_, src, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
	})
	s := reconcileSight()
	if out := p.Consider(context.Background(), "aa0001", s); out != OutcomePSKStored {
		t.Fatal("first crossing must store")
	}
	s.Sec = "none"
	if out := p.Consider(context.Background(), "aa0001", s); out != OutcomePSKStored {
		t.Fatalf("outcome after sec:none = %s, want psk-stored (log: %s)", out, h.logText())
	}
	if n := src.obsDialsOf("aa0001"); n != 2 {
		t.Fatalf("observer lane opens = %d, want 2 (the memo was invalidated)", n)
	}
}

// a STALE "none" sighting (the warm lane's Sec can never refresh —
// its hello is forbidden, and an op is not a hello) must not re-cross
// every sweep: the memo records the Sec it completed under, and the
// "none" invalidation is edge-triggered (only a "none" arriving over
// a memo completed under a different word). Three consecutive
// considerations under the same stale "none" sighting and key: ONE
// crossing, then silent skips — in BOTH lane shapes.
func TestReconcileStaleNoneSightingCrossesOnce(t *testing.T) {
	for _, shape := range []struct {
		name string
		temp bool
	}{
		{"reused warm-controller lane", false},
		{"temporary lane", true},
	} {
		t.Run(shape.name, func(t *testing.T) {
			mb, src, h, p := newReconcileEnv(shape.temp, func(mb *mockBoard) {
				mb.pskSlots = func() []any { return []any{} }
			})
			s := Sight{Sighted: true, SSID: "net", Sec: "none"} // cred-showing AND slotless — the lease-adoption-hello shape
			if out := p.Consider(context.Background(), "aa0001", s); out != OutcomePSKStored {
				t.Fatalf("first outcome = %s, want psk-stored (log: %s)", out, h.logText())
			}
			if out := p.Consider(context.Background(), "aa0001", s); out != OutcomeSkip {
				t.Fatalf("second outcome = %s, want skip (the memo completed under \"none\" holds)", out)
			}
			if out := p.Consider(context.Background(), "aa0001", s); out != OutcomeSkip {
				t.Fatalf("third outcome = %s, want skip (the stale sighting stays silent)", out)
			}
			if n := src.obsDialsOf("aa0001"); n != 1 {
				t.Fatalf("observer lane opens = %d, want exactly 1 (one crossing per sighting, lane shape %q)", n, shape.name)
			}
			if got := strings.Count(h.logText(), "psk stored"); got != 1 {
				t.Fatalf("stored log lines = %d, want 1: %q", got, h.logText())
			}
			if shape.temp {
				if n := mb.releasesOf(); n != 1 {
					t.Fatalf("Release calls = %d, want 1", n)
				}
			}
		})
	}
}

// the board leaving USB and reappearing re-reconciles: ObserveUSB
// records the sighting set; a board absent from it drops its memo.
func TestReconcileMemoInvalidatedByUSBReappear(t *testing.T) {
	_, src, _, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatal("first crossing must store")
	}
	p.ObserveUSB("aa0001") // still on USB — the memo holds
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip {
		t.Fatalf("outcome while still sighted = %s, want skip (the memo holds)", out)
	}
	p.ObserveUSB()         // vanished: no USB board in the set
	p.ObserveUSB("aa0001") // reappeared — the memo was dropped by the vanish
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatal("the reappeared board must re-reconcile")
	}
	if n := src.obsDialsOf("aa0001"); n != 2 {
		t.Fatalf("observer lane opens = %d, want 2 (vanish+reappear re-armed)", n)
	}
}

// the board's key changing (the owner re-paired this host) invalidates
// the memo: the comparison is against the CURRENT own id.
func TestReconcileMemoInvalidatedByKeyChange(t *testing.T) {
	mb, src, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatal("first crossing must store")
	}
	h.setPSK(newMaster())
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("outcome after key change = %s, want psk-stored (log: %s)", out, h.logText())
	}
	if n := src.obsDialsOf("aa0001"); n != 2 {
		t.Fatalf("observer lane opens = %d, want 2 (the new key re-armed)", n)
	}
	if a := mb.lastArgOf("sec.psk_write"); a["psk_hex"] != newMaster() {
		t.Fatal("the second write must carry the NEW master")
	}
}

// the failure ledger: one failed reconcile per (board, key) per daemon
// lifetime — the same key never retries; a key change re-arms.
func TestReconcileFailureLedgerOnce(t *testing.T) {
	_, src, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
		mb.fail["sec.psk_status"] = fmt.Errorf("api: forced failure: lane down")
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeFailed {
		t.Fatalf("outcome = %s, want failed (log: %s)", out, h.logText())
	}
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip {
		t.Fatalf("second outcome = %s, want skip (the same key never retries)", out)
	}
	if n := src.obsDialsOf("aa0001"); n != 1 {
		t.Fatalf("observer lane opens = %d, want 1 (no retry against the same key)", n)
	}
	// the key changes (the scripted failure was one-shot, the board
	// answers again): the crossing re-arms and lands.
	h.setPSK(newMaster())
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("outcome after key change = %s, want psk-stored (log: %s)", out, h.logText())
	}
	if n := src.obsDialsOf("aa0001"); n != 2 {
		t.Fatalf("observer lane opens = %d, want 2 (the key change re-armed)", n)
	}
}

// the failure ledger's vanish-and-reappear re-arm: a LANE-OPEN failure
// (the board unplugged mid-crossing, or an external tool holding the
// tty without a seat window) marks the ledger exactly like any other
// failure — the daemon must not re-dial a held tty every 30s — but the
// board leaving USB and coming back drops BOTH the memo and the
// ledger, so the replugged board reconciles again. This is the
// self-heal the board view's psk column promises ("a mismatch
// self-heals by plugging the board in over USB").
func TestReconcileFailureLedgerRearmsOnReappear(t *testing.T) {
	_, src, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
	})
	// the lane-open failure (one-shot): the open itself fails.
	src.mu.Lock()
	src.failObs["aa0001"] = fmt.Errorf("cdc lane: device gone")
	src.mu.Unlock()
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeFailed {
		t.Fatalf("outcome = %s, want failed (log: %s)", out, h.logText())
	}
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip {
		t.Fatalf("second outcome = %s, want skip (the ledger holds while the sighting continues)", out)
	}
	if !strings.Contains(h.logText(), "not retrying") {
		t.Fatalf("the skip must be the failure ledger's (its log line): %q", h.logText())
	}
	if n := src.obsDialsOf("aa0001"); n != 1 {
		t.Fatalf("observer lane opens = %d, want 1 (no retry against the ledger)", n)
	}
	// the board leaves USB (absent from the seen set) and comes back:
	// BOTH the memo and the ledger drop — the next consideration
	// crosses again and its outcome lands as usual.
	p.ObserveUSB()
	p.ObserveUSB("aa0001")
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("outcome after reappear = %s, want psk-stored (log: %s)", out, h.logText())
	}
	if n := src.obsDialsOf("aa0001"); n != 2 {
		t.Fatalf("observer lane opens = %d, want 2 (the reappear re-armed the ledger)", n)
	}
}

// no key material and no psk_id value ever reaches a log line — the
// whole buffer after walking the present, stored, and blind paths.
func TestReconcileLogsCarryNoKeyOrID(t *testing.T) {
	var log string
	// present
	_, _, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any {
			return []any{map[string]any{"slot": int64(0), "psk_id": "bf9b8225"}}
		}
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKPresent {
		t.Fatalf("present path outcome = %s (log: %s)", out, h.logText())
	}
	log += h.logText() + "\n"
	// stored
	_, _, h, p = newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
		mb.writeID = "bf9b8225"
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("stored path outcome = %s (log: %s)", out, h.logText())
	}
	log += h.logText() + "\n"
	// blind
	_, _, h, p = newReconcileEnv(false, nil)
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKBlind {
		t.Fatalf("blind path outcome = %s (log: %s)", out, h.logText())
	}
	log += h.logText() + "\n"
	// the two re-arm lines: a board with bookkeeping walks both — the
	// window exit drops the memo, the next crossing re-sets it, the
	// mismatch dial drops it again.
	_, _, h, p = newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
		mb.writeID = "bf9b8225"
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("re-arm walk outcome = %s (log: %s)", out, h.logText())
	}
	p.NoteWindowExit("aa0001")
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("re-arm walk second outcome = %s (log: %s)", out, h.logText())
	}
	p.NoteMismatchDial("aa0001")
	log += h.logText() + "\n"
	if !strings.Contains(log, "seat window ended — reconcile memo re-armed") {
		t.Fatal("the walk must cover the window-exit re-arm line")
	}
	if !strings.Contains(log, "noise dial verdict mismatch — reconcile memo re-armed") {
		t.Fatal("the walk must cover the mismatch re-arm line")
	}
	for _, secret := range []string{ownMaster, "bf9b8225"} {
		if strings.Contains(log, secret) {
			t.Fatalf("the reconcile log leaked key material or a psk_id value: %q", log)
		}
	}
}

// the cred-less path's frozen behavior: the write is UNCONDITIONAL (a
// cred-less board has no key worth protecting) and the pre-multi-slot
// reply shape {stored, bytes} — no psk_id — stays accepted.
func TestProvisionCredlessStillWritesUnconditionally(t *testing.T) {
	mb := newMockBoard() // pskSlots nil (pre-multi-slot), write reply old shape
	mb.settleUp("wifi.setup", 20*time.Millisecond)
	src := newMockSourceAt("aa0001", mb)
	h := newHarness(src, Vault{WiFiSSID: dummySSID, WiFiPSK: dummyPSK})
	h.setPSK(ownMaster)
	p := NewProvisioner(h.deps())
	if out := p.Consider(context.Background(), "aa0001", Sight{Sighted: true}); out != OutcomeProvisioned {
		t.Fatalf("outcome = %s, want provisioned (log: %s)", out, h.logText())
	}
	if a := mb.argOf("sec.psk_write"); a["psk_hex"] != ownMaster {
		t.Fatalf("sec.psk_write psk_hex = %v, want the board's own pairwise key", a["psk_hex"])
	}
}

// a leased cred-less board is the holder's: the SETUP flow skips it
// outright — zero ops, zero lanes.
func TestProvisionCredlessLeasedSkips(t *testing.T) {
	mb := newMockBoard()
	src := newMockSourceAt("aa0001", mb)
	h := newHarness(src, Vault{WiFiSSID: dummySSID, WiFiPSK: dummyPSK})
	p := NewProvisioner(h.deps())
	if out := p.Consider(context.Background(), "aa0001", Sight{Sighted: true, Leased: true}); out != OutcomeSkip {
		t.Fatalf("outcome = %s, want skip (a leased board is the holder's)", out)
	}
	if ops := mb.opsOf(); len(ops) != 0 {
		t.Fatalf("ops crossed on a leased board: %v", ops)
	}
	if n := src.dialsOf("aa0001") + src.obsDialsOf("aa0001"); n != 0 {
		t.Fatalf("lane opens = %d, want 0", n)
	}
}

// ForgetPSK (the psk-clear handler's first half) drops the memo: the
// next consideration re-reconciles even though the sighting and the
// key are unchanged.
func TestReconcileForgetPSKDropsMemo(t *testing.T) {
	_, src, _, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatal("first crossing must store")
	}
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip {
		t.Fatal("the memo must hold the second sighting")
	}
	p.ForgetPSK("aa0001")
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatal("after ForgetPSK the next consideration must re-reconcile")
	}
	if n := src.obsDialsOf("aa0001"); n != 2 {
		t.Fatalf("observer lane opens = %d, want 2", n)
	}
}

// ReconcileNow (the psk-clear handler's second half): ONE reconcile,
// memo bypassed — and the failure LEDGER bypassed too (the ledger
// stops the sweep from grinding a broken board every 30s, never the
// owner's explicit command; a clear just succeeded, so the board is
// reachable). The kill-switch stands this path down like both others.
func TestReconcileNowBypassesMemoAndLedger(t *testing.T) {
	mb, src, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
		mb.fail["sec.psk_status"] = fmt.Errorf("api: forced failure: lane down")
	})
	// the first attempt fails → the ledger records this key.
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeFailed {
		t.Fatalf("outcome = %s, want failed (log: %s)", out, h.logText())
	}
	// the sweep's next consideration skips on the ledger...
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip {
		t.Fatalf("sweep outcome = %s, want skip (the ledger holds)", out)
	}
	// ...but ReconcileNow crosses anyway (bypassed), and with the
	// one-shot failure spent it lands — the success sets the memo.
	// (The mock's write reply is the old {stored, bytes} shape — no
	// slot number — so the pair's slot half is -1, the honest "none".)
	if out, slot := p.ReconcileNow(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored || slot != -1 {
		t.Fatalf("ReconcileNow = (%s, %d), want (psk-stored, -1) (log: %s)", out, slot, h.logText())
	}
	if n := src.obsDialsOf("aa0001"); n != 2 {
		t.Fatalf("observer lane opens = %d, want 2 (ledger skip crossed nothing, ReconcileNow crossed)", n)
	}
	if n := mb.called("sec.psk_status"); n != 2 {
		t.Fatalf("sec.psk_status calls = %d, want 2", n)
	}
	// the sweep's next consideration is a plain memo skip...
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip {
		t.Fatalf("post-success sweep outcome = %s, want skip (the memo)", out)
	}
	// ...and ReconcileNow crosses THROUGH the memo too (the explicit
	// command is not muted by a successful earlier crossing — the
	// handler calls it right after a clear, when the memo is stale by
	// definition).
	if out, _ := p.ReconcileNow(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("ReconcileNow through the memo = %s, want psk-stored (log: %s)", out, h.logText())
	}
	if n := src.obsDialsOf("aa0001"); n != 3 {
		t.Fatalf("observer lane opens = %d, want 3 (the memo did not mute the explicit crossing)", n)
	}

	// the kill-switch covers the explicit path too.
	d := h.deps()
	d.Disabled = true
	pd := NewProvisioner(d)
	if out, slot := pd.ReconcileNow(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip || slot != -1 {
		t.Fatalf("ReconcileNow under DisableProvision = (%s, %d), want (skip, -1)", out, slot)
	}
}

// ---------------------------------------------------------------------------
// ReconcileNow's slot report + the observer-lane entry point
// ---------------------------------------------------------------------------

// TestReconcileNowReportsSlot: the explicit crossing's second return
// is the slot the board named in its write reply — meaningful only
// when the outcome is psk-stored; every other outcome (and an
// off-contract write reply with no usable slot number) answers -1
// (0 is a valid slot, so -1 is the only "none").
func TestReconcileNowReportsSlot(t *testing.T) {
	// stored: the board's write reply names slot 3.
	_, _, _, p := newReconcileEnv(true, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
		mb.writeID = "bf9b8225"
		mb.writeSlot = 3
	})
	if out, slot := p.ReconcileNow(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored || slot != 3 {
		t.Fatalf("stored: ReconcileNow = (%s, %d), want (psk-stored, 3)", out, slot)
	}
	// stored, but the write reply carries NO usable slot number (the
	// pre-multi-slot {stored, bytes} shape): -1, never a guess.
	_, _, _, p2 := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
		// writeID "" = the old shape: no psk_id, no slot
	})
	if out, slot := p2.ReconcileNow(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored || slot != -1 {
		t.Fatalf("off-contract write: ReconcileNow = (%s, %d), want (psk-stored, -1)", out, slot)
	}
	// present: no write, no slot.
	_, _, _, p3 := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any {
			return []any{map[string]any{"slot": int64(0), "psk_id": "bf9b8225"}}
		}
	})
	if out, slot := p3.ReconcileNow(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKPresent || slot != -1 {
		t.Fatalf("present: ReconcileNow = (%s, %d), want (psk-present, -1)", out, slot)
	}
	// failed: -1.
	_, _, _, p4 := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
		mb.fail["sec.psk_status"] = fmt.Errorf("api: forced failure: lane down")
	})
	if out, slot := p4.ReconcileNow(context.Background(), "aa0001", reconcileSight()); out != OutcomeFailed || slot != -1 {
		t.Fatalf("failed: ReconcileNow = (%s, %d), want (failed, -1)", out, slot)
	}
}

// ---------------------------------------------------------------------------
// the event-driven re-arms: an observed mismatch dial, a seat-window exit
// ---------------------------------------------------------------------------

// a mismatch dial verdict drops the memo: the next sighting crosses
// again and stores. The dial itself is the evidence the memo is stale
// — the board answered a key check with a key that is not this host's.
func TestReconcileMismatchRearmDropsMemo(t *testing.T) {
	_, src, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} } // zero slots: the crossing writes
		mb.writeID = "bf9b8225"
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("first crossing outcome = %s, want psk-stored (log: %s)", out, h.logText())
	}
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip {
		t.Fatalf("second sighting outcome = %s, want skip (the memo holds it)", out)
	}
	p.NoteMismatchDial("aa0001")
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("outcome after the mismatch re-arm = %s, want psk-stored (the memo must be gone — log: %s)", out, h.logText())
	}
	// the stored crossing is a new epoch: it cleared the guard, so a
	// third mismatch is a new event — it re-arms again.
	p.NoteMismatchDial("aa0001")
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("outcome after the post-epoch mismatch = %s, want psk-stored (a stored crossing clears the guard — log: %s)", out, h.logText())
	}
	if n := src.obsDialsOf("aa0001"); n != 3 {
		t.Fatalf("observer lane opens = %d, want 3 (the memoized crossing + the two re-armed ones)", n)
	}
	if got := strings.Count(h.logText(), "noise dial verdict mismatch — reconcile memo re-armed"); got != 2 {
		t.Fatalf("mismatch re-arm log lines = %d, want 2 (each spent on a different epoch): %q", got, h.logText())
	}
}

// the once-per-key bound: a stored crossing (a real write is a new
// epoch) resets the guard, a present crossing does not, and the same
// key's second mismatch drops nothing — the mismatch-dial retry loop
// must not become a crossing loop. A key change resets the guard by
// construction (the guard stores the key's id).
func TestReconcileMismatchRearmOncePerKey(t *testing.T) {
	mb, src, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} } // zero slots: the first crossing stores
		mb.writeID = "bf9b8225"
	})
	// 1. the epoch: a stored crossing.
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("stored crossing outcome = %s (log: %s)", out, h.logText())
	}
	// 2. the same key's mismatch re-arms: the memo drops.
	p.NoteMismatchDial("aa0001")
	// 3. the next sighting crosses; the board answers PRESENT — the
	// memo re-sets, the guard does NOT clear (present is not a write).
	mb.mu.Lock()
	mb.pskSlots = func() []any {
		return []any{map[string]any{"slot": int64(0), "psk_id": "bf9b8225"}}
	}
	mb.mu.Unlock()
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKPresent {
		t.Fatalf("present crossing outcome = %s (log: %s)", out, h.logText())
	}
	// 4. the same key mismatches again: the guard holds, nothing drops.
	p.NoteMismatchDial("aa0001")
	// 5. so the memo still holds the next sighting — no crossing.
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip {
		t.Fatalf("outcome after the bounded second mismatch = %s, want skip (the once-per-key bound)", out)
	}
	// 6. the key changes: the memo is stale by the key comparison, a
	// crossing under the NEW key answers present (the board now holds
	// it), the memo re-sets under the new id — the guard still carries
	// the old one.
	newID, err := pskIDOf(newMaster())
	if err != nil {
		t.Fatal(err)
	}
	h.setPSK(newMaster())
	mb.mu.Lock()
	mb.pskSlots = func() []any {
		return []any{map[string]any{"slot": int64(1), "psk_id": newID}}
	}
	mb.mu.Unlock()
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKPresent {
		t.Fatalf("present crossing under the new key = %s (log: %s)", out, h.logText())
	}
	// 7. a mismatch under the NEW key is a new event: the guard stored
	// the old key's id, so this re-arm is not the bounded one.
	p.NoteMismatchDial("aa0001")
	// 8. the memo dropped: the next sighting crosses again.
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKPresent {
		t.Fatalf("outcome after the new-key mismatch = %s, want psk-present (a key change must reset the guard)", out)
	}
	if n := src.obsDialsOf("aa0001"); n != 4 {
		t.Fatalf("observer lane opens = %d, want 4 (stored, present, present-under-new-key, present-after-rearm)", n)
	}
	if got := strings.Count(h.logText(), "noise dial verdict mismatch — reconcile memo re-armed"); got != 2 {
		t.Fatalf("mismatch re-arm log lines = %d, want 2 (the first and the new-key one; the bounded one is silent): %q", got, h.logText())
	}
}

// the mismatch re-arm clears the failure ledger with the memo: an old
// failure is stale evidence exactly like the memo, and the next
// sighting must not be held back by it.
func TestReconcileMismatchRearmClearsLedger(t *testing.T) {
	_, src, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
		mb.writeID = "bf9b8225"
	})
	// seed the ledger: the observer lane open fails once.
	src.failObs["aa0001"] = fmt.Errorf("observer lane refused: tty held")
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeFailed {
		t.Fatalf("failed crossing outcome = %s (log: %s)", out, h.logText())
	}
	// the ledger holds the same key's next sighting.
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip {
		t.Fatalf("ledger-held sighting outcome = %s, want skip (the same key never retries)", out)
	}
	p.NoteMismatchDial("aa0001")
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("outcome after the mismatch re-arm = %s, want psk-stored (the ledger must be cleared too — log: %s)", out, h.logText())
	}
	if n := src.obsDialsOf("aa0001"); n != 2 {
		t.Fatalf("observer lane opens = %d, want 2 (the failed attempt + the stored crossing)", n)
	}
}

// the guard survives a FAILED crossing: the re-armed crossing fails,
// and the next mismatch under the same key still drops nothing — the
// trigger may not loop on the failure lane (each drop buys one
// crossing; a failing crossing buys a drop buys a crossing...).
func TestReconcileMismatchRearmGuardSurvivesFailedCrossing(t *testing.T) {
	mb, src, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
		mb.writeID = "bf9b8225"
	})
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("stored crossing outcome = %s (log: %s)", out, h.logText())
	}
	p.NoteMismatchDial("aa0001")
	// the re-armed crossing fails: the ledger records the key, no memo
	// lands.
	mb.mu.Lock()
	mb.fail["sec.psk_status"] = fmt.Errorf("api: forced failure: board busy")
	mb.mu.Unlock()
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeFailed {
		t.Fatalf("re-armed crossing outcome = %s, want failed (log: %s)", out, h.logText())
	}
	// the second mismatch under the same key: nothing drops.
	p.NoteMismatchDial("aa0001")
	// the ledger is intact: the next sighting is held, not crossed.
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip {
		t.Fatalf("outcome after the bounded mismatch = %s, want skip (the guard must survive a failed crossing)", out)
	}
	if n := src.obsDialsOf("aa0001"); n != 2 {
		t.Fatalf("observer lane opens = %d, want 2 (stored + the failed crossing; no third)", n)
	}
	if got := strings.Count(h.logText(), "noise dial verdict mismatch — reconcile memo re-armed"); got != 1 {
		t.Fatalf("mismatch re-arm log lines = %d, want 1 (the failed crossing consumes the bound, it does not reset it): %q", got, h.logText())
	}
}

// a mismatch dial with NOTHING to drop is a no-op that spends no
// re-arm: the cold-start shape — the first TCP dial's mismatch lands
// before any sweep has memoized a crossing (no memo, no failure
// ledger) — must not consume the once-per-key budget, or the
// observed-mismatch self-heal would be spent on this board until a
// key change, a window exit, or a re-sighting. The crossing here
// answers PRESENT (the false-positive mismatch shape: the board
// actually holds this host's key) — a memo lands, the guard does NOT
// clear (only a stored write is a new epoch) — so the LATER mismatch,
// a real one, must still be able to drop that memo.
func TestReconcileMismatchDialWithNothingToDropSpendsNoRearm(t *testing.T) {
	_, src, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any {
			return []any{map[string]any{"slot": int64(0), "psk_id": "bf9b8225"}} // present: this host's key
		}
	})
	// the cold-start mismatch: no memo, no ledger — silent, and the
	// once-per-key budget stays unspent.
	p.NoteMismatchDial("aa0001")
	if got := strings.Count(h.logText(), "noise dial verdict mismatch — reconcile memo re-armed"); got != 0 {
		t.Fatalf("mismatch re-arm log lines = %d, want 0 (nothing to drop): %q", got, h.logText())
	}
	// the first sweep memoizes the crossing (present — the guard does
	// not clear); the memo holds the next sighting.
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKPresent {
		t.Fatalf("first crossing outcome = %s, want psk-present (log: %s)", out, h.logText())
	}
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip {
		t.Fatalf("second sighting outcome = %s, want skip (the memo holds it)", out)
	}
	// the next mismatch under the SAME key drops the memo — the
	// cold-start no-op did not spend the re-arm.
	p.NoteMismatchDial("aa0001")
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKPresent {
		t.Fatalf("outcome after the post-memo mismatch = %s, want psk-present (the budget was not spent on the cold-start no-op — log: %s)", out, h.logText())
	}
	if n := src.obsDialsOf("aa0001"); n != 2 {
		t.Fatalf("observer lane opens = %d, want 2 (the memoized crossing + the re-armed one)", n)
	}
	if got := strings.Count(h.logText(), "noise dial verdict mismatch — reconcile memo re-armed"); got != 1 {
		t.Fatalf("mismatch re-arm log lines = %d, want 1 (the cold-start call was silent): %q", got, h.logText())
	}
}

// a seat-window exit drops the memo AND the failure ledger: the board
// was handed to an external tool, so both are stale evidence. The next
// sighting crosses; the call is idempotent (a second call with no
// bookkeeping neither logs nor disturbs anything).
func TestReconcileWindowExitDropsMemoAndLedger(t *testing.T) {
	_, src, h, p := newReconcileEnv(false, func(mb *mockBoard) {
		mb.pskSlots = func() []any { return []any{} }
		mb.writeID = "bf9b8225"
	})
	// seed the ledger (the observer lane open fails once; no memo).
	src.failObs["aa0001"] = fmt.Errorf("observer lane refused: tty held")
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeFailed {
		t.Fatalf("failed crossing outcome = %s (log: %s)", out, h.logText())
	}
	// the window exit clears the ledger: the next sighting crosses and
	// stores.
	p.NoteWindowExit("aa0001")
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("outcome after the window exit = %s, want psk-stored (the ledger must be cleared — log: %s)", out, h.logText())
	}
	// the memo holds the next sighting.
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomeSkip {
		t.Fatalf("memo-held sighting outcome = %s, want skip", out)
	}
	// the window exit drops the memo; a second, bookkeeping-free call
	// is silent.
	p.NoteWindowExit("aa0001")
	p.NoteWindowExit("aa0001")
	if out := p.Consider(context.Background(), "aa0001", reconcileSight()); out != OutcomePSKStored {
		t.Fatalf("outcome after the window exits = %s, want psk-stored (the memo must be dropped)", out)
	}
	if n := src.obsDialsOf("aa0001"); n != 3 {
		t.Fatalf("observer lane opens = %d, want 3 (failed, stored, stored)", n)
	}
	if got := strings.Count(h.logText(), "seat window ended — reconcile memo re-armed"); got != 2 {
		t.Fatalf("window-exit re-arm log lines = %d, want 2 (the ledger drop + the memo drop; the idempotent third call is silent): %q", got, h.logText())
	}
}

// helloFailLane is an owned lane (Releaser) whose Hello fails — the
// entry point's failure path: the release must still happen, exactly
// once, and the error must cross.
type helloFailLane struct {
	b *mockBoard
}

func (l *helloFailLane) Op(ctx context.Context, op string, args map[string]any) (map[string]any, error) {
	return l.b.Op(ctx, op, args)
}

func (l *helloFailLane) Hello(bool, string) (*replclient.HelloInfo, error) {
	return nil, fmt.Errorf("scripted observer hello failure")
}

func (l *helloFailLane) Release() {
	l.b.mu.Lock()
	l.b.releases++
	l.b.mu.Unlock()
}

// EnterObserverLane on a lane that OWNS its connection: exactly one
// hello — observer — and Done releases exactly once, idempotently.
func TestEnterObserverLaneOwnedLane(t *testing.T) {
	mb := newMockBoard()
	ol, err := EnterObserverLane(&releaseLane{b: mb})
	if err != nil {
		t.Fatalf("EnterObserverLane: %v", err)
	}
	if ol == nil {
		t.Fatal("EnterObserverLane returned a nil lane on success")
	}
	if mb.hellos != 1 {
		t.Fatalf("hellos = %d, want exactly 1 (the entry point hellos an owned lane once)", mb.hellos)
	}
	if len(mb.observer) != 1 || !mb.observer[0] {
		t.Fatalf("hello observer flags = %v, want [true]", mb.observer)
	}
	ol.Done()
	ol.Done() // idempotent: a second Done is a no-op
	if n := mb.releasesOf(); n != 1 {
		t.Fatalf("Release calls = %d, want 1 (Done releases exactly once, idempotently)", n)
	}
	// the ops still ride the wrapped lane.
	if _, err := ol.Op(context.Background(), "sec.psk_status", nil); err != nil {
		t.Fatalf("Op through the entry point: %v", err)
	}
	if n := mb.called("sec.psk_status"); n != 1 {
		t.Fatalf("sec.psk_status calls = %d, want 1", n)
	}
}

// EnterObserverLane with a FAILING hello on an owned lane: the lane
// is released exactly once (release first, then the error) and the
// error crosses; no op runs.
func TestEnterObserverLaneHelloFailureReleasesOnce(t *testing.T) {
	mb := newMockBoard()
	ol, err := EnterObserverLane(&helloFailLane{b: mb})
	if err == nil {
		t.Fatal("a failing hello must answer an error")
	}
	if ol != nil {
		t.Fatal("the failing entry must not answer a lane")
	}
	if n := mb.releasesOf(); n != 1 {
		t.Fatalf("Release calls = %d, want 1 (released exactly once despite the failure)", n)
	}
	if ops := mb.opsOf(); len(ops) != 0 {
		t.Fatalf("ops = %v, want none (the crossing never started)", ops)
	}
}

// EnterObserverLane on a REUSED warm-controller lane (no Releaser):
// no hello (its Hello would demote the controller session — the lane
// refuses structurally), and Done is a no-op (the connection is the
// supervisor's, never the lane's to release).
func TestEnterObserverLaneReusedLane(t *testing.T) {
	mb := newMockBoard()
	ol, err := EnterObserverLane(mb)
	if err != nil {
		t.Fatalf("EnterObserverLane: %v", err)
	}
	if ol == nil {
		t.Fatal("EnterObserverLane returned a nil lane on success")
	}
	if mb.hellos != 0 {
		t.Fatalf("hellos = %d, want 0 (a reused controller is never hello'd)", mb.hellos)
	}
	ol.Done()
	if n := mb.releasesOf(); n != 0 {
		t.Fatalf("Release calls = %d, want 0 (Done is a no-op on a reused lane)", n)
	}
	if _, err := ol.Op(context.Background(), "sec.psk_status", nil); err != nil {
		t.Fatalf("Op through the entry point: %v", err)
	}
	if n := mb.called("sec.psk_status"); n != 1 {
		t.Fatalf("sec.psk_status calls = %d, want 1", n)
	}
}
