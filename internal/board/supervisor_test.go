package board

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

// virtualClock is the injected Wait seam: sleep(d) advances the
// timeline instantly and returns — the ≥25s arbitration schedule is
// proven with zero real waiting.
type virtualClock struct {
	mu sync.Mutex
	el time.Duration
}

func (v *virtualClock) sleep(d time.Duration) error {
	v.mu.Lock()
	v.el += d
	v.mu.Unlock()
	return nil
}

func (v *virtualClock) elapsed() time.Duration {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.el
}

// fakeCtl is a scripted Controller: ops are recorded; canned behavior
// per op; stdout events fire synchronously when diag.pins is issued.
type fakeCtl struct {
	mu      sync.Mutex
	dead    bool
	closed  bool
	subs    map[string][]func(replclient.Event)
	ops     []recOp
	nextHop int // dialect knob: see dial sequencing below

	listOut    string
	pinsChunks []string
	resetRes   map[int64]int64
	resetErr   error
	wifi       map[string]any
	helloSeq   []string // roles granted per hello call, cycling on exhaustion
	helloN     int

	// helloErr, when set, makes Hello fail with this error (the
	// unresponsive-board scripting: the no-reset open landed, the
	// board never answers).
	helloErr error

	// board-side keepalive simulation: when virt is set, Hello answers
	// observer until the virtual clock passes releaseAfter (the
	// controller-slot self-release), controller afterwards.
	virt         *virtualClock
	releaseAfter time.Duration

	opErr map[string]error

	// opErrOnce: a one-shot scripted error per op (failOnce).
	opErrOnce map[string]error

	// sink is the connection's current 0x02 stream sink (the frames
	// tests script ch=2 module streams through it, the fw's
	// frames-then-reply order).
	sink replclient.StreamSink
}

type recOp struct {
	op   string
	args map[string]any
}

func newFakeCtl() *fakeCtl {
	return &fakeCtl{
		subs:     map[string][]func(replclient.Event){},
		resetRes: map[int64]int64{},
		helloSeq: []string{"controller"},
		wifi:     map[string]any{"state": "up", "ssid": "bench", "ip": "198.18.0.42"},
	}
}

func (f *fakeCtl) record(op string, args map[string]any) {
	f.mu.Lock()
	f.ops = append(f.ops, recOp{op, args})
	f.mu.Unlock()
}

func (f *fakeCtl) opsSnapshot() []recOp {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recOp(nil), f.ops...)
}

func (f *fakeCtl) hasOp(op string) bool {
	for _, r := range f.opsSnapshot() {
		if r.op == op {
			return true
		}
	}
	return false
}

func (f *fakeCtl) resetCalls() []int64 {
	var out []int64
	for _, r := range f.opsSnapshot() {
		if r.op == "session.reset" {
			s, _ := r.args["session"].(int64)
			out = append(out, s)
		}
	}
	return out
}

func (f *fakeCtl) Op(ctx context.Context, op string, args map[string]any) (map[string]any, error) {
	f.record(op, args)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.opErrOnce[op]; ok {
		delete(f.opErrOnce, op)
		return nil, err
	}
	if err, ok := f.opErr[op]; ok {
		return nil, err
	}
	switch op {
	case "hello":
		return nil, nil // unused: Hello() below serves it
	case "script.list":
		return map[string]any{"out": f.listOut}, nil
	case "diag.pins":
		// stdout-first convention inverted on the wire: the dump chunks
		// follow the ack — the fake delivers them synchronously after
		// the (implied) reply send, like the board's pump does.
		defer func() {
			for _, h := range f.subs["stdout"] {
				for _, chunk := range f.pinsChunks {
					h(replclient.Event{Source: "stdout", Data: map[string]any{"data": chunk}})
				}
			}
		}()
		return map[string]any{}, nil
	case "session.reset":
		s, _ := args["session"].(int64)
		if f.resetErr != nil {
			return nil, f.resetErr
		}
		return map[string]any{"stopped": f.resetRes[s]}, nil
	case "wifi.status":
		return f.wifi, nil
	case "events.subscribe", "events.unsubscribe", "ping":
		return map[string]any{}, nil
	}
	return map[string]any{}, nil
}

func (f *fakeCtl) Hello(observer bool, name string) (*replclient.HelloInfo, error) {
	// "closed" in the record proves hello-vs-Close ordering (the
	// yield must land while the link is still open)
	f.mu.Lock()
	closed := f.closed
	herr := f.helloErr
	f.mu.Unlock()
	f.record("hello", map[string]any{"client": name, "observer": observer, "closed": closed})
	if herr != nil {
		return nil, herr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	role := "controller"
	if f.virt != nil {
		// Controller-slot simulation: the old slot self-releases via the
		// board's keepalive at releaseAfter; hellos before that are
		// forced observer, hellos after take the freed slot
		if f.virt.elapsed() < f.releaseAfter {
			role = "observer"
		}
	} else if f.helloN < len(f.helloSeq) {
		role = f.helloSeq[f.helloN]
	}
	f.helloN++
	return &replclient.HelloInfo{ProtocolVer: 5, FwBuild: "b310378", Role: role}, nil
}

func (f *fakeCtl) Dead() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dead
}

func (f *fakeCtl) DeadReason() string { return "fake" }

func (f *fakeCtl) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeCtl) OnEvent(prefix string, fn func(replclient.Event)) (cancel func()) {
	f.mu.Lock()
	f.subs[prefix] = append(f.subs[prefix], fn)
	f.mu.Unlock()
	return func() {}
}

// OnStream stores the connection's 0x02 sink (nil clears; the fake has
// no router, the frames tests' op scripting drives it synchronously).
// FsStreamWrite satisfies the v8 upload-lane face; the
// supervisor tests never exercise it — a loud refusal keeps any
// accidental routing visible. OtaStreamWrite is the same lane's v10
// ota cargo, same discipline.
func (f *fakeCtl) FsStreamWrite(ctx context.Context, path string, data []byte, sha256hex string) error {
	return &replclient.OpError{Op: "fs.stream_write", Class: "api",
		Msg: "upload lane not scripted (board tests)"}
}

func (f *fakeCtl) OtaStreamWrite(ctx context.Context, data []byte, sha256hex string) (string, error) {
	return "", &replclient.OpError{Op: "ota.begin", Class: "api",
		Msg: "ota upload lane not scripted (board tests)"}
}

func (f *fakeCtl) OnStream(sink replclient.StreamSink) {
	f.mu.Lock()
	f.sink = sink
	f.mu.Unlock()
}

// markDead flips the liveness flag.
func (f *fakeCtl) markDead() {
	f.mu.Lock()
	f.dead = true
	f.mu.Unlock()
}

// failOnce scripts a ONE-SHOT error for the op's NEXT call, then the
// canned behavior resumes (the same-link retry tests' scripting knob:
// first call times out, resend succeeds).
func (f *fakeCtl) failOnce(op string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.opErrOnce == nil {
		f.opErrOnce = map[string]error{}
	}
	f.opErrOnce[op] = err
}

// newFakeSup wires a Supervisor whose dial seams hand out the given
// controllers in order (nil-safe: last one repeats).
func newFakeSup(ctls ...*fakeCtl) (*Supervisor, *fakeCtl) {
	var mu sync.Mutex
	i := 0
	var cur *fakeCtl
	first := ctls[0]
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "xuansi-d75884.local", Port: 7777}, SupOpts{
		DialTCP: func() (Controller, error) {
			mu.Lock()
			defer mu.Unlock()
			if i < len(ctls) {
				cur = ctls[i]
				i++
			} else {
				cur = ctls[len(ctls)-1]
			}
			return cur, nil
		},
		Log: func(format string, args ...any) {
			fmt.Printf("    [board-log] "+format+"\n", args...)
		},
		RetryWait: 0,
	})
	return s, first
}

const samplePinsDump = "pins (2):\n" +
	"  GPIO1   sess=0 owner=_eval prim=gpio mode=out watch=none\n" +
	"  GPIO2   sess=1792000001 owner=t10keep prim=gpio mode=in watch=rising\n" +
	"  uart: 1 port(s) installed (driver+rx ring active)\n"

// TestBoardRefTCPAddrIPFirst: the warm controller's endpoint is
// the browse-resolved IP when the registry filled one (CGO=0 pure
// resolvers cannot resolve .local; the hostname dial SERVFAILs without
// the /etc/hosts pin); the hostname stays the fallback, an IP alone
// (SRV-less entry) still dials, and a v6 address renders bracketed via
// net.JoinHostPort (DialBoard's contract; a bare "fe80::1:7777" is not
// dialable) while a plain hostname stays unbracketed.
func TestBoardRefTCPAddrIPFirst(t *testing.T) {
	cases := []struct {
		name string
		ref  BoardRef
		want string
	}{
		{
			name: "ip preferred over hostname",
			ref:  BoardRef{MAC6: "d75884", Host: "xuansi-d75884.local", IP: "192.0.2.205", Port: 7777},
			want: "192.0.2.205:7777",
		},
		{
			name: "ipv6 address renders bracketed",
			ref:  BoardRef{MAC6: "d75884", Host: "xuansi-d75884.local", IP: "fe80::1", Port: 7777},
			want: "[fe80::1]:7777",
		},
		{
			name: "no ip falls back to hostname",
			ref:  BoardRef{MAC6: "d75884", Host: "xuansi-d75884.local", Port: 7777},
			want: "xuansi-d75884.local:7777",
		},
		{
			name: "ipv6 without hostname still dials bracketed",
			ref:  BoardRef{MAC6: "d75884", IP: "fe80::1", Port: 7777},
			want: "[fe80::1]:7777",
		},
		{
			name: "ip without hostname still dials",
			ref:  BoardRef{MAC6: "d75884", IP: "192.0.2.205", Port: 7777},
			want: "192.0.2.205:7777",
		},
		{name: "no port", ref: BoardRef{MAC6: "d75884", IP: "192.0.2.205"}, want: ""},
		{name: "nothing", ref: BoardRef{MAC6: "d75884"}, want: ""},
	}
	for _, c := range cases {
		if got := c.ref.TCPAddr(); got != c.want {
			t.Errorf("%s: TCPAddr() = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestTeardownSessionOpAndRedial(t *testing.T) {
	ctl := newFakeCtl()
	ctl.resetRes[1792000001] = 2
	sup, _ := newFakeSup(ctl)
	defer sup.Close()

	n, err := sup.TeardownSession(context.Background(), 1792000001)
	if err != nil || n != 2 {
		t.Fatalf("TeardownSession = (%d, %v), want (2, nil)", n, err)
	}
	calls := ctl.resetCalls()
	if len(calls) != 1 || calls[0] != 1792000001 {
		t.Fatalf("session.reset calls = %v", calls)
	}

	// link dies under the supervisor: the next teardown redials (fresh
	// TCP, no reboot) and retries once
	ctl2 := newFakeCtl()
	ctl2.resetRes[0] = 1
	ctl.markDead()
	sup.opts.DialTCP = func() (Controller, error) { return ctl2, nil }
	n, err = sup.TeardownSession(context.Background(), 0)
	if err != nil || n != 1 {
		t.Fatalf("post-deadlink TeardownSession = (%d, %v), want (1, nil)", n, err)
	}
	if calls2 := ctl2.resetCalls(); len(calls2) != 1 || calls2[0] != 0 {
		t.Fatalf("redial session.reset calls = %v", calls2)
	}
}

func TestLeaseTeardownExecutesAllNamespacesInOrder(t *testing.T) {
	ctl := newFakeCtl()
	sup, _ := newFakeSup(ctl)
	defer sup.Close()

	if err := sup.LeaseTeardown(context.Background(), "d75884", "agent-a", []int{1792000001, 0}); err != nil {
		t.Fatalf("LeaseTeardown: %v", err)
	}
	calls := ctl.resetCalls()
	if len(calls) != 2 || calls[0] != 1792000001 || calls[1] != 0 {
		t.Fatalf("namespaces = %v, want [1792000001 0] in order", calls)
	}
}

func TestLeaseTeardownAbortsOnError(t *testing.T) {
	ctl := newFakeCtl()
	ctl.resetErr = errors.New("link dead")
	sup, _ := newFakeSup(ctl)
	defer sup.Close()

	err := sup.LeaseTeardown(context.Background(), "d75884", "agent-a", []int{1792000001, 0})
	if err == nil {
		t.Fatal("LeaseTeardown must surface the board error")
	}
}

func TestConnectRehelloTakesFreedSlotAndWarmReuse(t *testing.T) {
	// first hello is forced observer (old dead-link slot lingers on the
	// board), the re-hello takes the freed slot
	ctl := newFakeCtl()
	ctl.helloSeq = []string{"observer", "controller"}
	sup, _ := newFakeSup(ctl)
	defer sup.Close()

	c, err := sup.Connect(context.Background())
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if c == nil {
		t.Fatal("no controller")
	}
	if !ctl.hasOp("hello") {
		t.Fatal("connect must hello")
	}
	// warm reuse: a second Connect does not re-dial
	if _, err := sup.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctl.mu.Lock()
	hellos := 0
	for _, r := range ctl.ops {
		if r.op == "hello" {
			hellos++
		}
	}
	ctl.mu.Unlock()
	if hellos != 2 {
		t.Fatalf("hello calls = %d — warm connection must be reused (2 hellos: observer-forced + controller re-hello)", hellos)
	}
}

func TestConnectWaitsOutBoardKeepaliveSelfRelease(t *testing.T) {
	// A silently dead old link does NOT wedge the slot — the
	// board's own keepalive (10s idle + 2s×3, measured 16.5–17.0s)
	// self-releases it. Connect must keep re-helloing THROUGH that
	// window (ArbitrationWait default 25s ≥ 17s lower bound) and take
	// the controller over TCP — no USB, no reboot, scripts untouched.
	ctl := newFakeCtl()
	virt := &virtualClock{}
	ctl.virt = virt
	ctl.releaseAfter = 17 * time.Second // the measured self-release point
	usbDials := 0
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP: func() (Controller, error) { return ctl, nil },
		DialUSB: func() (Controller, error) {
			usbDials++
			return newFakeCtl(), nil
		},
		RetryWait: 500 * time.Millisecond,
		Wait:      virt.sleep,
	})
	defer s.Close()

	got, err := s.Connect(context.Background())
	if err != nil {
		t.Fatalf("connect must ride out the self-release window: %v", err)
	}
	if got == nil {
		t.Fatal("no controller returned")
	}
	if e := virt.elapsed(); e < 17*time.Second {
		t.Fatalf("gave up the re-hello schedule at %v — the board self-release lower bound (16.5–17.0s) was never covered", e)
	}
	if usbDials != 0 {
		t.Fatalf("USB fallback dialed %d time(s) — the faithful recovery is TCP-only", usbDials)
	}
	ctl.mu.Lock()
	hellos := 0
	for _, r := range ctl.ops {
		if r.op == "hello" {
			hellos++
		}
	}
	ctl.mu.Unlock()
	if hellos < 34 { // 17s / 500ms — the schedule persisted attempt after attempt
		t.Fatalf("only %d re-hello attempts — schedule did not persist through the window", hellos)
	}
}

func TestConnectWedgeErrorAfterFullWindow(t *testing.T) {
	// The wedge verdict may only come after the FULL arbitration window
	// (default 25s ≥ the 17s board self-release lower bound), and the
	// error must state the last-resort USB trade-off (reboot kills
	// surviving scripts).
	ctl := newFakeCtl()
	virt := &virtualClock{}
	ctl.virt = virt
	ctl.releaseAfter = time.Duration(1<<62 - 1) // never releases
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP:   func() (Controller, error) { return ctl, nil },
		RetryWait: 500 * time.Millisecond,
		Wait:      virt.sleep,
	})
	defer s.Close()

	_, err := s.Connect(context.Background())
	if !errors.Is(err, ErrControllerSlotHeld) {
		t.Fatalf("want ErrControllerSlotHeld, got %v", err)
	}
	if e := virt.elapsed(); e < 25*time.Second {
		t.Fatalf("wedge reported after only %v — must wait out the full window (25s) first", e)
	}
	msg := err.Error()
	for _, want := range []string{"last resort", "kills", "keepalive"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error text %q missing %q (the USB trade-off must be stated)", msg, want)
		}
	}
}

func TestClientNilWhenDisconnected(t *testing.T) {
	sup, _ := newFakeSup(newFakeCtl())
	if sup.Client() != nil {
		t.Fatal("Client must be nil before Connect")
	}
}

func TestDiagPinsTerminatesOnHeaderCount(t *testing.T) {
	ctl := newFakeCtl()
	ctl.pinsChunks = []string{"pins (0):"} // empty table terminates instantly
	sup, _ := newFakeSup(ctl)
	defer sup.Close()

	raw, claims, err := sup.DiagPins(context.Background())
	if err != nil {
		t.Fatalf("DiagPins: %v", err)
	}
	if raw != "pins (0):" || len(claims) != 0 {
		t.Fatalf("raw=%q claims=%v", raw, claims)
	}
	if !ctl.hasOp("events.subscribe") {
		t.Fatal("DiagPins must open the stdout subscription gate before triggering")
	}
}

// lastYield digs the last hello record's observer/closed flags.
func lastYield(f *fakeCtl) (observer, closed bool, found bool) {
	for _, r := range f.opsSnapshot() {
		if r.op == "hello" {
			observer, _ = r.args["observer"].(bool)
			closed, _ = r.args["closed"].(bool)
			found = true
		}
	}
	return observer, closed, found
}

// TestUSBControllerYieldsSlotOnReleaseAndClose (the controller-slot
// yield): closing a
// live USB controller link — lease release (YieldUSBController) and
// supervisor Close — must re-hello as OBSERVER first and only then
// close (the board cannot see a CDC close; without the yield the slot
// wedges past the arbitration window). A TCP controller close performs
// NO yield (the board releases its slot on TCP close by itself).
func TestUSBControllerYieldsSlotOnReleaseAndClose(t *testing.T) {
	tcp, usb := newFakeCtl(), newFakeCtl()
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP:   func() (Controller, error) { return tcp, nil },
		DialUSB:   func() (Controller, error) { return usb, nil },
		RetryWait: 0,
	})
	defer s.Close()

	// warm TCP controller up (controller hello, observer=false)
	if _, err := s.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// USB fallback: swaps the live TCP link out (no yield needed for
	// TCP — its close releases the slot) and takes the controller over USB
	// (the no-reset open; healthy fake hellos straight to controller)
	if _, rebooted, err := s.ConnectUSB(context.Background()); err != nil || rebooted {
		t.Fatalf("ConnectUSB = (_, %v, %v), want (_, false, nil) — the no-reset open keeps the board running", rebooted, err)
	}
	if ob, _, found := lastYield(tcp); found && ob {
		t.Fatalf("TCP close performed a pointless yield: observer=%v", ob)
	}
	usb.resetCalls() // drop the connect-time hellos

	// release: yield-then-close on the USB link, in that order
	if !s.YieldUSBController() {
		t.Fatal("YieldUSBController must report true while a USB controller is held")
	}
	ob, cl, found := lastYield(usb)
	if !found || !ob {
		t.Fatalf("last usb hello: found=%v observer=%v — the controller-slot yield (observer hello) is missing", found, ob)
	}
	if cl {
		t.Fatal("the yield hello landed AFTER the link was closed — order must be yield, then close")
	}
	if s.Client() != nil {
		t.Fatal("yield must drop the controller (next touch dials TCP)")
	}

	// next touch rides TCP again, no USB dial
	if _, err := s.Connect(context.Background()); err != nil {
		t.Fatalf("Connect after yield: %v", err)
	}

	// supervisor Close on a live USB link yields too (daemon shutdown)
	usb2 := newFakeCtl()
	s.opts.DialUSB = func() (Controller, error) { return usb2, nil }
	if _, rebooted, err := s.ConnectUSB(context.Background()); err != nil || rebooted {
		t.Fatalf("ConnectUSB (shutdown leg) = (_, %v, %v), want (_, false, nil)", rebooted, err)
	}
	s.Close()
	ob, cl, found = lastYield(usb2)
	if !found || !ob || cl {
		t.Fatalf("shutdown yield: found=%v observer=%v closed-at-hello=%v — want the controller-slot yield before close", found, ob, cl)
	}

	// a SECOND YieldUSBController with nothing held is a clean no-op
	if s.YieldUSBController() {
		t.Fatal("YieldUSBController must report false with nothing held")
	}
}

// guard the interface satisfaction in one place.
var _ Controller = (*fakeCtl)(nil)
var _ Controller = (*replclient.Client)(nil)

// ---------------------------------------------------------------------------
// Fast-fail dial bounds + the same-link op retry.
// ---------------------------------------------------------------------------

// TestDialLoopBoundedAttempts: the dial retry loop is bounded — at
// most dialAttempts tries (each bounded by the 6s
// tcpConnectTimeout inside the real dialer, ~18s worst case) instead of
// riding the caller's full 60s request budget. The virtual clock makes
// the schedule instant; the counter makes the bound exact.
func TestDialLoopBoundedAttempts(t *testing.T) {
	virt := &virtualClock{}
	var mu sync.Mutex
	calls := 0
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "xuansi-d75884.local", Port: 7777}, SupOpts{
		DialTCP: func() (Controller, error) {
			mu.Lock()
			calls++
			mu.Unlock()
			return nil, fmt.Errorf("dial tcp 192.0.2.205:7777: connect: network is unreachable")
		},
		Wait: virt.sleep,
	})
	_, err := s.Connect(context.Background())
	if err == nil {
		t.Fatal("Connect succeeded against a dead endpoint")
	}
	mu.Lock()
	n := calls
	mu.Unlock()
	if n != dialAttempts {
		t.Fatalf("dial attempts = %d, want the bound %d (then the honest failure)", n, dialAttempts)
	}
	if !strings.Contains(err.Error(), "network is unreachable") {
		t.Errorf("err = %v, want the last dial error carried", err)
	}
}

// TestDialLoopNoEndpointFailsFast: a board with no TCP face at all (the
// USB-only first appearance, a sibling shape) fails IMMEDIATELY —
// the no-endpoint refusal is permanent, retrying it cannot help, and
// the old loop burned the whole request budget discovering that.
func TestDialLoopNoEndpointFailsFast(t *testing.T) {
	virt := &virtualClock{}
	s := NewSupervisor(BoardRef{MAC6: "d75884"}, SupOpts{Wait: virt.sleep})
	start := time.Now()
	_, err := s.Connect(context.Background())
	if err == nil {
		t.Fatal("Connect succeeded without a TCP endpoint")
	}
	if !errors.Is(err, ErrNoDialEndpoint) {
		t.Errorf("err = %v, want ErrNoDialEndpoint in the chain", err)
	}
	if elapsed := virt.elapsed(); elapsed > 0 {
		t.Errorf("no-endpoint dial burned %v of retry wait, want zero", elapsed)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("no-endpoint dial took %v, want immediate", time.Since(start))
	}
}

// TestOpTimeoutResendsSameLink: the same-link retry — an op whose
// reply times out while the link is still live (ErrOpTimeout, NOT
// ErrDead) is resent ONCE on the SAME connection: no Close, no redial,
// no teardown. The resend that answers is the caller's reply.
func TestOpTimeoutResendsSameLink(t *testing.T) {
	f := newFakeCtl()
	f.failOnce("wifi.status", fmt.Errorf("replclient: timeout waiting reply for wifi.status id=1: %w", replclient.ErrOpTimeout))
	f.wifi = map[string]any{"state": "up"}
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "xuansi-d75884.local", Port: 7777}, SupOpts{
		DialTCP:   func() (Controller, error) { return f, nil },
		RetryWait: 0,
	})
	if _, err := s.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	res, err := s.op(context.Background(), "wifi.status", nil)
	if err != nil {
		t.Fatalf("op after same-link retry: %v", err)
	}
	if res["state"] != "up" {
		t.Fatalf("res = %#v, want the second attempt's reply", res)
	}
	if n := len(f.opsSnapshot()); n < 2 {
		t.Fatalf("wifi.status recorded %d calls, want the resend (>=2)", n)
	}
	f.mu.Lock()
	closed := f.closed
	dead := f.dead
	f.mu.Unlock()
	if closed || dead {
		t.Fatal("the warm link was torn down on a mere timeout — forbidden (only a link-DEAD verdict tears down)")
	}
}

// TestOpDeadLinkStillRedials: the counter-case — a read error (ErrDead)
// under the op still tears down and redials exactly as before; the
// same-link retry never swallows the dead-link path.
func TestOpDeadLinkStillRedials(t *testing.T) {
	first := newFakeCtl()
	second := newFakeCtl()
	second.listOut = "scripts (1): reborn"
	first.failOnce("script.list", fmt.Errorf("%w: half-open link discovered mid-op", replclient.ErrDead))
	dials := 0
	var dmu sync.Mutex
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "xuansi-d75884.local", Port: 7777}, SupOpts{
		DialTCP: func() (Controller, error) {
			dmu.Lock()
			defer dmu.Unlock()
			dials++
			if dials == 1 {
				return first, nil
			}
			return second, nil
		},
		RetryWait: 0,
	})
	if _, err := s.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	scripts, err := s.ScriptList(context.Background())
	if err != nil {
		t.Fatalf("ScriptList after redial: %v", err)
	}
	if len(scripts) != 1 || scripts[0] != "reborn" {
		t.Fatalf("scripts = %v, want the redialed controller's listing", scripts)
	}
	first.mu.Lock()
	closed := first.closed
	first.mu.Unlock()
	if !closed {
		t.Fatal("the dead link was not closed — the redial path must tear the corpse down")
	}
}

// TestSameLinkRetryPredicate: the retry predicate itself — ErrOpTimeout
// on a live controller is retryable; ErrDead never is (regardless of
// the controller's state); a nil controller never is.
func TestSameLinkRetryPredicate(t *testing.T) {
	f := newFakeCtl()
	if !SameLinkRetry(fmt.Errorf("replclient: timeout waiting reply for eval id=7: %w", replclient.ErrOpTimeout), f) {
		t.Error("live-link op timeout must be same-link retryable")
	}
	f.markDead()
	if SameLinkRetry(fmt.Errorf("%w: read failed", replclient.ErrDead), f) {
		t.Error("dead link must never be same-link retryable — it redials")
	}
	if SameLinkRetry(fmt.Errorf("replclient: timeout waiting reply for eval id=7: %w", replclient.ErrOpTimeout), nil) {
		t.Error("nil controller must never be retryable")
	}
	if SameLinkRetry(context.Canceled, f) {
		t.Error("an unrelated error must never trigger the resend")
	}
}

// usbDownloadBannerFixture is the 2026-11-22 board2 incident's drain
// window, verbatim (the console capture taken while the board sat in
// the ROM bootloader behind foreign firmware: the download-mode banner
// — five signature lines, CRLF ends exactly as the CDC delivered
// them). The classifier must find its signature inside these exact
// bytes.
var usbDownloadBannerFixture = []byte(
	"ESP-ROM:esp32s3-20210327\r\n" +
		"Build:Mar 27 2021\r\n" +
		"rst:0x15 (USB_UART_CHIP_RESET),boot:0x0 (DOWNLOAD(USB/UART0))\r\n" +
		"Saved PC:0x40041a76\r\n" +
		"waiting for download\r\n")

// usbHealthyBootFixture is the same incident's healthy-boot shape for
// the negative control (the as-found capture's boot lines: SPI fast
// flash boot + IDF 2nd-stage bootloader) — it must NOT classify.
var usbHealthyBootFixture = []byte(
	"ESP-ROM:esp32s3-20210327\r\n" +
		"Build:Mar 27 2021\r\n" +
		"rst:0xc (RTC_SW_CPU_RST),boot:0x8 (SPI_FAST_FLASH_BOOT)\r\n" +
		"Saved PC:0x40381fb5\r\n" +
		"I (24) boot: ESP-IDF v5.5.5 2nd stage bootloader\r\n" +
		"I (378) boot: Loaded app from partition at offset 0x10000\r\n")

// TestUSBDownloadModeBannerFailsFastOnce: a board stuck in the
// ROM bootloader (the 2026-11-22 board2 incident — foreign firmware;
// the app never runs) presents to the no-reset dial as an OPEN port
// whose hello never answers, so ConnectUSB's one-shot reset fallback
// fires — and the reset open's drain window carries the ROM
// download-mode banner. The refusal is PERMANENT: ErrUSBDownloadMode
// with the runbook coach in the text, after exactly ONE reset dial
// (zero redial — retrying is pure harm: every reset open reboots the
// board again), without ever saying hello on the diagnosing open, and
// the caller's BootCapture stash still saw every drained byte.
func TestUSBDownloadModeBannerFailsFastOnce(t *testing.T) {
	virt := &virtualClock{}
	var mu sync.Mutex
	noResetDials, resets := 0, 0
	var stashed [][]byte
	unresponsive := newFakeCtl()
	unresponsive.helloErr = fmt.Errorf("replclient: timeout waiting reply for hello id=1: %w", replclient.ErrOpTimeout)
	dl := newFakeCtl()
	var sup *Supervisor
	sup = NewSupervisor(BoardRef{MAC6: "d75884", USBPath: "/dev/serial/by-id/usb-FAKE-if00"}, SupOpts{
		DialUSB: func() (Controller, error) {
			// the no-reset open lands (the port exists), but the app
			// never runs — hello goes unanswered
			mu.Lock()
			noResetDials++
			mu.Unlock()
			return unresponsive, nil
		},
		DialUSBReset: func() (Controller, error) {
			mu.Lock()
			resets++
			mu.Unlock()
			// the reset open's drain window delivering the incident's
			// banner bytes — the same tap the production reset dialer
			// fires from drainPort (nil-guarded there, nil-guarded
			// here)
			if tap := sup.Opts().BootCapture; tap != nil {
				tap(usbDownloadBannerFixture)
			}
			return dl, nil // port open, drained; the board can only download
		},
		BootCapture: func(raw []byte) {
			mu.Lock()
			stashed = append(stashed, raw)
			mu.Unlock()
		},
		Wait: virt.sleep,
	})
	_, rebooted, err := sup.ConnectUSB(context.Background())
	if !errors.Is(err, ErrUSBDownloadMode) {
		t.Fatalf("err = %v, want ErrUSBDownloadMode in the chain", err)
	}
	if rebooted {
		t.Fatalf("rebooted = true, want false on a refusal (the controller never came up)")
	}
	if !strings.Contains(err.Error(), "see the USB download-mode runbook in the project KB") {
		t.Errorf("err = %v\nwant the runbook coach in the text (public wording, no private paths)", err)
	}
	mu.Lock()
	n, noResetN, stashN := resets, noResetDials, len(stashed)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("reset dials = %d, want exactly 1 (permanent refusal, zero redial — every reset open reboots the board again)", n)
	}
	if noResetN != 1 {
		t.Errorf("no-reset dials = %d, want 1 (the unresponsive probe that triggered the fallback)", noResetN)
	}
	if stashN != 1 {
		t.Errorf("caller BootCapture stash saw %d windows, want 1 (classification rides IN FRONT of the caller's tap, never replaces it)", stashN)
	}
	if virt.elapsed() != 0 {
		t.Errorf("download-mode refusal burned %v of retry wait, want zero", virt.elapsed())
	}
	if dl.hasOp("hello") {
		t.Error("ConnectUSB said hello against a download-mode board — the refusal must land before the post-reset hello")
	}
	dl.mu.Lock()
	closed := dl.closed
	dl.mu.Unlock()
	if !closed {
		t.Error("the diagnosing open's controller was left unclosed")
	}
}

// TestUSBDownloadModeHealthyBootNotClassified (the negative control):
// a drain tap carrying a HEALTHY boot banner (SPI fast flash boot +
// IDF lines — the as-found capture's shape) dials through and hellos
// normally: the classifier is narrow enough that boot noise cannot
// fast-fail a booting board. With the no-reset default the healthy
// banner is only reachable through the explicit reset dial — here the
// no-reset open lands on a live board whose hello answers controller,
// so no fallback ever fires and the banner tap (fired by the injected
// no-reset seam, as a reset dialer would) classifies nothing.
func TestUSBDownloadModeHealthyBootNotClassified(t *testing.T) {
	ctl := newFakeCtl()
	var sup *Supervisor
	sup = NewSupervisor(BoardRef{MAC6: "d75884", USBPath: "/dev/serial/by-id/usb-FAKE-if00"}, SupOpts{
		DialUSB: func() (Controller, error) {
			// the drain window delivering a healthy boot banner —
			// nil-guarded like drainPort fires the production tap
			if tap := sup.Opts().BootCapture; tap != nil {
				tap(usbHealthyBootFixture)
			}
			return ctl, nil
		},
		DialUSBReset: func() (Controller, error) {
			t.Fatal("DialUSBReset must not fire — the healthy board's no-reset hello answered")
			return nil, nil
		},
	})
	got, rebooted, err := sup.ConnectUSB(context.Background())
	if err != nil {
		t.Fatalf("ConnectUSB over a healthy boot banner: %v", err)
	}
	if rebooted {
		t.Fatalf("rebooted = true, want false — a healthy no-reset open never reboots")
	}
	if got != Controller(ctl) {
		t.Fatal("ConnectUSB did not return the dialed controller")
	}
}

// ---------------------------------------------------------------------------
// The no-reset USB default: the arbitration
// wait shared with TCP, the one-shot reset fallback for an
// unresponsive board, and the NoResetFallback kill-switch.
// ---------------------------------------------------------------------------

// TestConnectUSBNoResetFastPath: the default USB connect opens the CDC
// port WITHOUT resetting the board — the healthy board's hello answers
// controller at once, the reply is (ctl, false, nil), and the explicit
// reset dialer is never touched. A healthy board must never reboot.
func TestConnectUSBNoResetFastPath(t *testing.T) {
	ctl := newFakeCtl()
	resets := 0
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP: func() (Controller, error) { return newFakeCtl(), nil },
		DialUSB: func() (Controller, error) { return ctl, nil },
		DialUSBReset: func() (Controller, error) {
			resets++
			return newFakeCtl(), nil
		},
		RetryWait: 0,
	})
	defer s.Close()

	got, rebooted, err := s.ConnectUSB(context.Background())
	if err != nil || got == nil {
		t.Fatalf("ConnectUSB = (%v, %v, %v), want a healthy controller", got, rebooted, err)
	}
	if rebooted {
		t.Fatalf("rebooted = true, want false — the no-reset open keeps the board's live session")
	}
	if got != Controller(ctl) {
		t.Fatal("ConnectUSB did not return the no-reset dialed controller")
	}
	if resets != 0 {
		t.Fatalf("DialUSBReset fired %d time(s), want 0 — a healthy board must never be reset", resets)
	}
	if got := s.Transport(); got != "usb" {
		t.Fatalf("Transport() = %q, want usb (the controller was adopted)", got)
	}
	ctl.mu.Lock()
	closed := ctl.closed
	ctl.mu.Unlock()
	if closed {
		t.Fatal("the live no-reset controller was closed")
	}
}

// TestConnectUSBArbitrationWait: the USB connect shares the TCP
// connect's arbitration wait — an old controller slot (a lingering TCP
// keepalive) forces the first hellos to observer, and the SAME
// connection re-hellos through the window until the slot frees. The
// healthy settle is (ctl, false, nil) with zero reset dials: a busy
// arbitration table is never a reboot reason.
func TestConnectUSBArbitrationWait(t *testing.T) {
	ctl := newFakeCtl()
	ctl.helloSeq = []string{"observer", "observer", "controller"}
	virt := &virtualClock{}
	resets := 0
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP: func() (Controller, error) { return newFakeCtl(), nil },
		DialUSB: func() (Controller, error) { return ctl, nil },
		DialUSBReset: func() (Controller, error) {
			resets++
			return newFakeCtl(), nil
		},
		RetryWait: 10 * time.Millisecond,
		Wait:      virt.sleep,
	})
	defer s.Close()

	got, rebooted, err := s.ConnectUSB(context.Background())
	if err != nil || got == nil {
		t.Fatalf("ConnectUSB = (%v, %v, %v), want the controller once the slot freed", got, rebooted, err)
	}
	if rebooted {
		t.Fatalf("rebooted = true, want false — arbitration waiting never reboots")
	}
	if got != Controller(ctl) {
		t.Fatal("the arbitration must ride the SAME connection (re-hello), not a fresh dial")
	}
	if resets != 0 {
		t.Fatalf("DialUSBReset fired %d time(s), want 0 — the slot was busy, the board healthy", resets)
	}
	ctl.mu.Lock()
	hellos := 0
	for _, r := range ctl.ops {
		if r.op == "hello" {
			hellos++
		}
	}
	ctl.mu.Unlock()
	if hellos != 3 {
		t.Fatalf("hello attempts = %d, want 3 (observer, observer, controller)", hellos)
	}
	if e := virt.elapsed(); e < 20*time.Millisecond {
		t.Fatalf("virtual wait = %v, want ≥ 2×RetryWait (the window was actually ridden)", e)
	}
}

// TestConnectUSBSlotHeldNoFallback: a slot held past the FULL
// ArbitrationWait answers ErrControllerSlotHeld — and the one-shot
// reset fallback must NOT fire: the board answered every hello
// (observer, not unresponsive), so a wedge verdict is a routing fact,
// not a board death. The reboot trade-off stays the caller's call.
func TestConnectUSBSlotHeldNoFallback(t *testing.T) {
	ctl := newFakeCtl()
	virt := &virtualClock{}
	ctl.virt = virt
	ctl.releaseAfter = time.Duration(1<<62 - 1) // never releases
	resets := 0
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP: func() (Controller, error) { return newFakeCtl(), nil },
		DialUSB: func() (Controller, error) { return ctl, nil },
		DialUSBReset: func() (Controller, error) {
			resets++
			return newFakeCtl(), nil
		},
		ArbitrationWait: 60 * time.Millisecond,
		RetryWait:       10 * time.Millisecond,
		Wait:            virt.sleep,
	})
	defer s.Close()

	_, rebooted, err := s.ConnectUSB(context.Background())
	if !errors.Is(err, ErrControllerSlotHeld) {
		t.Fatalf("err = %v, want ErrControllerSlotHeld in the chain", err)
	}
	if rebooted {
		t.Fatalf("rebooted = true, want false — the refusal is not a reboot")
	}
	if resets != 0 {
		t.Fatalf("DialUSBReset fired %d time(s), want 0 — a held slot never triggers the reset fallback", resets)
	}
	if e := virt.elapsed(); e < 60*time.Millisecond {
		t.Fatalf("wedge reported after only %v — the full arbitration window must be waited out first", e)
	}
	ctl.mu.Lock()
	closed := ctl.closed
	ctl.mu.Unlock()
	if !closed {
		t.Fatal("the arbitration connection was left open")
	}
}

// TestConnectUSBOpenErrorNoFallback: a dial that cannot even OPEN the
// port (device gone, EBUSY, ENOENT) fails honestly after the bounded
// dial attempts — the one-shot reset fallback never fires: resetting a
// board whose port the host cannot open is pure harm (the 2026-11-22
// incident's ~19-round shape), and the caller's dial error must reach
// them unmasked.
func TestConnectUSBOpenErrorNoFallback(t *testing.T) {
	virt := &virtualClock{}
	var mu sync.Mutex
	dials := 0
	resets := 0
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP: func() (Controller, error) { return newFakeCtl(), nil },
		DialUSB: func() (Controller, error) {
			mu.Lock()
			dials++
			mu.Unlock()
			return nil, fmt.Errorf("open /dev/serial/by-id/fake: device or resource busy")
		},
		DialUSBReset: func() (Controller, error) {
			resets++
			return newFakeCtl(), nil
		},
		RetryWait: 10 * time.Millisecond,
		Wait:      virt.sleep,
	})
	defer s.Close()

	_, rebooted, err := s.ConnectUSB(context.Background())
	if err == nil {
		t.Fatal("ConnectUSB succeeded against an unopenable port")
	}
	if rebooted {
		t.Fatalf("rebooted = true, want false — no controller ever came up")
	}
	if !strings.Contains(err.Error(), "device or resource busy") {
		t.Errorf("err = %v, want the dial error carried verbatim", err)
	}
	mu.Lock()
	n := dials
	mu.Unlock()
	if n != dialAttempts {
		t.Fatalf("dial attempts = %d, want the bound %d", n, dialAttempts)
	}
	if resets != 0 {
		t.Fatalf("DialUSBReset fired %d time(s), want 0 — an open failure must never trigger a reset", resets)
	}
}

// tcpGhostSlotCtl is the USB-side fake for the own-slot deadlock repro:
// the board-side controller slot is held by the OLD TCP link, so the
// USB connection's Hello answers observer for as long as that link is
// still open and controller once it has closed (the TCP FIN releases the
// slot board-side in <1ms — the real board's measured behavior).
type tcpGhostSlotCtl struct {
	*fakeCtl
	oldTCP *fakeCtl
}

func (g *tcpGhostSlotCtl) Hello(observer bool, name string) (*replclient.HelloInfo, error) {
	info, err := g.fakeCtl.Hello(observer, name)
	if err != nil {
		return nil, err
	}
	g.oldTCP.mu.Lock()
	held := !g.oldTCP.closed
	g.oldTCP.mu.Unlock()
	if held {
		info.Role = "observer"
	}
	return info, nil
}

// TestConnectUSBReleasesOwnTCPBeforeArbitration: a warm TCP controller
// (the supervisor's own s.ctl) holds the board-side controller slot until its
// FIN lands. ConnectUSB used to arbitrate with that link still open —
// waiting on ITSELF through the whole ArbitrationWait and failing
// ErrControllerSlotHeld (the self-deadlock). The release (close = FIN,
// slot freed board-side <1ms) must run AFTER the USB dial succeeds and
// BEFORE takeController, so the FIRST USB hello answers controller —
// and a failed dial keeps the warm TCP untouched (the ordering's other
// half is TestConnectUSBDialFailureKeepsWarmTCP).
func TestConnectUSBReleasesOwnTCPBeforeArbitration(t *testing.T) {
	oldTCP := newFakeCtl()
	usb := &tcpGhostSlotCtl{fakeCtl: newFakeCtl(), oldTCP: oldTCP}
	virt := &virtualClock{}
	var dialed, oldTCPClosedAtDial bool
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP: func() (Controller, error) { return oldTCP, nil },
		DialUSB: func() (Controller, error) {
			oldTCP.mu.Lock()
			oldTCPClosedAtDial = oldTCP.closed
			oldTCP.mu.Unlock()
			dialed = true
			return usb, nil
		},
		ArbitrationWait: 40 * time.Millisecond, // the window rides virtually — RED runs instantly
		RetryWait:       0,
		Wait:            virt.sleep,
	})
	defer s.Close()

	// the warm TCP controller: s.ctl is occupied, the board-side
	// controller slot with it
	if _, err := s.Connect(context.Background()); err != nil {
		t.Fatalf("warm Connect: %v", err)
	}

	got, rebooted, err := s.ConnectUSB(context.Background())
	if err != nil {
		t.Fatalf("ConnectUSB: %v — the old TCP slot was never released, so the USB route arbitrated against itself", err)
	}
	if !dialed {
		t.Fatal("DialUSB never fired")
	}
	if oldTCPClosedAtDial {
		t.Fatal("old TCP closed BEFORE the USB dial — the release belongs between a successful dial and the arbitration")
	}
	if rebooted {
		t.Fatalf("rebooted = true, want false — the released slot needs no reboot")
	}
	if got != Controller(usb) {
		t.Fatal("ConnectUSB did not return the USB controller")
	}
	usb.mu.Lock()
	hellos := usb.helloN
	usb.mu.Unlock()
	if hellos != 1 {
		t.Fatalf("USB hello attempts = %d, want 1 — the FIN-released slot must be granted on the FIRST hello, no window ridden", hellos)
	}
	oldTCP.mu.Lock()
	closed := oldTCP.closed
	oldTCP.mu.Unlock()
	if !closed {
		t.Fatal("the old TCP controller was left open after the USB swap")
	}
	if e := virt.elapsed(); e != 0 {
		t.Fatalf("virtual arbitration wait = %v, want 0 — releasing the own slot first means the arbitration must not wait", e)
	}
	if got := s.Transport(); got != "usb" {
		t.Fatalf("Transport() = %q, want usb (the USB controller was adopted)", got)
	}
}

// TestConnectUSBYieldsOwnUSBLinkBeforeDial: a warm USB link holds the
// tty's TIOCEXCL exclusive lock — the new CDC open ConnectUSB dials
// would fail EBUSY against our own lock. The warm USB link must be
// yielded (the observer-role hello) and closed BEFORE the dial fires,
// not only after the arbitration as the displaced-link path does.
func TestConnectUSBYieldsOwnUSBLinkBeforeDial(t *testing.T) {
	oldUSB := newFakeCtl()
	fresh := newFakeCtl()
	virt := &virtualClock{}
	var dialed, closedAtDial, yieldedAtDial bool
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP: func() (Controller, error) { return newFakeCtl(), nil },
		DialUSB: func() (Controller, error) {
			oldUSB.mu.Lock()
			closedAtDial = oldUSB.closed
			for _, r := range oldUSB.ops {
				if r.op == "hello" && r.args["observer"] == true {
					yieldedAtDial = true
				}
			}
			oldUSB.mu.Unlock()
			dialed = true
			return fresh, nil
		},
		ArbitrationWait: 40 * time.Millisecond,
		RetryWait:       0,
		Wait:            virt.sleep,
	})
	defer s.Close()
	s.AdoptUSBController(oldUSB) // the warm USB link whose TIOCEXCL we own

	got, rebooted, err := s.ConnectUSB(context.Background())
	if err != nil {
		t.Fatalf("ConnectUSB: %v", err)
	}
	if !dialed {
		t.Fatal("DialUSB never fired")
	}
	if !closedAtDial {
		t.Fatal("the warm USB link was still open at dial time — its own TIOCEXCL would make the new CDC open fail EBUSY")
	}
	if !yieldedAtDial {
		t.Fatal("the warm USB link was closed without the yield hello (the board slot wedges on a bare CDC close)")
	}
	if rebooted {
		t.Fatalf("rebooted = true, want false")
	}
	if got != Controller(fresh) {
		t.Fatal("ConnectUSB did not return the fresh USB controller")
	}
	oldUSB.mu.Lock()
	closed := oldUSB.closed
	oldUSB.mu.Unlock()
	if !closed {
		t.Fatal("the old USB controller was left open")
	}
	if got := s.Transport(); got != "usb" {
		t.Fatalf("Transport() = %q, want usb", got)
	}
}

// TestConnectUSBDialFailureKeepsWarmTCP: the ordering's other half —
// the warm TCP release runs only AFTER the USB dial succeeds, so a dial
// that cannot open the port (device gone, EBUSY, ctx cancelled) leaves
// the warm TCP controller exactly as it was: live, warm, still the
// board's controller.
func TestConnectUSBDialFailureKeepsWarmTCP(t *testing.T) {
	oldTCP := newFakeCtl()
	virt := &virtualClock{}
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP: func() (Controller, error) { return oldTCP, nil },
		DialUSB: func() (Controller, error) {
			return nil, fmt.Errorf("open /dev/serial/by-id/fake: device or resource busy")
		},
		ArbitrationWait: 40 * time.Millisecond,
		RetryWait:       10 * time.Millisecond,
		Wait:            virt.sleep,
	})
	defer s.Close()
	if _, err := s.Connect(context.Background()); err != nil {
		t.Fatalf("warm Connect: %v", err)
	}

	_, _, err := s.ConnectUSB(context.Background())
	if err == nil || !strings.Contains(err.Error(), "device or resource busy") {
		t.Fatalf("err = %v, want the dial error carried verbatim", err)
	}
	oldTCP.mu.Lock()
	closed := oldTCP.closed
	oldTCP.mu.Unlock()
	if closed {
		t.Fatal("the warm TCP controller was closed by a FAILED USB dial — the release belongs after a successful dial only")
	}
	if got := s.Client(); got != Controller(oldTCP) {
		t.Fatal("the warm TCP controller is no longer the live controller after a failed USB dial")
	}
	if got := s.Transport(); got != "tcp" {
		t.Fatalf("Transport() = %q, want tcp — a failed USB dial must not reroute the board", got)
	}
}

// TestConnectUSBUnresponsiveResetFallback: the no-reset open
// lands but the board never answers hello (timeout / dead link) — the
// ONE-SHOT reset fallback fires: exactly one explicit reset dial, the
// rebooted board hellos controller, and the reply is (rctl, true, nil)
// with the honest rebooted disclosure. The unresponsive link is
// closed.
func TestConnectUSBUnresponsiveResetFallback(t *testing.T) {
	noReset := newFakeCtl()
	noReset.helloErr = fmt.Errorf("replclient: timeout waiting reply for hello id=1: %w", replclient.ErrOpTimeout)
	reset := newFakeCtl()
	resets := 0
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP: func() (Controller, error) { return newFakeCtl(), nil },
		DialUSB: func() (Controller, error) { return noReset, nil },
		DialUSBReset: func() (Controller, error) {
			resets++
			return reset, nil
		},
		RetryWait: 0,
	})
	defer s.Close()

	got, rebooted, err := s.ConnectUSB(context.Background())
	if err != nil || got == nil {
		t.Fatalf("ConnectUSB = (%v, %v, %v), want the reset fallback's controller", got, rebooted, err)
	}
	if !rebooted {
		t.Fatalf("rebooted = false, want true — the fallback performed an explicit reset")
	}
	if got != Controller(reset) {
		t.Fatal("ConnectUSB did not return the post-reset controller")
	}
	if resets != 1 {
		t.Fatalf("DialUSBReset fired %d time(s), want EXACTLY 1 — the fallback is one-shot, never a retry loop", resets)
	}
	noReset.mu.Lock()
	closed := noReset.closed
	noReset.mu.Unlock()
	if !closed {
		t.Fatal("the unresponsive no-reset link was left open")
	}
	if !reset.hasOp("hello") {
		t.Fatal("the post-reset controller was never helloed (takeController must run after the reset)")
	}
	if got := s.Transport(); got != "usb" {
		t.Fatalf("Transport() = %q, want usb", got)
	}
}

// TestConnectUSBResetFallbackDownloadMode (the fallback + download mode): the unresponsive
// board's one-shot reset fallback opens WITH reset and the drain
// window carries the ROM download-mode banner — the refusal is
// ErrUSBDownloadMode (permanent, zero redial) with exactly ONE reset
// dial in total.
func TestConnectUSBResetFallbackDownloadMode(t *testing.T) {
	noReset := newFakeCtl()
	noReset.helloErr = fmt.Errorf("%w: link died mid-hello", replclient.ErrDead)
	dl := newFakeCtl()
	resets := 0
	var mu sync.Mutex
	var sup *Supervisor
	sup = NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP: func() (Controller, error) { return newFakeCtl(), nil },
		DialUSB: func() (Controller, error) { return noReset, nil },
		DialUSBReset: func() (Controller, error) {
			mu.Lock()
			resets++
			mu.Unlock()
			if tap := sup.Opts().BootCapture; tap != nil {
				tap(usbDownloadBannerFixture)
			}
			return dl, nil
		},
		Wait: func(d time.Duration) error { return nil },
	})
	defer sup.Close()

	_, rebooted, err := sup.ConnectUSB(context.Background())
	if !errors.Is(err, ErrUSBDownloadMode) {
		t.Fatalf("err = %v, want ErrUSBDownloadMode in the chain", err)
	}
	if rebooted {
		t.Fatalf("rebooted = true, want false on a refusal")
	}
	mu.Lock()
	n := resets
	mu.Unlock()
	if n != 1 {
		t.Fatalf("reset dials = %d, want exactly 1 (total reboots: 1 — the refusal is permanent)", n)
	}
	if dl.hasOp("hello") {
		t.Error("hello was attempted against the download-mode board — the refusal must land first")
	}
}

// TestConnectUSBNoResetFallbackDisabled: NoResetFallback: true keeps
// the strict no-reset discipline — an unresponsive hello surfaces the
// honest error and the reset dialer is never touched.
func TestConnectUSBNoResetFallbackDisabled(t *testing.T) {
	noReset := newFakeCtl()
	noReset.helloErr = fmt.Errorf("replclient: timeout waiting reply for hello id=1: %w", replclient.ErrOpTimeout)
	resets := 0
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP:         func() (Controller, error) { return newFakeCtl(), nil },
		DialUSB:         func() (Controller, error) { return noReset, nil },
		DialUSBReset:    func() (Controller, error) { resets++; return newFakeCtl(), nil },
		NoResetFallback: true,
		RetryWait:       0,
	})
	defer s.Close()

	_, rebooted, err := s.ConnectUSB(context.Background())
	if err == nil {
		t.Fatal("ConnectUSB succeeded against an unresponsive board with the fallback disabled")
	}
	if rebooted {
		t.Fatalf("rebooted = true, want false — the fallback is disabled")
	}
	if !strings.Contains(err.Error(), "usb hello") {
		t.Errorf("err = %v, want the usb hello wrap in the chain", err)
	}
	if !strings.Contains(err.Error(), "op reply timeout") {
		t.Errorf("err = %v, want the unresponsive cause carried", err)
	}
	if resets != 0 {
		t.Fatalf("DialUSBReset fired %d time(s), want 0 — NoResetFallback forbids the reset", resets)
	}
	noReset.mu.Lock()
	closed := noReset.closed
	noReset.mu.Unlock()
	if !closed {
		t.Fatal("the unresponsive link was left open")
	}
}

// TestConnectUSBNoResetNeverFallsBack: the supervision/redial seam.
// ConnectUSBNoReset carries ConnectUSB's semantics minus the one-shot
// reset fallback: against a board whose no-reset open lands but whose
// hello never answers, the honest unresponsive error surfaces and the
// reset dialer is never touched — busy is not dead (the conn task may
// merely be queued behind a legal long eval), so a background redial
// must never be the one to reboot the board. The companion half then
// proves the op path is unchanged on the SAME supervisor: ConnectUSB
// still fires the one-shot fallback (the behavior
// TestConnectUSBUnresponsiveResetFallback pins in full above).
func TestConnectUSBNoResetNeverFallsBack(t *testing.T) {
	noReset := newFakeCtl()
	noReset.helloErr = fmt.Errorf("replclient: timeout waiting reply for hello id=1: %w", replclient.ErrOpTimeout)
	resets := 0
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP:      func() (Controller, error) { return newFakeCtl(), nil },
		DialUSB:      func() (Controller, error) { return noReset, nil },
		DialUSBReset: func() (Controller, error) { resets++; return newFakeCtl(), nil },
		RetryWait:    0,
	})
	defer s.Close()

	ctl, err := s.ConnectUSBNoReset(context.Background())
	if err == nil {
		t.Fatal("ConnectUSBNoReset succeeded against an unresponsive board")
	}
	if ctl != nil {
		t.Fatalf("ctl = %v, want nil on the refusal", ctl)
	}
	if !strings.Contains(err.Error(), "usb hello") {
		t.Errorf("err = %v, want the usb hello wrap in the chain", err)
	}
	if !strings.Contains(err.Error(), "op reply timeout") {
		t.Errorf("err = %v, want the unresponsive cause carried", err)
	}
	if resets != 0 {
		t.Fatalf("DialUSBReset fired %d time(s), want 0 — busy is not dead; the no-reset seam never reboots", resets)
	}
	noReset.mu.Lock()
	closed := noReset.closed
	noReset.mu.Unlock()
	if !closed {
		t.Fatal("the unresponsive link was left open")
	}

	// Companion: the op path is unchanged — the same supervisor still
	// takes the one-shot reset fallback, exactly once.
	_, rebooted, rerr := s.ConnectUSB(context.Background())
	if rerr != nil || !rebooted {
		t.Fatalf("ConnectUSB = (_, %v, %v), want the one-shot fallback still firing on the op path", rebooted, rerr)
	}
	if resets != 1 {
		t.Fatalf("DialUSBReset fired %d time(s) total, want exactly 1 — only the op path resets", resets)
	}
}

// TestConnectUSBNoResetDialerNilNoFallback: a supervisor with no
// reset dialer at all (the USB-less unit-test shape — NewSupervisor
// leaves DialUSBReset nil when the ref has no USBPath and the caller
// injected none) never degrades: the unresponsive error surfaces
// verbatim instead of an unrelated no-endpoint refusal masking it.
func TestConnectUSBNoResetDialerNilNoFallback(t *testing.T) {
	noReset := newFakeCtl()
	noReset.helloErr = fmt.Errorf("replclient: timeout waiting reply for hello id=1: %w", replclient.ErrOpTimeout)
	s := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{
		DialTCP:   func() (Controller, error) { return newFakeCtl(), nil },
		DialUSB:   func() (Controller, error) { return noReset, nil },
		RetryWait: 0,
	})
	defer s.Close()

	_, rebooted, err := s.ConnectUSB(context.Background())
	if err == nil {
		t.Fatal("ConnectUSB succeeded against an unresponsive board with no reset dialer")
	}
	if rebooted {
		t.Fatalf("rebooted = true, want false")
	}
	if !strings.Contains(err.Error(), "usb hello") || !strings.Contains(err.Error(), "op reply timeout") {
		t.Errorf("err = %v, want the hello error carried unmasked (no ErrNoDialEndpoint overlay)", err)
	}
	if errors.Is(err, ErrNoDialEndpoint) {
		t.Errorf("err = %v — the missing reset dialer must not mask the hello failure", err)
	}
}

// TestNewSupervisorUSBResetDefaultWiring: the default seam wiring —
// a ref with a USBPath gets BOTH defaults (the no-reset DialUSB and
// the explicit-reset DialUSBReset); a ref with no USBPath gets NO
// reset default (DialUSBReset stays nil so a missing reset dialer can
// never mask the original hello error with ErrNoDialEndpoint).
func TestNewSupervisorUSBResetDefaultWiring(t *testing.T) {
	withUSB := NewSupervisor(BoardRef{MAC6: "d75884", USBPath: "/dev/serial/by-id/fake"}, SupOpts{})
	if withUSB.Opts().DialUSB == nil {
		t.Error("default DialUSB not wired for a USB-capable ref")
	}
	if withUSB.Opts().DialUSBReset == nil {
		t.Error("default DialUSBReset not wired for a USB-capable ref — the fallback dialer is missing")
	}
	noUSB := NewSupervisor(BoardRef{MAC6: "d75884", Host: "x", Port: 1}, SupOpts{})
	if noUSB.Opts().DialUSBReset != nil {
		t.Error("DialUSBReset must stay nil for a ref with no USBPath (no endpoint to reset-dial)")
	}
}
