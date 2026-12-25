package replclient

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.bug.st/serial"
)

// TestMac6FromByID: table-driven by-id string → mac6 extraction. The
// identity is the last three octets of the colon-separated MAC segment,
// lower-cased; non-MAC by-id names and direct tty paths yield no mac6.
func TestMac6FromByID(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{
			// a bench-style Espressif by-id path, full /dev prefix
			in:   "/dev/serial/by-id/usb-Espressif_USB_JTAG_serial_debug_unit_3C:0F:02:11:22:33-if00",
			want: "112233", ok: true,
		},
		{
			in:   "usb-Espressif_USB_JTAG_serial_debug_unit_3C:0F:02:11:22:33-if00",
			want: "112233", ok: true,
		},
		{
			// lowercase MAC letters must normalize up
			in:   "usb-Espressif_USB_JTAG_serial_debug_unit_3c:0f:02:11:22:33-if00",
			want: "112233", ok: true,
		},
		{
			// another Espressif MAC: mac6 is the last three octets
			in:   "usb-Espressif_USB_JTAG_serial_debug_unit_3C:0F:02:AA:BB:CC-if00",
			want: "aabbcc", ok: true,
		},
		{
			// a non-MAC by-id name (FTDI-style): no colon group
			in: "usb-FTDI_FT232R_USB_UART_A50285BI-if00-port0", want: "", ok: false,
		},
		{
			// five octets is not a MAC
			in: "usb-X_3C:0F:02:D7:58-if00", want: "", ok: false,
		},
		{
			// non-hex octets are not a MAC
			in: "usb-X_3C:0F:02:D7:58:ZZ-if00", want: "", ok: false,
		},
		{
			// direct tty path carries no identity
			in: "/dev/ttyACM0", want: "", ok: false,
		},
	} {
		got, ok := mac6FromByID(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("mac6FromByID(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// TestResolveUSBDevice: the by-id symlink leg lives in
// serial_unix_test.go (//go:build !windows — udev by-id names carry
// MAC colons, invalid in NTFS filenames, and by-id symlink trees are
// unix device-manager semantics; first CI matrix run 42158718976).
// The portable legs (direct path, unknown name) are here and run on
// every platform: a direct existing path is returned as-is and an
// unknown name errors naming both tried candidates.
func TestResolveUSBDeviceDirectAndUnknown(t *testing.T) {
	ttyPath := filepath.Join(t.TempDir(), "ttyACM0")
	if err := os.WriteFile(ttyPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	wantTty := canonical(t, ttyPath)
	path, _, err := resolveUSBDevice(wantTty)
	if err != nil || path != wantTty {
		t.Fatalf("direct path: (%q, %v), want (%q, nil)", path, err, wantTty)
	}
	_, _, err = resolveUSBDevice("usb-No_Such_Device-if00")
	if err == nil {
		t.Fatal("unknown device resolved without error")
	}
	// The fallback candidate is printed the way the product builds it —
	// filepath.Join(byIDDir, base) — which on windows Cleans the
	// separators ("\\dev\\serial\\by-id\\…"); asserting the joined form
	// (not a literal unix spelling) keeps the check portable and pinned
	// to the construction under test (a CI matrix finding).
	for _, want := range []string{"usb-No_Such_Device-if00", filepath.Join(byIDDir, "usb-No_Such_Device-if00")} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention candidate %q", err, want)
		}
	}
}

// canonical resolves symlinks in p the way the product does — the
// expected-value twin of resolveUSBDevice's EvalSymlinks (darwin's
// /var→/private/var temp roots are the case that matters; on windows
// and plain linux dirs it is the identity).
func canonical(t *testing.T, p string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// TestResolveUSBDeviceCOMNameNoByIDFallback: a Windows COM port
// name is a DIRECT device name — the udev by-id fallback must not be
// bolted onto it. The 2026-11-22 Windows incident rendered
// `usb device "COM4" not found (tried COM4, \dev\serial\by-id\COM4)`
// nine times while the board re-enumerated: a POSIX by-id prefix glued
// to a COM name is noise on every host that has COM ports. The
// not-found error names the COM name alone; by-id-style names keep the
// two-candidate fallback untouched.
func TestResolveUSBDeviceCOMNameNoByIDFallback(t *testing.T) {
	_, _, err := resolveUSBDevice("COM4")
	if err == nil {
		t.Fatal("COM4 resolved without error on a host with no such port")
	}
	if strings.Contains(err.Error(), "by-id") {
		t.Errorf("error %q bolts the by-id prefix onto a COM name", err)
	}
	if !strings.Contains(err.Error(), `"COM4" not found (tried COM4)`) {
		t.Errorf("error %q, want the bare COM candidate list", err)
	}
	// lower-case com names are COM ports too (windows names are
	// case-insensitive)
	if _, _, err := resolveUSBDevice("com4"); err == nil || strings.Contains(err.Error(), "by-id") {
		t.Errorf("com4: %v, want the same COM-shape refusal", err)
	}
	// by-id-style names keep the two-candidate fallback
	_, _, err = resolveUSBDevice("usb-No_Such_Device-if00")
	if err == nil || !strings.Contains(err.Error(), filepath.Join(byIDDir, "usb-No_Such_Device-if00")) {
		t.Errorf("by-id fallback changed shape: %v", err)
	}
}

// TestDialOptsDrainWindow: zero Drain → the 4.5s CDC default; explicit
// Drain honored; NoDrain suppresses.
func TestDialOptsDrainWindow(t *testing.T) {
	for _, tc := range []struct {
		opts DialOpts
		want time.Duration
		ok   bool
	}{
		{DialOpts{}, usbDrainDefault, true},
		{DialOpts{Drain: time.Second}, time.Second, true},
		{DialOpts{NoDrain: true}, 0, false},
		{DialOpts{Drain: time.Second, NoDrain: true}, 0, false},
	} {
		got, ok := tc.opts.drainWindow()
		if got != tc.want || ok != tc.ok {
			t.Errorf("(%v).drainWindow() = (%v, %v), want (%v, %v)", tc.opts, got, ok, tc.want, tc.ok)
		}
	}
	// The default must outlast the fw's startup: uptime-zero ≈ pulse
	// +0.8s and the REPL frame layer comes up at uptime ≈3.11s, so the
	// first hello lands at uptime ≈(window+1−3.11)s — the window needs
	// ≥4.2s for margin (see usbDrainDefault's calibration comment).
	if usbDrainDefault < 4200*time.Millisecond {
		t.Errorf("usbDrainDefault = %v, want ≥4.2s (past fw repl-up)", usbDrainDefault)
	}
}

// ---------------------------------------------------------------------------
// USB dial behavior. These run against a scripted fake serial.Port —
// no hardware, no pty: the package's open/HUPCL seams are swapped, the
// modem-line calls are recorded, and a scripted responder answers each
// written request frame through this package's own frame/codec layers
// (a miniature board).

// fakeSerialPort is the scripted serial.Port: it records modem-line,
// timeout and purge calls; Read serves an injectable buffer with the
// port library's timeout convention ((0, nil) on a timed-out poll,
// blocking on NoTimeout); Write records frames verbatim and hands each
// one to an optional responder whose reply lands in the read buffer.
type fakeSerialPort struct {
	mu   sync.Mutex
	wake chan struct{} // closed and replaced to wake blocked readers

	dtr         []bool
	rts         []bool
	readTimeout []time.Duration
	timeout     time.Duration
	written     [][]byte
	resets      int // ResetInputBuffer calls
	reads       int // Read calls that returned bytes
	inbuf       []byte
	readErr     error
	writeErr    error
	responder   func(op string, id int64, args map[string]any) []byte
	closed      bool
}

var _ serial.Port = (*fakeSerialPort)(nil)

func newFakeSerialPort() *fakeSerialPort {
	return &fakeSerialPort{wake: make(chan struct{})}
}

// wakeLocked unblocks pending readers; mu must be held.
func (f *fakeSerialPort) wakeLocked() {
	close(f.wake)
	f.wake = make(chan struct{})
}

// inject appends readable bytes and wakes a blocked reader.
func (f *fakeSerialPort) inject(b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inbuf = append(f.inbuf, b...)
	f.wakeLocked()
}

// onWrite scripts the fake board: each written request frame is handed
// to fn, whose returned bytes are queued as the reply (nil = silence —
// the swallowed-packet case).
func (f *fakeSerialPort) onWrite(fn func(op string, id int64, args map[string]any) []byte) {
	f.mu.Lock()
	f.responder = fn
	f.mu.Unlock()
}

func (f *fakeSerialPort) failReads(err error) {
	f.mu.Lock()
	f.readErr = err
	f.wakeLocked()
	f.mu.Unlock()
}

func (f *fakeSerialPort) failWrites(err error) {
	f.mu.Lock()
	f.writeErr = err
	f.mu.Unlock()
}

func (f *fakeSerialPort) Read(p []byte) (int, error) {
	for {
		f.mu.Lock()
		if len(f.inbuf) > 0 {
			n := copy(p, f.inbuf)
			f.inbuf = f.inbuf[n:]
			f.reads++
			f.mu.Unlock()
			return n, nil
		}
		if f.readErr != nil {
			err := f.readErr
			f.mu.Unlock()
			return 0, err
		}
		if f.closed {
			f.mu.Unlock()
			return 0, io.EOF
		}
		w := f.wake
		tmo := f.timeout
		f.mu.Unlock()

		if tmo <= 0 || tmo == serial.NoTimeout {
			<-w // NoTimeout: block until bytes, an error, or close
			continue
		}
		timer := time.NewTimer(tmo)
		select {
		case <-w:
			timer.Stop()
		case <-timer.C:
			return 0, nil // the library's timeout convention: (0, nil)
		}
	}
}

func (f *fakeSerialPort) Write(p []byte) (int, error) {
	f.mu.Lock()
	if f.writeErr != nil {
		err := f.writeErr
		f.mu.Unlock()
		return 0, err
	}
	f.written = append(f.written, append([]byte(nil), p...))
	responder := f.responder
	f.mu.Unlock()
	if responder == nil {
		return len(p), nil
	}
	op, id, args, ok := decodeRequestFrame(p)
	if !ok {
		return len(p), nil
	}
	if reply := responder(op, id, args); len(reply) > 0 {
		f.inject(reply)
	}
	return len(p), nil
}

func (f *fakeSerialPort) SetMode(*serial.Mode) error { return nil }
func (f *fakeSerialPort) Drain() error               { return nil }
func (f *fakeSerialPort) ResetOutputBuffer() error   { return nil }
func (f *fakeSerialPort) GetModemStatusBits() (*serial.ModemStatusBits, error) {
	return &serial.ModemStatusBits{}, nil
}
func (f *fakeSerialPort) Break(time.Duration) error { return nil }

func (f *fakeSerialPort) ResetInputBuffer() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resets++
	f.inbuf = nil // a real port purges the receive queue
	return nil
}

func (f *fakeSerialPort) SetDTR(v bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dtr = append(f.dtr, v)
	return nil
}

func (f *fakeSerialPort) SetRTS(v bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rts = append(f.rts, v)
	return nil
}

func (f *fakeSerialPort) SetReadTimeout(t time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.timeout = t
	f.readTimeout = append(f.readTimeout, t)
	return nil
}

func (f *fakeSerialPort) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	f.wakeLocked()
	return nil
}

// decodeRequestFrame parses one written wire frame back into its
// request parts — the fake board's request eye, and the tests' window
// onto what the dialer wrote.
func decodeRequestFrame(p []byte) (op string, id int64, args map[string]any, ok bool) {
	if len(p) < 5 {
		return "", 0, nil, false
	}
	ln := int(binary.BigEndian.Uint32(p[:4]))
	if ln < 1 || 4+ln > len(p) || p[4] != frameTypeCtrl {
		return "", 0, nil, false
	}
	msg, err := decodeMessage(p[5 : 4+ln])
	if err != nil {
		return "", 0, nil, false
	}
	op, _ = msg["op"].(string)
	id, _ = msg["id"].(int64)
	args, _ = msg["args"].(map[string]any)
	return op, id, args, true
}

// replyFrame encodes one reply map as a wire frame (a panic here is a
// malformed test script, not a dial outcome).
func replyFrame(msg map[string]any) []byte {
	payload, err := encodeMessage(msg)
	if err != nil {
		panic(err)
	}
	f, err := frame(payload)
	if err != nil {
		panic(err)
	}
	return f
}

// pingReplyFrame is the board's ping answer — a legal frame well under
// one 64B bulk packet (the real board's measures 46B).
func pingReplyFrame(id int64) []byte {
	return replyFrame(map[string]any{
		"op": "reply", "id": id,
		"result": map[string]any{"uptime_us": int64(1)},
	})
}

// opBeforeHelloFrame is the pre-hello board's refusal of any op — also
// one legal single-packet frame (the real board's measures 61B).
func opBeforeHelloFrame(id int64) []byte {
	return replyFrame(map[string]any{
		"op": "reply", "id": id,
		"error": map[string]any{"class": "protocol", "msg": "op before hello"},
	})
}

// helloReplyFrame answers hello with the default hello face, granting
// the requested role.
func helloReplyFrame(id int64, args map[string]any) []byte {
	res := defaultHello()
	role := "controller"
	if obs, _ := args["observer"].(bool); obs {
		role = "observer"
	}
	res["role"] = role
	return replyFrame(map[string]any{"op": "reply", "id": id, "result": res})
}

// logCollector gathers DialOpts.Log lines.
type logCollector struct {
	mu    sync.Mutex
	lines []string
}

func (l *logCollector) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logCollector) has(sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// fakeUSBSeams swaps the open and HUPCL seams onto the fake port and
// returns the canonical tty path to dial plus the HUPCL call log.
func fakeUSBSeams(t *testing.T, fake *fakeSerialPort) (ttyPath string, hupCalls *[]string) {
	t.Helper()
	raw := filepath.Join(t.TempDir(), "ttyACM0")
	if err := os.WriteFile(raw, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	ttyPath = canonical(t, raw)
	calls := new([]string)
	oldOpen, oldHUP := openSerialPort, clearPortHUPCL
	openSerialPort = func(path string, mode *serial.Mode) (serial.Port, error) {
		if mode.BaudRate != 115200 {
			t.Errorf("open %s: baud %d, want 115200", path, mode.BaudRate)
		}
		return fake, nil
	}
	clearPortHUPCL = func(path string) error {
		*calls = append(*calls, path)
		return nil
	}
	t.Cleanup(func() { openSerialPort, clearPortHUPCL = oldOpen, oldHUP })
	return ttyPath, calls
}

// TestDialUSBNoResetSynced: the default open keeps the board's live
// session — no modem-line pulse, one ping probe (id=0) whose reply is
// a legal single-packet frame (either the pre-hello refusal or the
// uptime reply), and a client ready for hello within milliseconds.
func TestDialUSBNoResetSynced(t *testing.T) {
	for name, reply := range map[string]func(id int64) []byte{
		"pre-hello refusal": opBeforeHelloFrame,
		"uptime reply":      pingReplyFrame,
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeSerialPort()
			fake.onWrite(func(op string, id int64, args map[string]any) []byte {
				switch op {
				case "ping":
					return reply(id)
				case "hello":
					return helloReplyFrame(id, args)
				}
				return nil
			})
			logs := &logCollector{}
			path, hup := fakeUSBSeams(t, fake)

			start := time.Now()
			c, err := DialUSB(path, DialOpts{Log: logs.logf})
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("DialUSB: %v", err)
			}
			defer c.Close()

			if len(fake.rts) != 0 || len(fake.dtr) != 0 {
				t.Errorf("no-reset open pulsed modem lines: rts=%v dtr=%v", fake.rts, fake.dtr)
			}
			if len(*hup) != 1 || (*hup)[0] != path {
				t.Errorf("HUPCL clear calls = %v, want exactly [%s]", *hup, path)
			}
			if elapsed >= 100*time.Millisecond {
				t.Errorf("synced no-reset dial took %v, want <100ms (no pulse sleeps, no drain window)", elapsed)
			}
			if !logs.has("no-reset EP1 sync ok") {
				t.Errorf("probe log missing the sync-ok line; logs: %v", logs.lines)
			}
			if len(fake.written) != 1 {
				t.Fatalf("dial wrote %d frames, want exactly the one probe ping", len(fake.written))
			}
			op, id, _, ok := decodeRequestFrame(fake.written[0])
			if !ok || op != "ping" || id != 0 {
				t.Errorf("probe frame = (op %q, id %d, ok %v), want (ping, 0, true)", op, id, ok)
			}
			// The probe's read timeout must be restored before the
			// router takes over — a stale 25ms timeout would busy-poll
			// every read.
			if fake.timeout != serial.NoTimeout {
				t.Errorf("post-dial read timeout = %v, want NoTimeout", fake.timeout)
			}
			h, err := c.Hello(false, "dial-test")
			if err != nil {
				t.Fatalf("Hello after synced dial: %v", err)
			}
			if h.Role != "controller" {
				t.Errorf("hello role = %q, want controller", h.Role)
			}
		})
	}
}

// TestDialUSBNoResetClearsHUPCLBeforeOpen (the TIOCEXCL ordering): the
// no-reset open must clear HUPCL BEFORE openSerialPort — serial.Open
// takes the tty's TIOCEXCL exclusive lock, and go.bug.st/serial never
// rewrites HUPCL itself, so a clear issued AFTER the open reopens a
// second fd against the locked device and fails with EBUSY. The clear's
// own short-lived fd strips the bit and closes first (without HUPCL
// that close cannot hang up the line), and the serial.Open that follows
// inherits the ~HUPCL termios it left behind.
func TestDialUSBNoResetClearsHUPCLBeforeOpen(t *testing.T) {
	fake := newFakeSerialPort()
	fake.onWrite(func(op string, id int64, args map[string]any) []byte {
		switch op {
		case "ping":
			return pingReplyFrame(id)
		case "hello":
			return helloReplyFrame(id, args)
		}
		return nil
	})
	raw := filepath.Join(t.TempDir(), "ttyACM0")
	if err := os.WriteFile(raw, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	path := canonical(t, raw)

	var order []string // "hup:<path>" / "open:<path>" in call order
	oldOpen, oldHUP := openSerialPort, clearPortHUPCL
	openSerialPort = func(p string, mode *serial.Mode) (serial.Port, error) {
		order = append(order, "open:"+p)
		return fake, nil
	}
	clearPortHUPCL = func(p string) error {
		order = append(order, "hup:"+p)
		return nil
	}
	t.Cleanup(func() { openSerialPort, clearPortHUPCL = oldOpen, oldHUP })

	c, err := DialUSB(path, DialOpts{})
	if err != nil {
		t.Fatalf("DialUSB: %v", err)
	}
	defer c.Close()

	if len(order) != 2 || order[0] != "hup:"+path || order[1] != "open:"+path {
		t.Fatalf("seam call order = %v, want HUPCL clear BEFORE open on %s (TIOCEXCL: a post-open reopen is EBUSY)", order, path)
	}
}

// TestDialUSBNoResetToggleFlip: the EP1 IN data toggle was out of
// phase — the host controller silently drops the board's first reply
// packet, the probe window reads 0 bytes, and the drop itself flips
// the board's toggle back in phase. The dial must STILL return a
// usable client whose hello passes first try.
func TestDialUSBNoResetToggleFlip(t *testing.T) {
	fake := newFakeSerialPort()
	fake.onWrite(func(op string, id int64, args map[string]any) []byte {
		if op == "hello" {
			return helloReplyFrame(id, args)
		}
		return nil // ping: the reply packet was swallowed
	})
	logs := &logCollector{}
	path, _ := fakeUSBSeams(t, fake)

	start := time.Now()
	c, err := DialUSB(path, DialOpts{Log: logs.logf})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("DialUSB: %v", err)
	}
	defer c.Close()

	if len(fake.rts) != 0 || len(fake.dtr) != 0 {
		t.Errorf("no-reset open pulsed modem lines: rts=%v dtr=%v", fake.rts, fake.dtr)
	}
	// coarseClockSlack covers one tick of a coarse monotonic clock: a
	// measured duration can read low by up to one system clock tick.
	// On Windows, Go 1.27 and earlier read the monotonic clock from
	// interrupt time, which advances only at clock interrupts — the
	// tick spans 0.5 ms to 15.625 ms (golang/go#67066).
	const coarseClockSlack = 16 * time.Millisecond
	if elapsed < 140*time.Millisecond-coarseClockSlack {
		t.Errorf("toggle-flip dial returned after %v, want the full ~150ms probe window", elapsed)
	}
	if elapsed >= time.Second {
		t.Errorf("toggle-flip dial took %v, want no drain window (<1s)", elapsed)
	}
	if !logs.has("toggle resynced") {
		t.Errorf("probe log missing the toggle-resync line; logs: %v", logs.lines)
	}
	h, err := c.Hello(false, "dial-test")
	if err != nil {
		t.Fatalf("Hello after toggle flip: %v", err)
	}
	if h.Role != "controller" {
		t.Errorf("hello role = %q, want controller", h.Role)
	}
}

// TestDialUSBNoResetJunkDrain: leftover non-frame bytes surface on the
// probe's first read — an invalid length prefix can never become a
// frame, so the probe drains the noise and hands the router a clean
// stream (the hello that follows must parse without residue).
func TestDialUSBNoResetJunkDrain(t *testing.T) {
	fake := newFakeSerialPort()
	junk := bytes.Repeat([]byte{0xAA}, 16)
	fake.onWrite(func(op string, id int64, args map[string]any) []byte {
		switch op {
		case "ping":
			return junk
		case "hello":
			return helloReplyFrame(id, args)
		}
		return nil
	})
	logs := &logCollector{}
	path, _ := fakeUSBSeams(t, fake)

	start := time.Now()
	c, err := DialUSB(path, DialOpts{Log: logs.logf})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("DialUSB: %v", err)
	}
	defer c.Close()

	if len(fake.rts) != 0 || len(fake.dtr) != 0 {
		t.Errorf("no-reset open pulsed modem lines: rts=%v dtr=%v", fake.rts, fake.dtr)
	}
	// coarseClockSlack covers one tick of a coarse monotonic clock: a
	// measured duration can read low by up to one system clock tick.
	// On Windows, Go 1.27 and earlier read the monotonic clock from
	// interrupt time, which advances only at clock interrupts — the
	// tick spans 0.5 ms to 15.625 ms (golang/go#67066).
	const coarseClockSlack = 16 * time.Millisecond
	if elapsed < 90*time.Millisecond-coarseClockSlack {
		t.Errorf("junk-drain dial returned after %v, want the ~100ms noise drain", elapsed)
	}
	if elapsed >= time.Second {
		t.Errorf("junk-drain dial took %v, want short windows only (<1s)", elapsed)
	}
	if !logs.has("drained") {
		t.Errorf("probe log missing the junk-drain line; logs: %v", logs.lines)
	}
	fake.mu.Lock()
	residue := len(fake.inbuf)
	fake.mu.Unlock()
	if residue != 0 {
		t.Errorf("%d bytes left in the read buffer after the drain", residue)
	}
	h, err := c.Hello(false, "dial-test")
	if err != nil {
		t.Fatalf("Hello after junk drain: %v (residue reached the router?)", err)
	}
	if h.Role != "controller" {
		t.Errorf("hello role = %q, want controller", h.Role)
	}
}

// TestDialUSBExplicitReset: Reset:true keeps the original open-time
// reboot — the DTR/RTS pulse sequence, the drain window, and
// BootCapture receiving the boot banner that lands mid-window.
func TestDialUSBExplicitReset(t *testing.T) {
	fake := newFakeSerialPort()
	banner := []byte("ESP32-S3 ROM boot prefix + IDF console lines\r\n")
	logs := &logCollector{}
	path, hup := fakeUSBSeams(t, fake)
	var captured []byte
	// The banner lands mid-drain: after the pulse's input purge
	// (~200ms in), comfortably inside the 400ms window that starts
	// after the pulse (~300ms in).
	time.AfterFunc(320*time.Millisecond, func() { fake.inject(banner) })

	start := time.Now()
	c, err := DialUSB(path, DialOpts{
		Reset:       true,
		Drain:       400 * time.Millisecond,
		Log:         logs.logf,
		BootCapture: func(raw []byte) { captured = append(captured, raw...) },
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("DialUSB: %v", err)
	}
	defer c.Close()

	if len(fake.dtr) != 1 || fake.dtr[0] {
		t.Errorf("SetDTR calls = %v, want exactly [false]", fake.dtr)
	}
	if len(fake.rts) != 3 || fake.rts[0] || !fake.rts[1] || fake.rts[2] {
		t.Errorf("SetRTS sequence = %v, want [false true false]", fake.rts)
	}
	if len(*hup) != 0 {
		t.Errorf("explicit-reset open also cleared HUPCL: %v", *hup)
	}
	if !bytes.Equal(captured, banner) {
		t.Errorf("BootCapture got %q, want the boot banner verbatim", captured)
	}
	if !logs.has("rebooted") {
		t.Errorf("drain log missing the reboot line; logs: %v", logs.lines)
	}
	if elapsed < 650*time.Millisecond {
		t.Errorf("reset dial took %v, want pulse sleeps + the drain window (≥~700ms)", elapsed)
	}
	if elapsed >= 3*time.Second {
		t.Errorf("reset dial took %v, want the configured 400ms drain, not the 4.5s default (<3s)", elapsed)
	}
}

// TestDialUSBOpenError: a failing open (device absent or busy) fails
// the dial immediately with zero PORT side effects — no writes, no
// probe, no pulses. The one thing that did run is the pre-open HUPCL
// clear: it must precede the TIOCEXCL-exclusive open (a post-open
// reopen is EBUSY), so it fires exactly once even on the attempt that
// fails — idempotent termios preparation, not a port touch.
func TestDialUSBOpenError(t *testing.T) {
	fake := newFakeSerialPort()
	logs := &logCollector{}
	path, hup := fakeUSBSeams(t, fake)
	old := openSerialPort
	openSerialPort = func(p string, mode *serial.Mode) (serial.Port, error) {
		return nil, errors.New("injected open failure")
	}
	t.Cleanup(func() { openSerialPort = old })

	_, err := DialUSB(path, DialOpts{Log: logs.logf})
	if err == nil {
		t.Fatal("DialUSB succeeded against a failing open")
	}
	if !strings.Contains(err.Error(), "open") || !strings.Contains(err.Error(), "injected open failure") {
		t.Errorf("error = %v, want the open failure wrapped", err)
	}
	if len(fake.written) != 0 || len(fake.rts) != 0 || len(fake.dtr) != 0 || fake.resets != 0 || fake.reads != 0 {
		t.Errorf("failed dial touched the port: writes=%d rts=%v dtr=%v resets=%d reads=%d",
			len(fake.written), fake.rts, fake.dtr, fake.resets, fake.reads)
	}
	if len(*hup) != 1 || (*hup)[0] != path {
		t.Errorf("failed dial's pre-open HUPCL clear = %v, want exactly [%s] (the clear runs before the exclusive open)", *hup, path)
	}
}

// TestDialUSBNoResetProbeErrors: a genuine I/O failure on the probe's
// write or read (not the (0, nil) timeout) fails the dial and closes
// the port — the device is gone.
func TestDialUSBNoResetProbeErrors(t *testing.T) {
	t.Run("read", func(t *testing.T) {
		fake := newFakeSerialPort()
		fake.failReads(errors.New("injected read failure"))
		logs := &logCollector{}
		path, _ := fakeUSBSeams(t, fake)

		_, err := DialUSB(path, DialOpts{Log: logs.logf})
		if err == nil {
			t.Fatal("DialUSB succeeded against a failing read")
		}
		if !strings.Contains(err.Error(), "injected read failure") {
			t.Errorf("error = %v, want the read failure propagated", err)
		}
		if !fake.closed {
			t.Error("dial left the failed port open")
		}
	})
	t.Run("write", func(t *testing.T) {
		fake := newFakeSerialPort()
		fake.failWrites(errors.New("injected write failure"))
		logs := &logCollector{}
		path, _ := fakeUSBSeams(t, fake)

		_, err := DialUSB(path, DialOpts{Log: logs.logf})
		if err == nil {
			t.Fatal("DialUSB succeeded against a failing write")
		}
		if !strings.Contains(err.Error(), "injected write failure") {
			t.Errorf("error = %v, want the write failure propagated", err)
		}
		if !fake.closed {
			t.Error("dial left the failed port open")
		}
	})
}

// TestClassifyProbe: the probe buffer classifier against the wire frame
// shape — legal length prefix 1..maxFrame (partial until complete),
// anything else junk.
func TestClassifyProbe(t *testing.T) {
	frameBytes := func(payloadLen int) []byte {
		f := make([]byte, headerLen+payloadLen)
		binary.BigEndian.PutUint32(f[:4], uint32(1+payloadLen))
		f[4] = frameTypeCtrl
		return f
	}
	for _, tc := range []struct {
		name      string
		acc       []byte
		want      probeState
		wantFrame int
	}{
		{"empty", nil, probePartial, 0},
		{"split header", []byte{0, 0}, probePartial, 0},
		{"legal length, frame arriving", frameBytes(40)[:20], probePartial, 0},
		{"length at the maxFrame bound", []byte{0, 1, 0, 0}, probePartial, 0},
		{"empty-payload frame complete", frameBytes(0), probeComplete, 5},
		{"frame complete", frameBytes(40), probeComplete, 45},
		{"zero length prefix", []byte{0, 0, 0, 0}, probeJunk, 0},
		{"zero length with body", []byte{0, 0, 0, 0, 1, 2}, probeJunk, 0},
		{"length above maxFrame", []byte{0, 1, 0, 1}, probeJunk, 0},
	} {
		got, frameLen := classifyProbe(tc.acc)
		if got != tc.want || frameLen != tc.wantFrame {
			t.Errorf("%s: classifyProbe = (%v, %d), want (%v, %d)", tc.name, got, frameLen, tc.want, tc.wantFrame)
		}
	}
}

// TestPingProbeFramesAreSinglePackets pins the probe's reply-shape
// assumption: both scripted board answers fit in one 64B USB bulk
// packet — a bigger probe reply would defeat the one-packet resync.
func TestPingProbeFramesAreSinglePackets(t *testing.T) {
	for name, b := range map[string][]byte{
		"ping reply":      pingReplyFrame(0),
		"op before hello": opBeforeHelloFrame(0),
	} {
		if len(b) >= 64 {
			t.Errorf("%s frame measures %dB, want <64B (one bulk packet)", name, len(b))
		}
	}
}
