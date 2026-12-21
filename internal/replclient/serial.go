package replclient

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"go.bug.st/serial"
)

// usbDrainDefault is the CDC open window, measured from the RTS-pulse
// release that reboots the board (one connection = one device
// session). Calibration against the live board (b310378, ring-log
// t= values aligned to host clock): chip uptime-zero sits ~0.8s after
// the pulse release, the fw's app_main sleeps 3s before bringing the
// REPL frame layer up at uptime ≈3.11s, and the boot console prefix
// (~2.6KB ROM + IDF lines, 3781B measured) ends ~1.1s in. The window
// must therefore end comfortably AFTER repl-up: 4.5s puts the first
// hello at uptime ≈3.7s — past the measured startup race where a frame
// buffered before repl-up is mis-dispatched (phantom observer role,
// conn left un-hello'd — the pinned bench-report shape). The frozen page's
// "drain ≥3.5s" minimum is respected with margin.
const usbDrainDefault = 4500 * time.Millisecond

// byIDDir is where udev exposes stable USB device names; a var so tests
// can point resolution at a fixture tree.
var byIDDir = "/dev/serial/by-id"

// openSerialPort is the open seam: production opens the real device
// through the serial library; tests substitute a scripted fake.
var openSerialPort = func(path string, mode *serial.Mode) (serial.Port, error) {
	return serial.Open(path, mode)
}

// clearPortHUPCL is the seam over the platform's clearHUPCL so unit
// tests stay off real ttys (the per-platform serial_linux.go /
// serial_bsd.go / serial_other.go files define the real one).
var clearPortHUPCL = clearHUPCL

// bootCaptureKeep is how much of the drain window the BootCapture hook
// retains (the TAIL of the window — the freshest boot banner): ~4KB
// (a full banner measures ~2.6KB ROM prefix + IDF boot
// lines; 4KB covers it with margin).
const bootCaptureKeep = 4096

// DialOpts parameterize the dialers. The zero value is the no-reset
// CDC default: the port opens without touching DTR/RTS, HUPCL is
// cleared so a later close cannot hang up the line, one ping probe
// resynchronizes the CDC EP1 IN data toggle (syncUSBNoReset), and the
// board keeps its live session — no reboot, no drain window, the first
// hello lands within milliseconds (up to ~250ms more when the toggle
// was out of phase). Reset:true opts into the explicit hard reset: the
// RTS pulse reboots the board into a fresh device session (one
// connection = one device session) and the drain window absorbs the
// boot prefix — usbDrainDefault (4.5s, past the fw's repl-up; see its
// calibration comment) unless Drain/NoDrain say otherwise, and
// BootCapture receives the banner on that path. Drain/NoDrain have no
// effect on a no-reset open (it never drains). The TCP dialer never
// pulses and never drains (no reboot, no boot prefix, the first
// frame may be hello) and behaves as if NoDrain were set. Log, when
// non-nil, receives human-readable transport lines for HIL
// transcripts, plus the uplink pump's lost-cumulative-ack anomaly
// line (a board-side reply drop the client absorbs — logged so it
// stays visible).
//
// BootCapture, when non-nil, receives the LAST ~4KB of the
// CDC drain window on every Reset open — refreshed per open (one
// connection = one device session = one banner). The drain window's
// contents after a rebooting open are NECESSARILY the boot banner of
// the reboot the open caused (the zero-false-positive capture source
// for the boot-banner classifier). A no-reset open never fires it (no
// reboot, no banner) and
// TCP dials never fire it either. The callback runs on the dialing
// goroutine before the client is returned; it must be quick and
// panic-free.
//
// NoiseRandom, when non-nil, is the random source for the ephemeral
// key of the Noise handshake (the TCP Noise dialers only); nil means
// crypto/rand — the right zero value for production. Tests inject a
// fixed reader to pin the ephemeral (the cacophony vector round).
type DialOpts struct {
	Reset       bool
	Drain       time.Duration
	NoDrain     bool
	Log         func(format string, args ...any)
	BootCapture func(raw []byte)
	NoiseRandom io.Reader
	// HandshakeTimeout, when positive, bounds the TCP Noise dialers'
	// wait for handshake message 2: the read deadline is armed before
	// message 1 is written and cleared once the handshake completes, so
	// transport reads stay unbounded exactly as before. Without one, a
	// silent-but-alive peer blocks the dial forever — its kernel
	// answers the dialer's keepalive probes, so only a deadline ends
	// the wait. 0 = no deadline (the library zero; the daemon resolves
	// its own production default before dialing). An expiry classifies
	// as a plain ErrNoiseHandshake — never a key verdict.
	HandshakeTimeout time.Duration
}

func (o DialOpts) logf(format string, args ...any) {
	if o.Log != nil {
		o.Log(format, args...)
	}
}

// drainWindow resolves the effective CDC absorb window: (0, false) when
// draining is suppressed. Only a Reset open consults it — the no-reset
// path never opens a window.
func (o DialOpts) drainWindow() (time.Duration, bool) {
	if o.NoDrain {
		return 0, false
	}
	if o.Drain <= 0 {
		return usbDrainDefault, true
	}
	return o.Drain, true
}

// DialUSB connects to a board over USB CDC. byIdOrPath is a
// /dev/serial/by-id name (full path or bare basename) or a direct
// device path; by-id names re-resolve on every dial, surviving
// re-enumeration. The default open (Reset false, the zero value) does
// NOT reboot the board: it clears HUPCL where the platform has it (a
// later close must not hang up the live session), sends one ping probe
// to resynchronize the CDC EP1 IN data toggle, and returns a client on
// the still-live session — the caller's hello follows immediately,
// boot state and identity preserved. Reset:true opts into the explicit
// hard reset: the RTS pulse reboots the board into a fresh device
// session and the drain window that follows absorbs the boot ROM
// prefix so the frame stream starts pure. The returned client has not
// said hello: role and identity are the caller's policy (Hello — the
// role arbitration is the board's). A client dialed this way carries a
// redial route for
// Reconnect (opts carried over verbatim, Reset included).
func DialUSB(byIdOrPath string, o DialOpts) (*Client, error) {
	link, err := dialUSBLink(byIdOrPath, o)
	if err != nil {
		return nil, err
	}
	c := NewClient(link)
	c.redial = redialRoute{opts: o, dial: func(o DialOpts) (Link, error) {
		return dialUSBLink(byIdOrPath, o)
	}}
	return c, nil
}

// dialUSBLink opens the CDC device in one of two modes. The default
// (Reset false, the zero value) does NOT reboot the board: a plain
// open with this serial library leaves the modem lines where the
// kernel put them and does not reboot the S3 (probed on the bench:
// asserting DTR+RTS together is also a no-op — the USB-JTAG reset
// logic is transition-shaped), so the no-reset open touches no lines
// at all; it clears HUPCL so closing the port cannot hang up the live
// session, then runs the one-packet EP1 sync probe before returning.
// Reset true keeps the original rebooting open, replaying the host
// hub's proven line sequence byte-for-byte in spirit: suppress
// DTR/RTS right after open (so the open transition cannot accidentally
// land in download mode), then pulse RTS with DTR low (EN pulled,
// GPIO0 high → run app) into a fresh device session (one
// connection = one device session; the arbitration table is
// RAM-only), and drain the boot prefix the reboot produces.
func dialUSBLink(byIdOrPath string, o DialOpts) (Link, error) {
	path, mac6, err := resolveUSBDevice(byIdOrPath)
	if err != nil {
		return nil, err
	}
	if mac6 != "" {
		o.logf("usb: %s → %s (mac6 %s)", byIdOrPath, path, mac6)
	} else {
		o.logf("usb: %s → %s", byIdOrPath, path)
	}
	// No-reset opens clear HUPCL BEFORE openSerialPort takes the tty:
	// serial.Open grabs the TIOCEXCL exclusive lock (and never rewrites
	// HUPCL itself), so a clear issued after the open would reopen a
	// second fd against the locked device and fail with EBUSY.
	// clearPortHUPCL's own short-lived fd strips the bit and closes
	// first — without HUPCL that close cannot hang up the line — and
	// the serial.Open that follows inherits the ~HUPCL termios it left
	// behind, so the no-reset session survives every later close.
	if !o.Reset {
		if err := clearPortHUPCL(path); err != nil {
			// ptys and virtual ports have no HUPCL to clear — log and
			// continue; the dial must not fail on it.
			o.logf("usb: no-reset HUPCL clear on %s failed: %v (continuing)", path, err)
		}
	}
	port, err := openSerialPort(path, &serial.Mode{BaudRate: 115200})
	if err != nil {
		return nil, fmt.Errorf("replclient: open %s: %w", path, err)
	}
	if o.Reset {
		if err := rebootOnOpen(port); err != nil {
			port.Close()
			return nil, fmt.Errorf("replclient: reboot pulse %s: %w", path, err)
		}
		if window, drain := o.drainWindow(); drain {
			n, derr := drainPort(port, window, o.BootCapture)
			if derr != nil {
				port.Close()
				return nil, fmt.Errorf("replclient: drain %s: %w", path, derr)
			}
			o.logf("usb: RTS pulse rebooted the board; %.1fs drain absorbed %d bytes (ROM prefix ≈2.6KB + IDF boot lines; one connection = one device session)",
				window.Seconds(), n)
		} else {
			o.logf("usb: NoDrain — caller owns pre-frame bytes on %s", path)
		}
		return &serialLink{port: port}, nil
	}
	// No-reset open (the default): keep the board's live session.
	if err := syncUSBNoReset(port, o.logf); err != nil {
		port.Close()
		return nil, fmt.Errorf("replclient: no-reset sync %s: %w", path, err)
	}
	return &serialLink{port: port}, nil
}

// rebootOnOpen is the deterministic open-time reset: lines low (no
// accidental download entry), a short settle, input flushed, then RTS
// high→low with DTR low — EN pulses, the chip resets into the app.
func rebootOnOpen(port serial.Port) error {
	if err := port.SetDTR(false); err != nil {
		return err
	}
	if err := port.SetRTS(false); err != nil {
		return err
	}
	time.Sleep(200 * time.Millisecond)
	if err := port.ResetInputBuffer(); err != nil {
		return err
	}
	if err := port.SetRTS(true); err != nil {
		return err
	}
	time.Sleep(100 * time.Millisecond)
	return port.SetRTS(false)
}

// drainPort reads and discards everything arriving in the window. The
// rebooted board's ROM console prefix is non-frame bytes, and this
// client's frame layer is deliberately strict (no byte-sliding junk
// absorption — the Python hub's tolerance is not carried over), so
// the prefix must never reach the router. The window also has to outlast
// the fw's own startup (see usbDrainDefault): a first frame written
// before the REPL is up is buffered by the USB driver and mis-dispatched
// at repl-up. Reads poll in 100ms slices so the window ends promptly; a
// timed-out Read returns (0, nil) and the deadline check exits.
//
// capture, when non-nil, receives the TAIL of the window
// (last bootCaptureKeep bytes) — "read and retained" replaces "read and
// discarded" for the banner's diagnostic value (receipt columns + death
// classifier baseline; every open refreshes it — one connection = one
// banner).
func drainPort(port serial.Port, window time.Duration, capture func([]byte)) (int, error) {
	if err := port.SetReadTimeout(100 * time.Millisecond); err != nil {
		return 0, err
	}
	defer port.SetReadTimeout(serial.NoTimeout)
	deadline := time.Now().Add(window)
	total := 0
	buf := make([]byte, 4096)
	var tail []byte
	for time.Until(deadline) > 0 {
		n, err := port.Read(buf)
		total += n
		if capture != nil && n > 0 {
			tail = append(tail, buf[:n]...)
			if len(tail) > bootCaptureKeep {
				tail = tail[len(tail)-bootCaptureKeep:]
			}
		}
		if err != nil {
			if capture != nil && len(tail) > 0 {
				capture(tail)
			}
			return total, err
		}
	}
	if capture != nil && len(tail) > 0 {
		capture(tail)
	}
	return total, nil
}

// The no-reset USB open's EP1 IN toggle resync probe. The S3's
// USB-Serial/JTAG peripheral keeps its EP1 IN DATA toggle across host
// reconnects (no software register resets it), while the host's CDC
// driver resets its side to DATA0 on every open — when the board side
// was left on DATA1, the board's first <64B reply packet of the new
// session is silently dropped by the host controller and the first
// frame would lose its head. One single-packet ping (id=0) guarantees
// both sides land back in phase: a pre-hello board answers it with the
// "op before hello" refusal, a ready one with the uptime reply — both
// one legal frame under 64B, zero side effects on any fw state.
//   - a complete frame received → the toggle was already in phase;
//   - 0 bytes for the whole window → the dropped packet flipped the
//     board's toggle back in phase — the NEXT frame arrives intact.
const (
	// usbProbeReadTimeout is the per-Read poll slice inside the probe.
	usbProbeReadTimeout = 25 * time.Millisecond
	// usbProbeWindow bounds the whole probe: six polls. An in-phase
	// board answers in single-digit milliseconds; a dropped packet
	// costs the full window.
	usbProbeWindow = 150 * time.Millisecond
	// usbProbeDrain is the short window that flushes non-frame noise
	// or a partial frame after the probe window.
	usbProbeDrain = 100 * time.Millisecond
)

// syncUSBNoReset runs the EP1 IN toggle resync probe on a freshly
// opened port: purge the input queue, send one ping (id=0), then watch
// a 150ms window. A complete legal frame confirms sync; 0 bytes means
// the toggle was resynchronized by the drop itself; non-frame bytes or
// a partial frame are drained and discarded — the caller's hello
// decides the connection's real fate either way. Only a write failure
// or a genuine I/O read error (not the (0, nil) timeout) is fatal.
func syncUSBNoReset(port serial.Port, logf func(format string, args ...any)) error {
	if err := port.ResetInputBuffer(); err != nil {
		// A failed purge on a virtual port must not fail the dial —
		// the probe window itself absorbs stale bytes.
		logf("usb: no-reset input purge failed: %v (continuing)", err)
	}
	payload, err := encodeRequest("ping", 0, nil)
	if err != nil {
		return fmt.Errorf("encode ping: %w", err)
	}
	f, err := frame(payload)
	if err != nil {
		return fmt.Errorf("frame ping: %w", err)
	}
	if _, err := port.Write(f); err != nil {
		return fmt.Errorf("write ping: %w", err)
	}
	if err := port.SetReadTimeout(usbProbeReadTimeout); err != nil {
		return fmt.Errorf("probe read timeout: %w", err)
	}
	defer port.SetReadTimeout(serial.NoTimeout)

	deadline := time.Now().Add(usbProbeWindow)
	acc := make([]byte, 0, 64)
	buf := make([]byte, 4096)
	for time.Until(deadline) > 0 {
		n, rerr := port.Read(buf)
		if n > 0 {
			acc = append(acc, buf[:n]...)
			switch state, frameLen := classifyProbe(acc); state {
			case probeComplete:
				logf("usb: no-reset EP1 sync ok (%dB)", frameLen)
				return nil
			case probeJunk:
				total := drainProbeNoise(port, acc)
				logf("usb: no-reset EP1 sync drained %d non-frame bytes", total)
				return nil
			}
		}
		if rerr != nil {
			return rerr // a real I/O error, not the (0, nil) timeout
		}
	}
	if len(acc) == 0 {
		// The swallowed single packet flipped the board's toggle back
		// in phase — resynced by absence.
		logf("usb: no-reset EP1 sync timeout (0B; toggle resynced)")
		return nil
	}
	total := drainProbeNoise(port, acc)
	logf("usb: no-reset EP1 sync partial %dB discarded (hello decides)", total)
	return nil
}

// probeState classifies the probe window's accumulated bytes.
type probeState int

const (
	probePartial  probeState = iota // a legal frame is still arriving
	probeComplete                   // a complete legal frame is buffered
	probeJunk                       // the buffer never held a frame
)

// classifyProbe inspects the accumulated probe bytes against the wire
// frame shape: a length prefix of 1..maxFrame is legal — partial
// until the whole frame has landed; anything else (0, or above
// maxFrame) is junk that must be drained.
func classifyProbe(acc []byte) (probeState, int) {
	if len(acc) >= 4 {
		flen := int(binary.BigEndian.Uint32(acc[:4]))
		if flen >= 1 && flen <= maxFrame {
			if len(acc) >= 4+flen {
				return probeComplete, 4 + flen
			}
			return probePartial, 0
		}
		return probeJunk, 0
	}
	return probePartial, 0
}

// drainProbeNoise reads and discards whatever still arrives within a
// short window, returning the total discarded (the buffered bytes plus
// fresh reads). Best-effort: a read error ends the drain early without
// failing the dial — the caller's hello judges the connection.
func drainProbeNoise(port serial.Port, buffered []byte) int {
	total := len(buffered)
	buf := make([]byte, 4096)
	deadline := time.Now().Add(usbProbeDrain)
	for time.Until(deadline) > 0 {
		n, err := port.Read(buf)
		total += n
		if err != nil {
			return total
		}
	}
	return total
}

// serialLink is the CDC endpoint of the Link contract. Reads block
// until bytes arrive; Close unblocks a pending read (the transport
// signals it), so the router's read loop always ends with the client.
type serialLink struct {
	port serial.Port
}

func (l *serialLink) Read(p []byte) (int, error)  { return l.port.Read(p) }
func (l *serialLink) Write(p []byte) (int, error) { return l.port.Write(p) }
func (l *serialLink) Close() error                { return l.port.Close() }
func (l *serialLink) Kind() string                { return "usb" }

// mac6FromByID pulls the board's mac6 identity out of a by-id device
// name: the last three octets of the trailing MAC group, lower-cased —
// "usb-Espressif_USB_JTAG_serial_debug_unit_3C:0F:02:D7:58:84-if00" →
// "d75884" (the first octet is glued to the product string by an
// underscore, so the group is matched as a whole, not tokenized).
// Purely for logs and correlation; dialing never depends on it
// ("", false when no MAC group is present).
func mac6FromByID(s string) (string, bool) {
	m := macInByID.FindString(s)
	if m == "" {
		return "", false
	}
	parts := strings.Split(m, ":")
	return strings.ToLower(strings.Join(parts[3:], "")), true
}

// macInByID matches one colon-separated six-octet MAC group anywhere in
// a device name (greedy scan, last match used).
var macInByID = regexp.MustCompile(`(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}`)

// comPortName matches a Windows COM port name (COM4, com12): a DIRECT
// device name that can never be a udev by-id basename.
var comPortName = regexp.MustCompile(`(?i)^com\d+$`)

// usbDeviceCandidates lists the paths one USB dial tries, in order:
// the name as given, plus the udev by-id fallback when the name is not
// already a by-id path. A COM port name gets NO fallback: joining
// the POSIX by-id dir onto "COM4" rendered
// "\dev\serial\by-id\COM4" in the 2026-11-22 Windows incident's
// not-found errors (nine times while the board re-enumerated) — a COM
// port lives outside the udev tree on every host, so the joined
// candidate is pure noise.
func usbDeviceCandidates(byIdOrPath string) []string {
	candidates := []string{byIdOrPath}
	if comPortName.MatchString(byIdOrPath) {
		return candidates
	}
	if !strings.HasPrefix(byIdOrPath, byIDDir+string(filepath.Separator)) {
		candidates = append(candidates, filepath.Join(byIDDir, filepath.Base(byIdOrPath)))
	}
	return candidates
}

// resolveUSBDevice maps a by-id name (full path or bare basename) or a
// direct device path to an openable tty path, canonicalizing a by-id
// symlink down to the real /dev/ttyACM* node so logs name the device
// the kernel opened.
func resolveUSBDevice(byIdOrPath string) (path string, mac6 string, err error) {
	mac6, _ = mac6FromByID(byIdOrPath)
	candidates := usbDeviceCandidates(byIdOrPath)
	for _, p := range candidates {
		if _, statErr := os.Stat(p); statErr == nil {
			if real, evalErr := filepath.EvalSymlinks(p); evalErr == nil {
				p = real
			}
			return p, mac6, nil
		}
	}
	return "", mac6, fmt.Errorf("replclient: usb device %q not found (tried %s)",
		byIdOrPath, strings.Join(candidates, ", "))
}
