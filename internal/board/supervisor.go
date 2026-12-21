// Package board supervises the daemon's controller connection to one
// board: the owner's connection rule (2026-11-04) — the daemon is the
// board's sole controller, keeping a warm TCP connection while work is
// in flight (connect ≠ reboot, host-side keepalive — TCP carries no
// DTR/RTS lines), with USB as
// the on-demand fallback whose CDC open is no-reset by default (the
// board's live session — scripts, pins, boot_epoch — survives); only
// the explicit reset dial and the one-shot unresponsive fallback
// reboot it. Agents never touch the board directly; they go through
// the daemon.
package board

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"xuansi/internal/replclient"
)

// ErrControllerSlotHeld: a fresh connection could not take the
// controller role within the full arbitration window (ArbitrationWait,
// default 25s). A plain silent dead link does NOT cause this: the board
// runs its own keepalive on every REPL connection (10s idle + 2s×3
// probes — frozen board-side values; half-open slot self-release
// measured 16.5–17.0s live on real boards), so the supervisor's
// persistent re-hellos ride out that window and take the slot as soon
// as the board releases it. Reaching this error means something beyond
// a silent dead link (fw without board-side keepalive, or a genuinely
// live connection still holding the slot). The trade-off is the
// caller's: the USB route's no-reset open PRESERVES board state and
// cannot clear a wedged slot, so this verdict never triggers the
// supervisor's one-shot reset fallback — only a deliberate reset (an
// explicit reset dial, or the unresponsive-board fallback) reboots the
// board into a clean arbitration table, and that reboot KILLS every
// board-side script, inverting the link-loss resync rule (scripts
// survive link loss and must be reported, not killed).
var ErrControllerSlotHeld = errors.New("controller slot not freed within the arbitration window (board keepalive self-release ~17s) — last resort is the deliberate reset, which reboots the board and kills surviving scripts")

// ErrNoDialEndpoint marks a PERMANENT dial refusal: the BoardRef has no
// TCP endpoint (or no USB path) to dial at all — retrying cannot help,
// so dialLoop fails fast instead of burning the caller's whole request
// budget rediscovering that (the USB-only first appearance, a
// sibling shape — the endpoint may appear later, and the supervisor
// rebuild on endpoint drift is what picks it up).
var ErrNoDialEndpoint = errors.New("no dial endpoint in the board ref")

// ErrUSBDownloadMode marks a PERMANENT USB dial refusal: the
// drained bytes of the reset open's reboot window carry the ROM
// download-mode banner — the board is sitting in the ROM bootloader
// (foreign or wiped firmware), so no redial can help: every RESET open
// reboots the board again (the RTS reset pulse is a reboot by
// design), the app never runs, and hello can
// never answer. The 2026-11-22 board2 incident rode this shape for ~19
// redial rounds (one reboot each). Recovery is host-side (a watchdog
// reset or a power cycle), never a retry.
var ErrUSBDownloadMode = errors.New("usb drain window shows the ROM download-mode banner (board stuck in the bootloader; every reset open reboots it again and the app never runs) — retrying cannot help; recover the board host-side, see the USB download-mode runbook in the project KB")

// usbDownloadBanner reports whether the drain window's bytes carry the
// ESP32-S3 ROM download-mode banner. Signature extracted verbatim from
// the 2026-11-22 board incident's console capture (the board sat in
// the ROM bootloader behind foreign firmware while the lease path
// redialed): the ROM's own "waiting for download" trailer line, matched
// case-insensitively inside the ≤4KB drain tail. A healthy boot
// answers boot:0x8 (SPI_FAST_FLASH_BOOT) + IDF lines and never the
// signature — the classifier stays this narrow on purpose.
func usbDownloadBanner(raw []byte) bool {
	return strings.Contains(strings.ToLower(string(raw)), "waiting for download")
}

// dialAttempts bounds one dialLoop run: three tries — with
// the 6s tcpConnectTimeout inside the real dialer that is an ~18s worst
// case per Connect — instead of riding the caller's full 60s request
// budget in a synchronous spin. A refused endpoint answers instantly,
// so the bound usually costs milliseconds.
const dialAttempts = 3

// BoardRef identifies one dialable board (from the discover registry).
type BoardRef struct {
	MAC6    string
	Host    string // mDNS face, e.g. "xuansi-d75884.local"
	IP      string // browse-resolved A/AAAA, e.g. "192.0.2.205" — dialed first (CGO=0 cannot resolve .local)
	Port    int    // REPL TCP listener, 7777
	USBPath string // /dev/serial/by-id path (fallback; no-reset open by default)
}

// TCPAddr renders the TCP endpoint, "" when the board has no mdns
// face. The browse-resolved IP is preferred over the hostname: pure-Go
// (CGO_ENABLED=0) builds resolve through the pure resolver, which does
// not speak mDNS — .local SERVFAILs there — so the address the mDNS
// browse already carried is the reliable route. Rendering goes through
// net.JoinHostPort — the same contract DialBoard uses — so a v6
// address dials as "[addr]:port" (a bare "fe80::1:7777" is not a
// dialable endpoint).
func (b BoardRef) TCPAddr() string {
	host := b.IP
	if host == "" {
		host = b.Host
	}
	if host == "" || b.Port == 0 {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(b.Port))
}

// Controller is the connection seam the Supervisor drives. Production
// is a *replclient.Client (its method set satisfies this interface
// verbatim); unit tests script a fake.
type Controller interface {
	Op(ctx context.Context, op string, args map[string]any) (map[string]any, error)
	Hello(observer bool, clientName string) (*replclient.HelloInfo, error)
	Dead() bool
	DeadReason() string
	Close() error
	OnEvent(sourcePrefix string, fn func(replclient.Event)) (cancel func())
	// OnStream installs this connection's 0x02 data-frame sink (nil
	// drops them). Set-only and PER-CONNECTION: a redial's fresh
	// connection starts with no sink — every consumer registers its
	// own on the connection it is about to use (the board's frame hub
	// is asserted around each streaming op, so a redial retry
	// re-asserts it on the new link).
	OnStream(sink replclient.StreamSink)
	// FsStreamWrite uploads one file over the v8 stream
	// lane (fs.stream_write + ack-paced 0x02 frames + auto-commit).
	// Production is *replclient.Client (method set satisfies this
	// interface verbatim); unit tests script a fake.
	FsStreamWrite(ctx context.Context, path string, data []byte, sha256hex string) error
	// OtaStreamWrite stages one image over the same
	// uplink lane's v10 ota cargo (ota.begin + the ack-paced 0x02
	// frames + the staged auto-commit) and answers the target slot
	// label. Same production shape; unit tests script a fake.
	OtaStreamWrite(ctx context.Context, data []byte, sha256hex string) (slot string, err error)
}

// SupOpts parameterize a Supervisor; zero values get defaults.
type SupOpts struct {
	// DialTCP/DialUSB/DialUSBReset are the dial seams (tests inject
	// fakes); defaults dial the BoardRef over replclient (TCP: warm
	// controller route; USB: the no-reset fallback whose open keeps
	// the board's live session — scripts, pins, boot_epoch preserved).
	DialTCP      func() (Controller, error)
	DialUSB      func() (Controller, error)
	DialUSBReset func() (Controller, error)

	// NoResetFallback (default false) is the strict no-reset
	// kill-switch: when true, an unresponsive USB hello surfaces the
	// honest error and the one-shot explicit reset fallback NEVER
	// fires — the caller keeps full control over reboots.
	NoResetFallback bool

	// BootCapture, when non-nil, rides the USB RESET
	// dial's drain window (DialUSBReset): that open's reboot makes the
	// window's tail the boot banner — the zero-false-positive capture
	// source for the boot-banner classifier. A no-reset open never
	// fires it (no reboot, no
	// banner) and the TCP dial ignores it (no reboot semantics).
	// Fired per reset open.
	BootCapture func(raw []byte)

	ClientName string // hello client name (default "xuansi-daemon")
	Log        func(format string, args ...any)
	Quiet      time.Duration // diag.pins fallback quiet window (default 250ms)
	RetryWait  time.Duration // arbitration/dial retry spacing (default 500ms; 0 legal with an injected Wait)
	// ArbitrationWait is the total re-hello budget after a dead link:
	// it MUST cover the board's own keepalive slot self-release (10s
	// idle + 2s×3 probes — frozen board-side constants; measured
	// 16.5–17.0s) plus margin
	// — default 25s. Only after this full window may Connect report
	// ErrControllerSlotHeld (USB reboot = explicit last resort).
	ArbitrationWait time.Duration
	// Wait is the sleep seam for the retry loops; tests inject a
	// virtual clock (advances instantly) so the ≥25s schedule is
	// proven without real waiting. Nil = real context-aware sleep.
	Wait func(d time.Duration) error
}

// Supervisor owns one board's controller connection and the resync
// baseline. All ops route through op: a live warm connection is reused;
// a dead one triggers a fresh TCP dial (redial == reconnect, no
// reboot) with one op retry so a dead-link op heals.
type Supervisor struct {
	ref  BoardRef
	opts SupOpts

	mu       sync.Mutex
	ctl      Controller
	ctlUSB   bool // ctl is the USB fallback link (controller-slot yield before close)
	haveBase bool
	base     baseline
}

// usbYieldBound bounds the voluntary controller-slot yield hello sent
// before closing a live USB controller link. The hello is an immediate
// op (the client's own op bound is 5s) — 2s is generous, and a yield
// that misses it must never delay the close.
const usbYieldBound = 2 * time.Second

// baseline is the last observed board-side listing Resync diffs against.
type baseline struct {
	scripts []string
	pins    []PinClaim
}

// NewSupervisor builds the per-board Supervisor (no connection yet —
// dialing is explicit: Connect warms the TCP route, ConnectUSB the
// on-demand fallback).
func NewSupervisor(ref BoardRef, opts SupOpts) *Supervisor {
	if opts.ClientName == "" {
		opts.ClientName = "xuansi-daemon"
	}
	if opts.Quiet <= 0 {
		opts.Quiet = 250 * time.Millisecond
	}
	if opts.RetryWait <= 0 && opts.Wait == nil {
		opts.RetryWait = 500 * time.Millisecond
	}
	if opts.ArbitrationWait <= 0 {
		// covers the board's own keepalive slot self-release (16.5–17.0s
		// measured) with margin — see ErrControllerSlotHeld
		opts.ArbitrationWait = 25 * time.Second
	}
	s := &Supervisor{ref: ref, opts: opts}
	addr := ref.TCPAddr()
	if opts.DialTCP == nil {
		if addr == "" {
			opts.DialTCP = func() (Controller, error) {
				return nil, fmt.Errorf("board %s: no TCP endpoint to dial: %w", ref.MAC6, ErrNoDialEndpoint)
			}
		} else {
			opts.DialTCP = func() (Controller, error) {
				// DialOpts built at DIAL time, read through the LIVE
				// opts (s.opts — Opts() re-wirings flow into every
				// dial; the BootCapture the server's boot-receipt wrap attaches
				// post-construction rides exactly this seam, per-open
				// by contract).
				return replclient.DialTCP(addr, replclient.DialOpts{Log: s.opts.Log})
			}
		}
	}
	if opts.DialUSB == nil {
		if ref.USBPath == "" {
			opts.DialUSB = func() (Controller, error) {
				return nil, fmt.Errorf("board %s: no USB path to dial: %w", ref.MAC6, ErrNoDialEndpoint)
			}
		} else {
			opts.DialUSB = func() (Controller, error) {
				// The no-reset default: the CDC open keeps the board's
				// live session (the EP1 toggle sync probe inside the
				// dialer handles the first-frame resync) — scripts,
				// pins and boot_epoch ride untouched. DialOpts built
				// at DIAL time, read through the LIVE opts (s.opts).
				// A no-reset open has no drain window, so there is no
				// BootCapture to forward here.
				return replclient.DialUSB(ref.USBPath, replclient.DialOpts{Reset: false, Log: s.opts.Log})
			}
		}
	}
	if opts.DialUSBReset == nil && ref.USBPath != "" {
		// The explicit-reset dialer (the unresponsive-board one-shot
		// fallback route and the download-mode classification
		// route). Deliberately NOT
		// wired when the ref has no USBPath and the caller injected
		// nothing (the plain unit-test shape): DialUSBReset stays nil
		// so a missing reset dialer surfaces the ORIGINAL hello error
		// instead of masking it with a no-endpoint refusal.
		opts.DialUSBReset = func() (Controller, error) {
			// DialOpts built at DIAL time, read through the LIVE
			// opts (s.opts — Opts() re-wirings flow into every
			// dial; the BootCapture the server's boot-receipt wrap attaches
			// post-construction rides exactly this seam, per-open
			// by contract). The tap read goes under s.mu:
			// classifiedUSB swaps the field for the dial's
			// duration so download-mode classification rides the
			// same drain window the caller's tap sees.
			s.mu.Lock()
			tap := s.opts.BootCapture
			s.mu.Unlock()
			return replclient.DialUSB(ref.USBPath, replclient.DialOpts{
				Reset: true, Log: s.opts.Log, BootCapture: tap})
		}
	}
	s.opts = opts
	return s
}

// Opts returns the Supervisor's live options — the seams (dial funcs,
// wait budget) may be re-wired at runtime, e.g. a USB-dial tripwire in
// the HIL proving the TCP-only recovery never touches USB.
func (s *Supervisor) Opts() *SupOpts { return &s.opts }

// name resolves the hello client name.
func (s *Supervisor) name() string { return s.opts.ClientName }

// logf logs through the opts seam when present.
func (s *Supervisor) logf(format string, args ...any) {
	if s.opts.Log != nil {
		s.opts.Log(format, args...)
	}
}

// Connect ensures a live warm TCP controller connection: an existing
// live one is reused; otherwise it dials (spaced retries bounded by
// ctx), says hello as the daemon, and — when the board still holds the
// old controller slot — keeps re-helloing for the whole ArbitrationWait
// window (default 25s): a silently dead old link self-releases the slot
// via the BOARD's own keepalive (10s idle + 2s×3 probes; measured
// 16.5–17.0s), and the persistent re-hellos take the slot the moment it
// frees — no reboot, surviving scripts untouched. The daemon is the
// sole controller: never observer. ErrControllerSlotHeld (after the
// FULL window) is the caller's signal that the last-resort reset is on
// the table.
func (s *Supervisor) Connect(ctx context.Context) (Controller, error) {
	s.mu.Lock()
	ctl := s.ctl
	s.mu.Unlock()
	if ctl != nil && !ctl.Dead() {
		return ctl, nil
	}
	if ctl != nil {
		ctl.Close() // release the corpse; with the link merely half-open
		// this FIN/RST also nudges the board's slot release
	}

	ctl, err := s.dialLoop(ctx, s.opts.DialTCP)
	if err != nil {
		return nil, err
	}
	// Take the controller role: a lingering old slot forces the first
	// hellos to observer; re-hello (same connection) and wait out
	// the board's keepalive self-release window.
	info, terr := s.takeController(ctx, ctl)
	if terr != nil {
		ctl.Close()
		if errors.Is(terr, ErrControllerSlotHeld) {
			return nil, terr // self-contained verdict, no double wrap
		}
		return nil, fmt.Errorf("board %s: hello: %w", s.ref.MAC6, terr)
	}
	s.mu.Lock()
	s.ctl = ctl
	s.ctlUSB = false
	s.mu.Unlock()
	s.logf("board %s: controller warm connection up (fw=%s protocol_ver=%d)",
		s.ref.MAC6, info.FwBuild, info.ProtocolVer)
	return ctl, nil
}

// takeController drives the arbitration re-hello loop on an ALREADY
// OPEN connection — the loop Connect (TCP) and ConnectUSB (no-reset
// CDC) share verbatim: hello as the daemon; when the board still holds
// the old controller slot (role "observer"), re-hello the SAME
// connection every RetryWait through the whole ArbitrationWait
// window — the board's own keepalive self-releases a silently dead old
// slot (~17s) and the persistent re-hellos take it the moment it
// frees. Role "controller" answers immediately. A hello ERROR or a
// cancelled ctx answers at once (raw, no board wrap — the callers add
// their transport-flavored wrap); a full window of observer answers
// the ErrControllerSlotHeld verdict (self-contained, board-prefixed).
func (s *Supervisor) takeController(ctx context.Context, ctl Controller) (*replclient.HelloInfo, error) {
	slept := time.Duration(0)
	attempt := 0
	for {
		attempt++
		info, herr := ctl.Hello(false, s.name())
		if herr != nil {
			return nil, herr
		}
		if info.Role == "controller" {
			if attempt > 1 {
				s.logf("board %s: controller taken on re-hello %d after %v of the %v window (slot self-released — board keepalive)",
					s.ref.MAC6, attempt, slept.Round(time.Millisecond), s.opts.ArbitrationWait)
			}
			return info, nil
		}
		if slept >= s.opts.ArbitrationWait {
			break
		}
		d := s.opts.RetryWait
		if d <= 0 || d > s.opts.ArbitrationWait-slept {
			d = s.opts.ArbitrationWait - slept
		}
		if err := s.waitCtx(ctx, d); err != nil {
			return nil, err
		}
		slept += d
		if attempt == 1 {
			s.logf("board %s: hello forced observer (old slot not yet released) — re-helloing through the board's keepalive window (self-release ~17s; budget %v)",
				s.ref.MAC6, s.opts.ArbitrationWait)
		}
	}
	return nil, fmt.Errorf("board %s: %w (waited %v over %d re-hello attempts)",
		s.ref.MAC6, ErrControllerSlotHeld, slept.Round(time.Millisecond), attempt)
}

// waitCtx sleeps d through the Wait seam when injected (virtual-clock
// tests), else for real, aborting early when ctx ends.
func (s *Supervisor) waitCtx(ctx context.Context, d time.Duration) error {
	if s.opts.Wait != nil {
		return s.opts.Wait(d)
	}
	return sleepCtx(ctx, d)
}

// dialLoop retries the dial seam a bounded number of times
// (dialAttempts tries ≈ 3 × tcpConnectTimeout worst case, replacing the
// full-request-budget spin). A PERMANENT refusal — ErrNoDialEndpoint
// (no endpoint to dial) or ErrUSBDownloadMode (the reset dial's drain
// window shows the ROM download-mode banner; every reset open reboots
// the board again, download-mode)
// — fails immediately: no retry can help either shape.
func (s *Supervisor) dialLoop(ctx context.Context, dial func() (Controller, error)) (Controller, error) {
	var lastErr error
	for i := 0; i < dialAttempts; i++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("board %s: dial abandoned: %w", s.ref.MAC6, err)
		}
		ctl, err := dial()
		if err == nil {
			return ctl, nil
		}
		lastErr = err
		if i == 0 {
			s.logf("board %s: dial failed: %v", s.ref.MAC6, err)
		}
		if errors.Is(err, ErrNoDialEndpoint) || errors.Is(err, ErrUSBDownloadMode) {
			return nil, fmt.Errorf("board %s: %w", s.ref.MAC6, err)
		}
		if i == dialAttempts-1 {
			break
		}
		if err := s.waitCtx(ctx, s.opts.RetryWait); err != nil {
			return nil, fmt.Errorf("board %s: dial abandoned: %w", s.ref.MAC6, err)
		}
	}
	return nil, fmt.Errorf("board %s: dial failed after %d attempts: %w", s.ref.MAC6, dialAttempts, lastErr)
}

// SameLinkRetry reports whether err is the same-link-retry shape:
// the op's REPLY timed out (replclient.ErrOpTimeout) while the
// controller is still live — the frame is likely lost in transit, so
// the idempotent faces resend the SAME op once on the SAME connection
// instead of tearing down a healthy link. A dead-link verdict
// (replclient.ErrDead) never qualifies — that path redials.
func SameLinkRetry(err error, ctl Controller) bool {
	return ctl != nil && !ctl.Dead() && errors.Is(err, replclient.ErrOpTimeout)
}

// ConnectUSB is the on-demand fallback route: the CDC port opens
// WITHOUT resetting the board (the no-reset default — scripts, pins
// and boot_epoch ride untouched, first hello lands in milliseconds),
// then takes the controller slot through the SAME arbitration wait
// TCP Connect uses (a lingering old slot re-hellos through the
// ArbitrationWait window; a wedged slot answers ErrControllerSlotHeld
// WITHOUT any reboot). A warm link of our own is released around the
// dial: a warm USB link holds the tty's TIOCEXCL exclusive lock and is
// yielded-and-closed BEFORE the dial, while a warm TCP link is closed
// AFTER the dial succeeds but BEFORE the arbitration (its FIN frees
// the board-side controller slot in <1ms — arbitrating with it still open
// would wait out our OWN slot through the whole window: the
// self-deadlock). The second return value reports whether the
// board was actually rebooted: false on the no-reset path (and every
// refusal), true only when the ONE-SHOT reset fallback fired — a
// board whose port OPENED but whose hello went unresponsive (timeout,
// dead link, frame desync — never a held slot, a cancelled ctx, an
// unopenable port, or NoResetFallback) gets exactly ONE explicit
// reset dial (classifiedUSB: RTS pulse + drain window +
// download-mode classification). The caller discloses the reboot
// honestly (lease replies, board.transport events). See
// ConnectUSBNoReset for the same route with the fallback refused —
// the supervision/redial seam that never reboots.
func (s *Supervisor) ConnectUSB(ctx context.Context) (Controller, bool, error) {
	return s.connectUSB(ctx, false)
}

// ConnectUSBNoReset is the supervision/redial seam: the exact
// ConnectUSB semantics (no-reset CDC open, warm-link juggling,
// arbitration window) minus the one-shot reset fallback. When the
// no-reset open's hello goes unresponsive — the exact point where
// ConnectUSB fires its ONE explicit reset dial — this variant surfaces
// the honest unresponsive error instead: busy is not dead (the conn
// task may merely be queued behind a legal long eval), and a
// background redial must never be the one to reboot a busy board. The
// op path keeps its full ConnectUSB (fallback and all); callers opt
// into the strict discipline per call, independent of the supervisor
// option NoResetFallback.
func (s *Supervisor) ConnectUSBNoReset(ctx context.Context) (Controller, error) {
	ctl, _, err := s.connectUSB(ctx, true)
	return ctl, err
}

// connectUSB is the body shared by the USB connect family: ConnectUSB
// passes noReset=false (its behavior is byte-for-byte the historical
// one), ConnectUSBNoReset passes true — the flag only widens the
// strict no-reset refusal at the fallback decision point below; every
// other step (warm-link juggling, dial, arbitration, adoption) is
// identical for both faces.
func (s *Supervisor) connectUSB(ctx context.Context, noReset bool) (Controller, bool, error) {
	// A warm USB link holds the tty's TIOCEXCL exclusive lock: the CDC
	// open the dial below performs would fail EBUSY against our own
	// lock, so the warm USB link is yielded (observer hello — the
	// board cannot see a CDC close) and closed BEFORE dialing. A warm
	// TCP link is deliberately NOT touched here: its release must wait
	// until the dial proved the port actually opened.
	s.mu.Lock()
	old := s.ctl
	oldUSB := s.ctlUSB
	if old != nil && oldUSB {
		s.ctl = nil
		s.ctlUSB = false
	}
	s.mu.Unlock()
	if old != nil && oldUSB {
		s.yieldAndClose(old, oldUSB, "USB switch")
	}
	ctl, err := s.dialLoop(ctx, s.opts.DialUSB)
	if err != nil {
		// The port never opened (device gone, EBUSY, ctx cancelled):
		// no controller exists to recover — resetting a board whose
		// port the host cannot open is pure harm, so the fallback
		// never fires and the dial error surfaces verbatim. The warm
		// TCP link is untouched: its release below never ran.
		return nil, false, err
	}
	// A warm TCP controller holds the board-side controller slot until its FIN
	// lands: arbitrating with it still open waits out OUR OWN slot
	// through the whole ArbitrationWait (the self-deadlock). Detach it
	// under the lock and close it outside — AFTER the successful dial
	// (a failed dial kept it), BEFORE takeController — so the FIN
	// releases the slot (<1ms board-side) and the first hello is
	// granted controller. yieldAndClose still yields first when the
	// displaced link is a raced-in USB one.
	s.mu.Lock()
	old = s.ctl
	oldUSB = s.ctlUSB
	if old != nil {
		s.ctl = nil
		s.ctlUSB = false
	}
	s.mu.Unlock()
	if old != nil {
		s.yieldAndClose(old, oldUSB, "USB switch")
	}
	info, herr := s.takeController(ctx, ctl)
	if herr == nil {
		s.adoptUSB(ctl, "USB fallback swap")
		s.logf("board %s: USB no-reset connection up (fw=%s; board state preserved — no reboot)",
			s.ref.MAC6, info.FwBuild)
		return ctl, false, nil
	}
	ctl.Close() // the unresponsive or wedged link is dead weight
	if errors.Is(herr, ErrControllerSlotHeld) {
		// The board ANSWERED every hello (observer, not unresponsive):
		// a routing verdict, not a board death — never a reset reason.
		return nil, false, herr
	}
	if ctx.Err() != nil {
		return nil, false, herr // the caller gave up; say so verbatim
	}
	if noReset || s.opts.NoResetFallback || s.opts.DialUSBReset == nil {
		// The never-reboot seam (ConnectUSBNoReset), the strict
		// no-reset discipline, or no reset dialer wired at all (the
		// USB-less shape): surface the honest hello error.
		return nil, false, fmt.Errorf("board %s: usb hello: %w", s.ref.MAC6, herr)
	}
	// The fallback condition: the port opened but the board never
	// answered — one explicit reset dial, exactly once, never inside a
	// retry loop.
	s.logf("board %s: usb no-reset hello unresponsive (%v) — attempting the one-shot explicit reset fallback (the board will REBOOT)",
		s.ref.MAC6, herr)
	rctl, rerr := s.classifiedUSB()
	if rerr != nil {
		return nil, false, rerr // ErrUSBDownloadMode and friends are already wrapped
	}
	rinfo, rherr := s.takeController(ctx, rctl)
	if rherr != nil {
		rctl.Close()
		if errors.Is(rherr, ErrControllerSlotHeld) {
			return nil, false, rherr
		}
		return nil, false, fmt.Errorf("board %s: usb hello after reset fallback: %w", s.ref.MAC6, rherr)
	}
	s.adoptUSB(rctl, "USB fallback swap")
	s.logf("board %s: USB connection up after the one-shot reset fallback (board REBOOTED after unresponsive probe; fw=%s)",
		s.ref.MAC6, rinfo.FwBuild)
	return rctl, true, nil
}

// adoptUSB installs a freshly won USB controller as the warm link,
// yielding-and-closing whatever link it displaces (a live USB link
// yields the controller slot first — see yieldAndClose; a TCP close
// releases its own slot).
func (s *Supervisor) adoptUSB(ctl Controller, why string) {
	s.mu.Lock()
	old := s.ctl
	oldUSB := s.ctlUSB
	s.ctl = ctl
	s.ctlUSB = true
	s.mu.Unlock()
	if old != nil && old != ctl {
		s.yieldAndClose(old, oldUSB, why)
	}
}

// classifiedUSB is the explicit-reset USB dial seam (DialUSBReset)
// wrapped with download-mode classification. The drained bytes of
// the reset open's reboot window ride opts.BootCapture — the SAME tap
// the default reset dialer forwards into replclient's drain window
// (live read at dial time, per-open by contract), so for the dial's
// duration the wrapper chains classification IN FRONT of the caller's
// tap (the boot-banner stash still sees every byte; an injected fake
// serves its drain bytes through the same field). When the window
// carries the ROM download-mode banner the dial is refused with
// ErrUSBDownloadMode — the permanent family, so one reset open
// classifies, one refusal answers, and zero redials follow (each reset
// open reboots the board again; the 2026-11-22 incident rode ~19
// rounds before this). The swap is mutex-guarded: per-board dialing is
// serialized by the server's connectMu, and the guard keeps the shared
// field honest under any stray concurrent wiring; the tap itself fires
// on the dialing goroutine only.
func (s *Supervisor) classifiedUSB() (Controller, error) {
	s.mu.Lock()
	callerTap := s.opts.BootCapture
	saw := false
	s.opts.BootCapture = func(raw []byte) {
		if usbDownloadBanner(raw) {
			saw = true
		}
		if callerTap != nil {
			callerTap(raw)
		}
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.opts.BootCapture = callerTap
		s.mu.Unlock()
	}()
	ctl, err := s.opts.DialUSBReset()
	if saw {
		if ctl != nil {
			ctl.Close() // release the diagnosing open; only the RESET reboots the board
		}
		s.logf("board %s: usb drain window classified: ROM download mode — permanent refusal (one reset open, zero redial; recovery is host-side, see the USB download-mode runbook in the project KB)", s.ref.MAC6)
		return nil, fmt.Errorf("board %s: usb drain: %w", s.ref.MAC6, ErrUSBDownloadMode)
	}
	return ctl, err
}

// YieldUSBController voluntarily gives up a live USB controller link:
// the observer-role yield hello, then close, leaving the supervisor with
// nothing connected so the next touch dials the default TCP route into
// a free slot. Reports whether a USB controller was dropped. A TCP
// controller is left warm exactly as before — the board releases its
// slot on TCP close by itself, so there is nothing to yield and no
// reason to drop the warm route. Serves USB-transport lease release.
func (s *Supervisor) YieldUSBController() bool {
	s.mu.Lock()
	ctl := s.ctl
	if ctl == nil || !s.ctlUSB {
		s.mu.Unlock()
		return false
	}
	s.ctl = nil
	s.ctlUSB = false
	s.mu.Unlock()
	s.yieldAndClose(ctl, true, "USB lease release")
	return true
}

// TakeUSBController detaches a LIVE USB controller link WITHOUT
// closing it (the endpoint-drift carry-over): an endpoint
// rebuild whose fresh ref keeps the same USBPath can keep serving the
// very link the old seams built — no yield hello, no corpse close, and
// above all no CDC re-open (a re-open is a fresh dial the carried link
// makes pointless; on an unresponsive board it could even trip the
// one-shot reset fallback's reboot). Returns
// nil when the warm link is not a live USB controller; the caller
// pairs a non-nil take with AdoptUSBController on the fresh supervisor
// under its own serialization (the daemon's per-board connectMu), so
// the link never leaks between the two halves.
func (s *Supervisor) TakeUSBController() Controller {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctl == nil || s.ctl.Dead() || !s.ctlUSB {
		return nil
	}
	ctl := s.ctl
	s.ctl = nil
	s.ctlUSB = false
	return ctl
}

// AdoptUSBController installs a live USB controller as the warm link
// (the receiving half of the endpoint-drift carry-over — see
// TakeUSBController). A dead or nil controller is ignored (nothing to
// carry); the tappable identity, event handlers, and dial seams all
// live with the caller's per-board state, which is exactly why the
// same controller object can move between supervisors unharmed.
func (s *Supervisor) AdoptUSBController(ctl Controller) {
	if ctl == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctl.Dead() {
		return
	}
	s.ctl = ctl
	s.ctlUSB = true
}

// yieldAndClose closes one controller link — voluntarily yielding the
// controller slot FIRST when the link is a live USB connection: a
// TCP close is visible to the board (FIN/RST → slot release), but
// a closed CDC port is INVISIBLE to the board (no FIN analogue; the
// board's keepalive probes cannot fail against a detached CDC), so
// without the observer re-hello the USB session's slot stays wedged
// past the whole 25s arbitration window and every later TCP lease
// needs the headless-reopen ritual (measured live on the bench).
// Best-effort and short-bounded (hello is an immediate op):
// a failed or slow yield is logged honestly and never blocks the
// close — at worst the slot wedges as before, cleared by the next
// board reboot.
func (s *Supervisor) yieldAndClose(ctl Controller, usb bool, why string) {
	if ctl == nil {
		return
	}
	if usb && !ctl.Dead() {
		done := make(chan error, 1)
		go func() {
			_, err := ctl.Hello(true, s.name()+"-yield")
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				s.logf("board %s: USB controller yielded the controller slot (observer hello) before %s", s.ref.MAC6, why)
			} else {
				s.logf("board %s: USB yield before %s failed (%v) — closing anyway", s.ref.MAC6, why, err)
			}
		case <-time.After(usbYieldBound):
			s.logf("board %s: USB yield before %s did not answer within %v — closing anyway", s.ref.MAC6, why, usbYieldBound)
		}
	}
	ctl.Close()
}

// Client returns the live controller, or nil when not connected.
func (s *Supervisor) Client() Controller {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctl != nil && s.ctl.Dead() {
		return nil
	}
	return s.ctl
}

// ClientIsUSB reports whether the live warm controller is the CDC
// link: exactly the connection the reconcile's observer lane reuses
// verbatim (the tty holds TIOCEXCL — an independent open of the same
// device would fail EBUSY, and re-helloing the controller would
// demote it). A TCP warm link, a dead link, or no link at all answers
// false, sending the reconcile to its own temporary CDC connection.
func (s *Supervisor) ClientIsUSB() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ctl != nil && !s.ctl.Dead() && s.ctlUSB
}

// Transport reports the CURRENT ACTUAL controller route:
// "tcp" or "usb" for the live warm link, "" when nothing is connected —
// never the preferred route, the one in hand (a USB-leased board's
// later ops ride that USB controller up to release, whatever the
// default route would dial). board_status/list_boards surface it.
func (s *Supervisor) Transport() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctl == nil || s.ctl.Dead() {
		return ""
	}
	if s.ctlUSB {
		return "usb"
	}
	return "tcp"
}

// op runs one op over the warm connection. A reply timeout
// on a LIVE link resends the SAME op once on the SAME connection — the
// supervisor's internal ops (script.list / diag.pins / wifi.status /
// session sweeps) are idempotent reads or namespace resets, all safe to
// resend; tearing down a healthy link over one lost frame was the
// timeout→redial→25s-arbitration spiral's root. A dead-link verdict
// (ErrDead) still tears down and redials exactly as before.
func (s *Supervisor) op(ctx context.Context, op string, args map[string]any) (map[string]any, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		ctl, err := s.Connect(ctx)
		if err != nil {
			return nil, err
		}
		res, err := ctl.Op(ctx, op, args)
		if err == nil {
			return res, nil
		}
		if SameLinkRetry(err, ctl) {
			s.logf("board %s: op %s reply timed out with the link alive — resending once on the same link (a reply timeout is not a link-death verdict)", s.ref.MAC6, op)
			res, err = ctl.Op(ctx, op, args)
			if err == nil {
				return res, nil
			}
		}
		lastErr = err
		if !errors.Is(err, replclient.ErrDead) {
			return nil, err
		}
		s.logf("board %s: op %s hit dead link (%v) — redialing once", s.ref.MAC6, op, err)
		s.mu.Lock()
		if s.ctl == ctl {
			s.ctl.Close()
			s.ctl = nil
		}
		s.mu.Unlock()
	}
	return nil, fmt.Errorf("board %s: %s after redial: %w", s.ref.MAC6, op, lastErr)
}

// TeardownSession runs session.reset{session} on the board: the fw
// releases that session's resident scripts AND its pins to safe state
// (input/high-Z), returning how many scripts stopped.
func (s *Supervisor) TeardownSession(ctx context.Context, session int) (stopped int64, err error) {
	res, err := s.op(ctx, "session.reset", map[string]any{"session": int64(session)})
	if err != nil {
		return 0, err
	}
	n, _ := res["stopped"].(int64)
	s.logf("board %s: session.reset(%d) stopped=%d", s.ref.MAC6, session, n)
	return n, nil
}

// LeaseTeardown implements lease.TeardownFunc over this Supervisor:
// every namespace in sessions (holder session, then the eval namespace
// 0 — lease.teardownNamespaces order) is reset in order; the first
// error aborts (a dead link fails them all — retry via Resync/redial).
func (s *Supervisor) LeaseTeardown(ctx context.Context, boardMAC6, holder string, sessions []int) error {
	for _, sess := range sessions {
		if _, err := s.TeardownSession(ctx, sess); err != nil {
			return fmt.Errorf("board %s: lease teardown (holder %s, namespace %d): %w",
				boardMAC6, holder, sess, err)
		}
	}
	return nil
}

// Close drops the warm connection (TCP close releases the board's
// controller slot by itself). A live USB controller link yields the
// slot first — the board cannot see a CDC close (yieldAndClose).
func (s *Supervisor) Close() {
	s.mu.Lock()
	ctl := s.ctl
	usb := s.ctlUSB
	s.ctl = nil
	s.ctlUSB = false
	s.mu.Unlock()
	if ctl != nil {
		s.yieldAndClose(ctl, usb, "supervisor close")
	}
}

// sleepCtx waits d, aborting early when ctx ends (RetryWait==0 returns
// immediately — the test seam).
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
