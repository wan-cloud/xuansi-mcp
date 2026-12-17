package server

// usb_verbatim_test.go — the USB dial-failure face's verbatim
// exemption, narrowed to the authored sentinels (the watchdog batch's
// final re-review, head carried item): a ConnectUSB failure crosses
// VERBATIM only when its chain is one of the two authored sentinels —
// ErrUSBDownloadMode (the download-mode runbook) or
// ErrControllerSlotHeld (the slot-held coaching) — the wrap text then
// being the agent-facing refusal it was authored to be. Every other
// cerr is the dial machinery's machine chain ("board %s: dial failed
// after %d attempts: replclient: open /dev/...") and routes through
// the COMPOSED face instead: the agent sentence on the Msg, the raw
// chain on the daemon log, class unreachable preserved. The lease
// site's download-mode verbatim leg is pinned by
// TestLeaseSurfacesDownloadModeCoach (downloadmode_test.go); this file
// adds the machine legs (lease + redial) and the redial site's
// sentinel leg.

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xuansi/internal/board"
	"xuansi/internal/discover"
	"xuansi/internal/replclient"
	"xuansi/internal/testutil"
)

// usbDownloadBanner is the ROM download-mode drain window's signature
// bytes (the same five lines the board package's fixture carries — the
// incident capture, CRLF ends included; a local copy because test
// fixtures do not cross packages).
var usbDownloadBanner = []byte(
	"ESP-ROM:esp32s3-20210327\r\n" +
		"Build:Mar 27 2021\r\n" +
		"rst:0x15 (USB_UART_CHIP_RESET),boot:0x0 (DOWNLOAD(USB/UART0))\r\n" +
		"Saved PC:0x40041a76\r\n" +
		"waiting for download\r\n")

// newUSBDialFaceEnv builds the USB-dial-failure world over one
// USB-only board (no TCP face — every crossing is the CDC dial, the
// startup audit refuses fast and leaves no warm link): the USB seams
// are the test's script. usbDial serves the no-reset open; usbReset
// serves the one-shot reset fallback's open, its drain callback firing
// the BootCapture tap the production reset dialer fires (banner
// classification rides it). The server log is captured and exposed —
// the composed face demotes the machine chain there.
func newUSBDialFaceEnv(t *testing.T, usbDial func() (board.Controller, error), usbReset func(drain func([]byte)) (board.Controller, error)) (*Server, *sockClient, func() []string) {
	t.Helper()
	reg := discover.NewRegistry(nil, nil,
		discover.WithUSB(func(ctx context.Context) ([]discover.Board, error) {
			return []discover.Board{{
				MAC6: "97c1ac", Sources: []string{discover.SourceUSB},
				USBPath: "/dev/serial/by-id/usb-FAKE-if00",
			}}, nil
		}),
		discover.WithMDNS(func(ctx context.Context) ([]discover.Board, error) { return nil, nil }),
	)
	sock := filepath.Join(testutil.ShortSockDir(t), "d.sock")
	srvLog, logGet := newSeatLogf(t, "srv: ")
	var sup *board.Supervisor
	srv, err := New(Opts{
		SockPath:         sock,
		Registry:         reg,
		GraceTTL:         10 * time.Second,
		RefreshInterval:  -1,
		AuditTimeout:     200 * time.Millisecond, // the startup audit's dead TCP dial must not pin connectMu
		Log:              srvLog,
		DisableProvision: true,
		VaultDir:         filepath.Join(testutil.ShortSockDir(t), "vault"),
		NewSupervisor: func(ref board.BoardRef) *board.Supervisor {
			sup = board.NewSupervisor(ref, board.SupOpts{
				Log:       newTestLogf(t, "sup: "),
				RetryWait: time.Millisecond,
				DialTCP: func() (board.Controller, error) {
					return nil, fmt.Errorf("no tcp endpoint (usb-only board)")
				},
				DialUSB: usbDial,
				DialUSBReset: func() (board.Controller, error) {
					return usbReset(func(raw []byte) {
						if tap := sup.Opts().BootCapture; tap != nil {
							tap(raw)
						}
					})
				},
			})
			return sup
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	awaitSweep(t, srv.reg, 1)
	return srv, dialSock(t, sock), logGet
}

// machineRefusalDial is the no-reset CDC dial seam that always refuses
// with the dial machinery's host-path chain — the production flavor of
// a CDC port the host cannot open.
func machineRefusalDial() func() (board.Controller, error) {
	return func() (board.Controller, error) {
		return nil, fmt.Errorf("replclient: open /dev/ttyACM0: no such file or directory")
	}
}

// healthyResetDial is the reset fallback's seam when the test never
// expects to reach it: a plain healthy fake.
func healthyResetDial(drain func([]byte)) (board.Controller, error) {
	return newFakeCtl(), nil
}

// callReply sends one request and decodes the reply into the typed
// Reply — the RPCError the CLI/MCP seat renders brackets from, so the
// bracket assertions read the real wire error, not the map view.
func callReply(t *testing.T, c *sockClient, id int64, req map[string]any) *Reply {
	t.Helper()
	req["id"] = id
	c.send(req)
	c.conn.SetDeadline(time.Now().Add(recvDeadline))
	var rep Reply
	if err := ReadMsg(c.conn, &rep); err != nil {
		t.Fatalf("recv typed reply: %v", err)
	}
	c.conn.SetDeadline(time.Now().Add(recvDeadline))
	return &rep
}

// assertComposedUSBDialFailure pins the composed face's wire shape at
// either USB dial site: class unreachable (the class vocabulary is
// frozen), the agent sentence on the Msg (the op that failed, the
// cause taxonomy, the never-seen contact clause, the lease word, the
// retry coaching), the structured fields riding the reply — and NO
// machine-chain vocabulary anywhere the seat reads. The raw chain
// lands on the daemon log instead.
func assertComposedUSBDialFailure(t *testing.T, rep *Reply, logGet func() []string, opName string) {
	t.Helper()
	if rep.Error == nil {
		t.Fatalf("reply carried no error: %+v", rep)
	}
	if rep.Error.Class != "unreachable" {
		t.Fatalf("class = %q, want unreachable — the class vocabulary is preserved (%+v)", rep.Error.Class, rep.Error)
	}
	if rep.Error.Cause != "dial failed" {
		t.Fatalf("cause = %q, want dial failed (%+v)", rep.Error.Cause, rep.Error)
	}
	if rep.Error.LeaseState != "held" {
		t.Fatalf("lease_state = %q, want held — the failed lease stays with its holder (%+v)", rep.Error.LeaseState, rep.Error)
	}
	msg := rep.Error.Msg
	for _, want := range []string{
		opName + " failed",
		"cause: dial failed",
		"never seen by this daemon",
		"lease held",
		"retry shortly",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("msg = %q, want the composed agent sentence to contain %q", msg, want)
		}
	}
	// the brackets the CLI/MCP seat renders from the same fields
	for _, bracket := range []string{"[cause: dial failed]", "[lease: held]"} {
		if !strings.Contains(rep.Error.Error(), bracket) {
			t.Errorf("error text = %q, want the %s bracket", rep.Error.Error(), bracket)
		}
	}
	// the machine chain never reaches the seat
	for _, leak := range []string{"/dev/", "replclient:", "dial failed after"} {
		if strings.Contains(msg, leak) {
			t.Errorf("msg leaks the machine chain (%q): %q", leak, msg)
		}
		if strings.Contains(rep.Error.Error(), leak) {
			t.Errorf("error text leaks the machine chain (%q): %q", leak, rep.Error.Error())
		}
	}
	// the raw chain is daemon-log material: it landed there
	chained := false
	for _, l := range logGet() {
		if strings.Contains(l, "/dev/ttyACM0") && strings.Contains(l, "replclient: open") {
			chained = true
		}
	}
	if !chained {
		t.Errorf("the raw dial chain never reached the daemon log (log lines: %d)", len(logGet()))
	}
}

// TestUSBDialMachineChainComposesOnLease: lease{transport:"usb"} whose
// ConnectUSB fails with the dial machinery's machine chain — the Msg
// is the composed agent sentence (never the host device path, never
// the replclient vocabulary), the structured fields ride the reply,
// and the raw chain lands on the daemon log. The lease stays held.
func TestUSBDialMachineChainComposesOnLease(t *testing.T) {
	_, c, logGet := newUSBDialFaceEnv(t, machineRefusalDial(), healthyResetDial)

	rep := callReply(t, c, 1, map[string]any{"type": "lease", "board": "97c1ac", "holder": "u1", "transport": "usb"})
	assertComposedUSBDialFailure(t, rep, logGet, "usb lease")
}

// TestUSBDialMachineChainComposesOnRedial: the warmController usb
// redial site (a cold dial under an explicit-usb pin) failing with the
// machine chain composes the same face — the requested op's sentence
// ("eval failed"), never the machine chain.
func TestUSBDialMachineChainComposesOnRedial(t *testing.T) {
	_, c, logGet := newUSBDialFaceEnv(t, machineRefusalDial(), healthyResetDial)

	// the lease's own dial failed (composed face, the lease site) —
	// the lease row and the explicit-usb pin survive it, so the next
	// eval crosses warmController's cold usb redial path
	if rep := callReply(t, c, 1, map[string]any{"type": "lease", "board": "97c1ac", "holder": "u1", "transport": "usb"}); rep.Error == nil {
		t.Fatalf("the machine-chain usb lease unexpectedly succeeded: %+v", rep)
	}

	rep := callReply(t, c, 2, map[string]any{"type": "eval", "board": "97c1ac", "holder": "u1", "code": "return 1"})
	assertComposedUSBDialFailure(t, rep, logGet, "eval")
}

// TestUSBDialAuthoredSentinelStaysVerbatimOnRedial: the redial site's
// sentinel leg — a ConnectUSB failure whose chain is
// ErrUSBDownloadMode crosses VERBATIM: the runbook coach reaches the
// seat's Msg (the authored refusal it is), the usb redial wrap naming
// the site, class unreachable preserved.
func TestUSBDialAuthoredSentinelStaysVerbatimOnRedial(t *testing.T) {
	unresponsive := newFakeCtl()
	unresponsive.markDead() // the port opens; the app never answers
	dl := newFakeCtl()
	_, c, _ := newUSBDialFaceEnv(t,
		func() (board.Controller, error) { return unresponsive, nil },
		func(drain func([]byte)) (board.Controller, error) {
			drain(usbDownloadBanner)
			return dl, nil
		})

	// the lease refuses on the same authored sentinel (the
	// downloadmode_test.go pin covers this site's shape)
	if rep := callReply(t, c, 1, map[string]any{"type": "lease", "board": "97c1ac", "holder": "u1", "transport": "usb"}); rep.Error == nil {
		t.Fatalf("the download-mode usb lease unexpectedly succeeded: %+v", rep)
	}

	rep := callReply(t, c, 2, map[string]any{"type": "eval", "board": "97c1ac", "holder": "u1", "code": "return 1"})
	if rep.Error == nil {
		t.Fatalf("the download-mode redial unexpectedly succeeded: %+v", rep)
	}
	if rep.Error.Class != "unreachable" {
		t.Fatalf("class = %q, want unreachable (%+v)", rep.Error.Class, rep.Error)
	}
	msg := rep.Error.Msg
	for _, want := range []string{
		"usb redial",
		"see the USB download-mode runbook in the project KB",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("msg = %q, want the authored verbatim refusal to contain %q", msg, want)
		}
	}
	if strings.Contains(msg, "eval failed (cause:") {
		t.Errorf("msg = %q — the authored sentinel must cross verbatim, not the composed sentence", msg)
	}
}

// TestUSBDialAuthoredSentinelDetection: the sentinel-conditional's
// unit face — both authored sentinels (and their wraps) qualify; the
// dial machinery's machine chains do not.
func TestUSBDialAuthoredSentinelDetection(t *testing.T) {
	wrappedDownload := fmt.Errorf("board 97c1ac: usb drain: %w", board.ErrUSBDownloadMode)
	wrappedSlot := fmt.Errorf("board 97c1ac: %w (waited 16.9s over 4 re-hello attempts)", board.ErrControllerSlotHeld)
	for _, err := range []error{board.ErrUSBDownloadMode, wrappedDownload, board.ErrControllerSlotHeld, wrappedSlot} {
		if !usbDialAuthored(err) {
			t.Errorf("err = %v, want the authored-sentinel verdict", err)
		}
	}
	machine := fmt.Errorf("board 97c1ac: dial failed after 3 attempts: replclient: open /dev/ttyACM0: no such file or directory")
	if usbDialAuthored(machine) {
		t.Errorf("err = %v, want the machine chain to NOT qualify as authored", machine)
	}
	if usbDialAuthored(fmt.Errorf("board 97c1ac: usb hello: %w", replclient.ErrOpTimeout)) {
		t.Errorf("err = %v, want the unresponsive-hello chain to NOT qualify as authored", machine)
	}
}
