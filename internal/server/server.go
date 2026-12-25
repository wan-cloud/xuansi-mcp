package server

// server.go — the daemon side of the internal API: the unix listener,
// the per-connection loops (one reader dispatching requests, one writer
// serializing replies + event pushes), the lease gating with holder
// semantics (bind / adopt / agent-gone), the per-board event taps that
// fan board events out to watchers, and the daemon lifecycle (initial
// discovery sweep + startup orphan audit, refresh loop, graceful
// Close). The wire contract lives in proto.go.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"xuansi/internal/board"
	"xuansi/internal/creds"
	"xuansi/internal/discover"
	"xuansi/internal/instancelock"
	"xuansi/internal/la"
	"xuansi/internal/lease"
	"xuansi/internal/ota"
	"xuansi/internal/paths"
	"xuansi/internal/replclient"
)

// Defaults (overridable through Opts; see also proto.go's contract).
const (
	defaultRefreshInterval = 30 * time.Second // discovery re-sweep cadence
	defaultAuditTimeout    = 20 * time.Second // per-board startup orphan audit bound
	defaultTeardownTimeout = 30 * time.Second // board-side lease teardown bound
	defaultRequestTimeout  = 60 * time.Second // one request's total budget

	// DefaultNoiseHandshakeTimeout bounds a board Noise dial's wait for
	// handshake message 2: 5s, mirroring the board responder's own
	// handshake budget — neither side can hang the other. The expiry is
	// a plain handshake failure, never a key verdict.
	DefaultNoiseHandshakeTimeout = 5 * time.Second
	// fsFileMax is the daemon's chunk size on the board's chunked fs
	// transport (the 16KB→64KB chunk raise). The fw's fs-layer cap
	// XS_FILE_MAX is 65526B, but the WIRE-realizable single-op max —
	// measured on the v7 build d42a07d — is 65482B for fs.write
	// and ~65472B for fs.write_part (op framing overhead 43–53B), so
	// the daemon chunks at the write_part-safe bound 65472: one size
	// serves both the single-shot fs.write and every fs.write_part
	// (this is the protocol-page number). One fs.write / fs.write_part
	// / fs.read_part carries at most this many bytes; fs_write payloads
	// above it (and every VERIFIED write, sha256 key present) ride
	// fs.write_part × N + one sha256-verifying
	// fs.write_commit, transparent to internal-API clients (the request
	// type and reply shape are unchanged).
	fsFileMax = 65472
	// fsReadMax is the READ window on the chunked read face for
	// protocol_ver>=7 boards: the fw's fs.read_part caps the REPLY
	// frame at 32640B (board-caught during a live smoke — the
	// write chunk and the read window are different axes: a 65472B
	// read window drew "len 65472 too large for reply frame (max
	// 32640)"). hFsRead walks files in windows of this size on v7-era
	// boards; fsReadWindow clamps pre-v7 boards down.
	fsReadMax = 32640
	// fsReadMaxPreV7 is the READ window for protocol_ver<7 boards
	// (fw 0.4.0 = pv6 — Board #1 in the field): the pre-v7 fw caps
	// fs.read_part's len argument at 16384B, so a 32640 window draws
	// "api: chunk too large (32640 > 16384 bytes)" on ANY fs_read,
	// regardless of file size — the field finding (source-corroborated
	// against the v6 fw's read gate): every fs_read on a 0.4.0 board
	// died at the daemon's old fixed window.
	fsReadMaxPreV7 = 16384
	// outboundQ is the per-connection event/reply buffer. A full queue
	// drops an incoming EVENT (fire-and-forget, the fw's tap style); a REPLY
	// evicts the oldest queued event — or, in the all-replies wedge of
	// a pipelining client that stopped reading, waits boundedly and
	// then evicts the oldest queued reply, logged and counted (the
	// delivery policy, proto.go). Nothing ever stalls under wmu.
	outboundQ = 256
	// defaultReplyWait bounds how long a reply waits for a wedged
	// all-replies queue to drain before the logged oldest-reply
	// eviction; replyWaitPoll is the wmu-RELEASED poll cadence during
	// that wait (the writer drains without wmu, so the wait is safe).
	defaultReplyWait = 1 * time.Second
	replyWaitPoll    = 2 * time.Millisecond
)

// errUnreachable wraps dial/hello failures for the error taxonomy.
var errUnreachable = errors.New("board unreachable")

// errSourceGone is the fast-fail refusal's sentinel: the
// registry's CURRENT snapshot carries no live source for the board —
// every discovery face lost it (unplugged, off-WiFi; the entry is
// last-known only). A board-touching op refused with it dialed NOTHING.
var errSourceGone = errors.New("no live discovery source (all sources gone — last-known entry only; refresh discovery, check cable/WiFi)")

// boardErr marks a board-touching failure with the board it belongs to,
// so toRPC can attach the board-pathology fields (cause +
// last_seen_age_ms + lease_state) and compose the agent-facing Msg
// (spec §6.2). It renders as the wrapped error and unwraps to it; the
// wrap site is the transport chokepoints (warmController, the op
// stream paths), never the board-answered OpErrors. op names the
// crossing (boardOpStream's stamp — the composed sentence's subject;
// "" = an unnamed crossing, rendered "request"). verbatim marks wraps
// whose text is ALREADY the agent-facing message — the authored
// refusal coaching at the source-gone/download-mode/ota-read sites:
// toRPC keeps that text as Msg verbatim instead of composing over it
// (the coach is the message; composing would bury it).
type boardErr struct {
	mac6     string
	op       string
	verbatim bool
	err      error
}

func (e *boardErr) Error() string { return e.err.Error() }
func (e *boardErr) Unwrap() error { return e.err }

// boardFail wraps err (nil-safe) as mac6's board-touching failure —
// the machine-chain shape: toRPC composes the agent sentence over it
// (the raw chain goes to the daemon log).
func (s *Server) boardFail(mac6 string, err error) error {
	if err == nil {
		return nil
	}
	var be *boardErr
	if errors.As(err, &be) {
		return err // already wrapped — never double-wrap
	}
	return &boardErr{mac6: mac6, err: err}
}

// boardFailVerbatim is boardFail for wraps whose text is the authored
// agent-facing refusal (source-gone coaching, the download-mode
// runbook, the OTA read-face coach): the Msg crosses verbatim, the
// pathology fields still attach. The wrap is a FRESH outer boardErr
// that shadows any inner one (toRPC's errors.As reads the outermost
// wrap): the full chained text — a later coach sentence over a
// machine refusal, hOtaStatus's read-face shape — stays the message;
// the original error value is never mutated (the shared-value
// discipline).
func (s *Server) boardFailVerbatim(mac6 string, err error) error {
	if err == nil {
		return nil
	}
	return &boardErr{mac6: mac6, verbatim: true, err: err}
}

// usbDialAuthored reports whether a ConnectUSB failure's chain is one
// of the two authored sentinels — board.ErrUSBDownloadMode (the
// download-mode runbook) or board.ErrControllerSlotHeld (the slot-held
// coaching): those wraps cross verbatim (boardFailVerbatim — the
// authored text IS the agent-facing refusal). Every other cerr is the
// dial machinery's machine chain ("board %s: dial failed after %d
// attempts: replclient: open /dev/...") and routes through the
// composed face instead.
func usbDialAuthored(cerr error) bool {
	return errors.Is(cerr, board.ErrUSBDownloadMode) || errors.Is(cerr, board.ErrControllerSlotHeld)
}

// boardFailOp stamps the crossing's op name onto an existing (or
// fresh) board-touching failure — boardOpStream's exit stamp, so the
// composed sentence names the op that failed ("eval failed", not
// "request failed"). Copy-on-stamp (the copy-on-annotate discipline):
// the original error value is shared property (a cached refusal, an
// errors.Join limb) — the stamp is per-crossing on a fresh copy.
func (s *Server) boardFailOp(mac6, op string, err error) error {
	if err == nil {
		return nil
	}
	var rpc *RPCError
	if errors.As(err, &rpc) {
		return err // pre-shaped wire error (the seat-window busy refusal at the seam): already agent-facing — verbatim, no stamp
	}
	var be *boardErr
	if errors.As(err, &be) {
		if be.op != "" || be.mac6 != mac6 {
			return err // already stamped (or a foreign board's) — never re-wrap
		}
		cp := *be
		cp.op = op
		return &cp
	}
	return &boardErr{mac6: mac6, op: op, err: err}
}

// lastSeenAgeMS reports milliseconds since the daemon's last protocol
// crossing with the board (-1 when it never crossed one, honestly —
// a board never touched has no age to report, only absence).
func (s *Server) lastSeenAgeMS(mac6 string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	db, ok := s.sups[mac6]
	if !ok || db.lastSeen.IsZero() {
		return -1
	}
	return time.Since(db.lastSeen).Milliseconds()
}

// boardOpCause maps a board-touching failure onto the four-value cause
// taxonomy (the route taxonomy): source gone / dial failed / link dead /
// arbitration. Timeouts and other link-crossing failures that fit none
// of the first three report "link dead" — the op could not complete
// over the link and the daemon will re-establish it; the msg carries
// the precise story.
func boardOpCause(err error) string {
	switch {
	case errors.Is(err, errSourceGone):
		return "source gone"
	case errors.Is(err, board.ErrControllerSlotHeld):
		return "arbitration"
	case errors.Is(err, replclient.ErrDead):
		return "link dead"
	case errors.Is(err, errUnreachable):
		return "dial failed"
	default:
		return "link dead"
	}
}

// rebootNote is the classified reboot verdict around a failed
// board-touching op: the supervision seat (re-sight window, connection
// monitor) compares the board's boot identity across the failure —
// Rebooted true with the reset reason and the epoch move is the story
// the agent-facing sentence then speaks (scripts were killed, the
// watchdog coaching pointer); a nil note is "no reboot evidence
// classified" and the plain cause/lease sentence speaks instead.
type rebootNote struct {
	Rebooted    bool
	ResetReason string
	PrevEpoch   int64
	NewEpoch    int64
}

// leaseStateOf reports the op-failure moment's lease word for mac6:
// "held" (a live lease), "grace" (the holder is gone, board state
// kept), or "none" — the same Snapshot view the holder gate reads.
func (s *Server) leaseStateOf(mac6 string) string {
	for _, ls := range s.leases.Snapshot() {
		if ls.Board != mac6 {
			continue
		}
		if ls.GraceDeadline.IsZero() {
			return "held"
		}
		return "grace"
	}
	return "none"
}

// lastSeenText renders a last-seen age for the composed failure
// sentence's contact clause: a compact human duration ("412ms",
// "14.7s", "3.2m", "1.4h"). The never-crossed marker (-1) renders
// through lastSeenClause's own sentence, never as a duration.
func lastSeenText(ageMS int64) string {
	if ageMS < 0 {
		return "never" // unreachable from the clause's callers; kept honest for stray ones
	}
	d := time.Duration(ageMS) * time.Millisecond
	switch {
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	case d < time.Minute:
		return fmt.Sprintf("%.1fs", d.Seconds())
	case d < time.Hour:
		return fmt.Sprintf("%.1fm", d.Minutes())
	default:
		return fmt.Sprintf("%.1fh", d.Hours())
	}
}

// lastSeenClause renders the composed failure sentence's contact half:
// the crossing age when the daemon has crossed the board, "never seen
// by this daemon" when it never has (-1) — a clean never-seen sentence
// (the old shape interpolated the marker into the duration slot and
// read "last seen never ago"). The composed face surfaces this clause
// on every non-verbatim boardErr reply.
func lastSeenClause(ageMS int64) string {
	if ageMS < 0 {
		return "never seen by this daemon"
	}
	return fmt.Sprintf("last seen %s ago", lastSeenText(ageMS))
}

// agentFail composes the agent-facing failure for a failed
// board-touching op: an RPCError (class "server") whose Msg is a
// sentence the agent can act on — the plain shape (cause taxonomy +
// last-seen age + lease word + retry coaching) or, when note carries a
// classified reboot, the reboot shape (reset reason, epoch move,
// scripts-killed + the lua_boundaries #9 coaching pointer). The raw Go
// chain is daemon-log material only — it goes to s.logf, never into
// Msg. The structured fields (cause, last_seen_age_ms, lease_state,
// and the reboot triple when note != nil) ride the RPCError for the
// seat's structured reading. nil-safe on err (boardFail's contract).
func (s *Server) agentFail(mac6, op string, err error, note *rebootNote) error {
	if err == nil {
		return nil
	}
	cause := boardOpCause(err)
	lease := s.leaseStateOf(mac6)
	age := s.lastSeenAgeMS(mac6)
	if note != nil {
		s.logf("server: board %s %s failed — rebooted (reset=%s, boot_epoch %d→%d): %v",
			mac6, op, note.ResetReason, note.PrevEpoch, note.NewEpoch, err)
	} else {
		s.logf("server: board %s %s failed (cause: %s): %v", mac6, op, cause, err)
	}
	e := &RPCError{
		Class:         "server",
		Cause:         cause,
		LastSeenAgeMS: &age,
		LeaseState:    lease,
	}
	if note != nil {
		e.Msg = fmt.Sprintf("board %s: %s failed — board rebooted during the op (reset=%s, boot_epoch %d→%d); lease %s; scripts were killed; busy loops starve the VM watchdog (xuansi_abi_reference lua_boundaries #9)",
			mac6, op, note.ResetReason, note.PrevEpoch, note.NewEpoch, lease)
		rb, epoch := note.Rebooted, note.NewEpoch // copied: the reply owns its values, not the caller's note
		e.Rebooted = &rb
		e.ResetReason = note.ResetReason
		e.BootEpoch = &epoch
	} else {
		e.Msg = fmt.Sprintf("board %s: %s failed (cause: %s; %s); lease %s; retry shortly",
			mac6, op, cause, lastSeenClause(age), lease)
	}
	return e
}

// afterFunc is the idle-exit timer seam (production: time.AfterFunc;
// tests swap it to capture and fire the arming deterministically).
var afterFunc = time.AfterFunc

// ErrAlreadyListening is the bind protocol's spawn-race sentinel: the dial probe
// found a live daemon owning the socket. The loser of a launcher spawn
// race (or a deliberate double start) is a harmless no-op — serve.go
// keys its exit-0 "leaving" path on this; the wrapped error still
// names the socket path.
var ErrAlreadyListening = errors.New("server: another daemon is already listening")

// USBTransportNote is the USB-route disclosure carried by every USB
// lease whose connect actually REBOOTED the board — the one-shot
// reset fallback after an unresponsive no-reset open (the daemon's
// auto-fallback or the explicit transport:"usb"): running scripts
// were killed, and the honest rebooted:true rides the same reply. It
// rides the lease reply (key "transport_note"), the daemon log, and
// the CLI's stdout — the anti-silent-reboot rule.
const USBTransportNote = "USB route: the board did not answer the no-reset CDC open, so the one-shot reset fallback REBOOTED it (running scripts were killed); when a TCP source is live again the next default lease upgrades back to TCP"

// USBNoResetNote is the USB-route disclosure for a USB-route lease whose
// CDC open did NOT reboot the board — the no-reset default: the
// board's live device session, running scripts, pin claims and
// boot_epoch all survive the connect (rebooted:false in the same
// reply). Only an unresponsive board ever trips the reset fallback
// (then disclosed via USBTransportNote instead).
const USBNoResetNote = "USB route (no reset): the CDC open did not reboot the board — running scripts, pins and boot_epoch are preserved; only an unresponsive board triggers the one-shot reset fallback (then disclosed as rebooted:true)"

// USBWarmNote is the USB-route disclosure for a USB-route lease that found
// the USB controller ALREADY warm: no new open at all — the board
// keeps the device session the earlier open created.
const USBWarmNote = "USB route (already connected): riding the existing CDC session — this lease opened nothing and rebooted nothing"

// DefaultSockPath is the daemon socket: $XDG_RUNTIME_DIR/xuansi/daemon.sock,
// falling back to /tmp/xuansi-daemon.sock when XDG_RUNTIME_DIR is unset
// (e.g. a systemd unit without the env, or a manual run). Resolution
// lives in internal/paths (per-OS; this delegation is byte-identical
// on Linux).
func DefaultSockPath() string {
	return paths.SockPath()
}

// defaultBoardsFile is the zero-config boards.conf location.
func defaultBoardsFile() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "xuansi", "boards.conf")
}

// Opts parameterize the Server; zero values get the defaults above.
type Opts struct {
	SockPath string // default DefaultSockPath()
	GraceTTL time.Duration
	// BoardsFile feeds the alias, pin and conf-model maps when Registry
	// is nil (default: user config dir xuansi/boards.conf; missing
	// file = zero-config). The same resolved path is handed to that
	// registry as the file the alias write face edits (boards_alias /
	// boards_unalias): what they write is what the next start reads.
	BoardsFile string
	// Registry injects a pre-built registry (tests); nil = built from
	// BoardsFile.
	Registry *discover.Registry
	// RefreshInterval: 0 → 30s; < 0 disables the background loop (the
	// initial sweep still runs — unless DisableDiscovery stands the
	// whole discovery face down: then neither runs).
	RefreshInterval time.Duration
	// DisableDiscovery stands all board discovery down: no initial
	// sweep in the startup audit (no USB by-id scan, no mDNS browse)
	// and no background refresh loop. The registry then holds only
	// what pins seed: boards.conf pin entries still materialize (New
	// pins them at construction, outside Refresh — Refresh is their
	// usual materializer), and the runtime boards_pin RPC keeps
	// working (Pin touches no discover face). For hermetic daemons
	// (tests, mock seats) that must never touch real boards; the
	// serve flag --no-discovery / env XUANSI_NO_DISCOVERY set it.
	DisableDiscovery bool
	// KeepaliveInterval, when positive, arms the warm-controller
	// keepalive loop: while a board holds a live controller
	// and no op crossed it within the interval, the loop sends one
	// bounded ping so last_seen measures the BOARD's reachability, not
	// the agent's activity (the earlier board run: 113s stale through
	// an idle wifi
	// scan), and a link-DEAD verdict closes the corpse promptly — on
	// USB CDC the board's own probes cannot fail a detached link, so
	// without this a silently dead controller sits warm forever. A ping
	// TIMEOUT (board busy behind a long op) is not a verdict
	// (a reply timeout is not a link-death verdict):
	// the link stays. 0 = off (tests keep hermetic op sequences; the
	// serve face arms the production cadence, 3s — the TCP keepalive
	// idle constant); < 0 = off explicitly.
	KeepaliveInterval time.Duration
	// SupervisionInterval, when positive, arms the lease-period link
	// supervision loop (supervision.go): while a board holds a lease
	// (held or grace), a per-board goroutine watches the daemon's
	// controller link — a dead link fires the board.link event and a
	// route-aware REDIAL (the strict no-reset USB open — background
	// activity never reboots a board), a recovered link fires
	// board.link{up} plus the post-recovery resync, and an idle link
	// gets one bounded ping whose timeout is log-only (busy ≠ dead; an
	// op in flight skips the tick whole). 0 = off (tests keep
	// hermetic op sequences; the serve face arms the production
	// cadence, 5s); < 0 = off explicitly.
	SupervisionInterval time.Duration
	AuditTimeout        time.Duration
	TeardownTimeout     time.Duration
	RequestTimeout      time.Duration
	// NoiseHandshakeTimeout bounds a board Noise dial's wait for
	// handshake message 2 — without it a silent-but-alive board blocks
	// the dial forever (the peer's kernel answers keepalive, so only a
	// deadline ends the wait). <= 0 = DefaultNoiseHandshakeTimeout (it
	// mirrors the board's own handshake budget, so neither side can
	// hang the other).
	NoiseHandshakeTimeout time.Duration
	Log                   func(format string, args ...any)
	// NewSupervisor is the per-board supervisor factory (default:
	// board.NewSupervisor with the Log seam; tests inject dial fakes).
	NewSupervisor func(ref board.BoardRef) *board.Supervisor
	// CaptureRoot pins where capture files land (default:
	// $XDG_DATA_HOME/xuansi/captures — capturesRoot; tests inject a
	// temp root).
	CaptureRoot string
	// IdleExit, when positive, is the self-exit window: the LAST API
	// connection's departure arms a timer for the FULL duration, any new
	// connection disarms it, and a firing with no connections AND no
	// live captures closes IdleExited() — the serve main loop then walks
	// its existing graceful shutdown path (the server never Closes
	// itself). A live capture at fire time stands the timer down; the
	// capture's own ending re-arms it. 0 = disabled (the default).
	IdleExit time.Duration
	// FwPoll: the fw-manifest reminder poller's cadence.
	// 0 (default) keeps the poller off; a positive value arms it for
	// the daemon's serving life (idle-exit ends it with the daemon).
	FwPoll time.Duration
	// FwCacheDir is the fw image cache root (default: StateDir()/fw-cache).
	FwCacheDir string
	// Version is the daemon's own version string (ldflags-injected at
	// publish; "" or "dev" = unknown — the min_daemon warning says so).
	Version string

	// BootRecordsDir overrides the boot-banner receipt book's directory
	// (default paths.StateDir()/boards — one boot-<mac6>.json
	// per board, last-8 receipts + the adopted skeleton baseline).
	// Tests inject a temp dir.
	BootRecordsDir string

	// BoardLogsDir overrides the per-board log store's directory
	// (default paths.StateDir()/board-logs — one <mac6>.jsonl +
	// <mac6>.jsonl.1 rotation pair per board, the warm-controller
	// log.read sync's durable landing spot). Tests inject a temp dir.
	BoardLogsDir string

	// BoardLogMaxBytes overrides the per-generation rotation cap (0 =
	// DefaultBoardLogMaxBytes, 4 MiB; tests shrink it to force
	// rotation in a small fixture).
	BoardLogMaxBytes int64

	// BoardLogSyncInterval arms the background per-board log sync when
	// positive (the serve face's production cadence, 10s): one pass
	// per tick over the WARM controllers (never a dial), plus a wake
	// at every tapped hello (boardlog.go owns the discipline). 0 keeps
	// the loop off — the hermetic test envs then see zero extra
	// log.read ops; < 0 is off explicitly.
	BoardLogSyncInterval time.Duration

	// VaultDir overrides the credential vault's landing spot (default
	// paths.StateDir() — creds.json plus the per-board device keys
	// under psk/, 0700/0600). Tests inject a temp dir.
	VaultDir string

	// DisableProvision is the zero-ritual provisioner's kill-switch
	// (provisioning ENABLED by default, so the
	// kill-switch is this opt-OUT). Tests and the --no-provision serve
	// flag set it.
	DisableProvision bool

	// AllowLegacyPlaintext permits plaintext TCP with boards that do
	// not speak the Noise channel (a board TXT/hello names as noise,
	// or a successful Noise handshake, never downgrades). Default
	// false: such boards refuse with the legacy_refused class and a
	// hint — reconcile over USB or start the daemon with
	// --allow-legacy-plaintext. Tests and the serve flag/env set it.
	AllowLegacyPlaintext bool

	// ProvisionWait bounds the provisioner's post-setup association
	// wait (0 = the 30s production default; tests inject a short window
	// so a Consider goroutine never outlives its env).
	ProvisionWait time.Duration

	// SeatWindowPath is the persistent seat-window state file
	// (seatwindow.go). Empty (the default) is an IN-MEMORY store:
	// unlike the log/receipt stores the constructor READS the file at
	// build time, so a default to DefaultSeatWindowPath() would have
	// every embedded test read — and every window_open write — the
	// HOST's real maintenance state. The serve face passes
	// DefaultSeatWindowPath() explicitly, so a window opened while the
	// daemon is down is honored from the first millisecond it starts.
	// Tests inject a temp path.
	SeatWindowPath string
}

// Server is the daemon's API face. New binds the socket; Start serves;
// Close shuts down gracefully (socket removed, board connections
// closed, every goroutine accounted by Done).
type Server struct {
	opts Opts
	logf func(format string, args ...any)

	reg    *discover.Registry
	leases *lease.Manager
	ln     net.Listener

	sockPath string

	// lock is the daemon's lifetime instance lock — New takes it before
	// the socket name is claimed and Close releases it — and pathID is
	// the identity the bound path had at bind time: Close removes the
	// name only when the path still leads to this daemon.
	lock   *instancelock.Lock
	pathID instancelock.FileID

	mu          sync.Mutex
	sups        map[string]*daemonBoard             // mac6 → supervisor wrapper
	conns       map[*clientConn]struct{}            // live API connections
	watchers    map[string]map[*clientConn]struct{} // mac6 → subscribed conns
	holderConns map[string]map[*clientConn]struct{} // holder → live conns; agent-gone fires when the LAST one drops
	relays      map[*clientConn]*relay              // live stream relays (relay.go); the board-side links Close and window_open end
	// relayToken is the active seat window's relay admission token
	// (seatwindow.go mints/clears; guarded by mu): 16 random bytes hex,
	// memory-only — never a log line, never window_status or the
	// persisted window file, so a daemon restart loses it by design.
	// relayTokenWin records the window it was minted for: a token from
	// any OTHER window (another board's, the fleet's, a pre-renew mint)
	// never admits. An expired window's token goes inert — nothing is
	// blocked anymore, and the next window_open mints fresh.
	relayToken    string
	relayTokenWin SeatWindow
	connSeq       int64
	captures      map[string]*captureSession // capture_id → live capture (capture.go)
	captureSeq    int64                      // capture_id assignment, under mu
	// captureRoot / captureOpen are the capture face's filesystem
	// seams: the root defaults to capturesRoot() (Opts.CaptureRoot
	// injects a temp root in tests) and the opener defaults to
	// osCreateCapture (O_CREAT|O_EXCL — never truncates an existing
	// file; tests swap a failing writer). Both read under mu.
	captureRoot string
	captureOpen func(path string) (io.WriteCloser, error)
	// laStore is the LA capture-object store: a DAEMON-LIFETIME
	// singleton built once in New — per-request construction would
	// resurrect the retention TOCTOU the in-flight claim exists to
	// close (carried item 1). Tests retarget Root before the first
	// request (the la.Store's own documented seam).
	laStore *la.Store

	// idle-exit state (all under mu; Opts.IdleExit > 0 enables): the
	// conn-register hook disarms, the last conn-delete / capture-remove
	// arms, and the fire closure re-verifies emptiness under the lock
	// before the one-line log + close-once idleCh.
	idleExit   time.Duration
	idleTimer  *time.Timer
	idleCh     chan struct{}
	idleFired  bool // idleCh closed — never triggers again
	idleHalted bool // Close started — the idle exit stands down

	// standDownReason is the instance patrol's stand-down line (under
	// mu): set exactly when the patrol closed idleCh itself, so empty
	// means the channel closed for some other reason (the idle window,
	// the handoff) — serve reads it after IdleExited() to word its
	// exit line.
	standDownReason string

	// bootRec is the boot-banner receipt book: the CDC
	// open's captured banners, classified (T0/T1/T2) + epoch-arbitrated,
	// persisted last-8 with the adopted skeleton baseline (bootbanner.go).
	bootRec *BootRecordStore

	// boardLogs is the per-board rotating JSONL log store (boardlog.go):
	// the warm-controller log.read sync's durable landing spot, and the
	// board_logs RPC's read face. logSyncWake is the tap's wake channel
	// into the background sync loop — a buffered hint box whose receive
	// is the loop's own (zero wg.Add sites at tap time: Close's closed
	// channel ends the loop; an overflow drop is caught by the next
	// tick, the wake is a nudge never a guarantee).
	boardLogs   *BoardLogStore
	logSyncWake chan string

	// seatWindows is the seat-window store (seatwindow.go): the
	// maintenance gate every board-touching request consults
	// (process's seatWindowGate) and the window_* RPC face reads and
	// writes. Built once in New from Opts.SeatWindowPath (empty =
	// in-memory; the serve face passes the persistent state file).
	seatWindows *SeatWindowStore

	// windowedLast records, per board, whether the previous provision
	// sweep saw it inside a seat window (provision.go's sweep; guarded
	// by windowedMu — a leaf lock). The windowed→not-windowed edge is
	// the reconcile re-arm for a window that ended with no close
	// request reaching this daemon: the TTL prunes lazily, so the
	// sweep is the only observer.
	windowedLast map[string]bool
	windowedMu   sync.Mutex

	// vaultDir is the credential vault's landing spot;
	// prov is the zero-ritual provisioner over it (provision.go).
	vaultDir string
	prov     *creds.Provisioner
	// usbLaneDial is the reconcile lane's CDC dial seam
	// (provisionObserverLane): the temporary observer connection
	// opened when a board holds no warm CDC controller. Default:
	// replclient.DialUSB no-reset (DialOpts built at dial time through
	// the live opts). Tests override it with a fake controller. The
	// connection it answers never enters the supervisor.
	usbLaneDial func(ctx context.Context, b discover.Board) (board.Controller, error)

	// noiseDial is dialBoardLink's Noise-dial seam: the TCP connect
	// plus the NNpsk2 handshake in one step. Default:
	// replclient.DialTCPNoiseLink (the DialOpts stay the caller's,
	// built at the dial site through the live opts). Tests override it
	// with a stub error — where a real peer's reset lands relative to
	// the client's message-1 write (before the connect is observed,
	// before the write, after it) is pure scheduling, so no TCP
	// fixture can pin the send-failure shape.
	noiseDial func(addr string, o replclient.DialOpts, psk [32]byte) (replclient.Link, error)

	auditCancel context.CancelFunc

	// the fw distribution face: the daemon's own
	// version (min_daemon comparisons), the poller's manifest snapshot
	// (fw_update annotations), and the poller's liveness channel.
	daemonVersion string
	// startedAt is the daemon's birth time (New's time.Now()) — the
	// daemon_info/ping identity face's last column. Written once in
	// New, before any connection can reach it; never written again.
	startedAt  time.Time
	fwMu       sync.Mutex
	fwSnap     *ota.FwManifest
	fwCacheDir string
	fwPollDone chan struct{}

	// the lease-period supervision loop's timing (supervision.go):
	// supTick arms the loop when positive (Opts.SupervisionInterval —
	// 0 keeps it off; the serve face sets the 5s production cadence);
	// supBackoff is the redial retry schedule (capped at its last
	// entry); supPing bounds the liveness ping. Defaults land in New;
	// the in-package tests shrink all three for fast cycles.
	supTick    time.Duration
	supBackoff []time.Duration
	supPing    time.Duration

	closeOnce sync.Once
	closed    chan struct{}
	wg        sync.WaitGroup
	done      chan struct{}
}

// daemonBoard couples a board Supervisor with the server-side connect
// serialization: Supervisor.Connect dials outside its own lock, so two
// concurrent cold-touch calls would double-dial the board into two
// controller connections — and the controller-slot arbitration then forces the loser
// to observer forever (no preemption), a self-inflicted slot_held.
// EVERY server path that can make the supervisor connect (request ops
// via warmController, the startup audit's Resync, board_status's
// ScriptList, the lease teardown) passes through connectMu.
type daemonBoard struct {
	sup *board.Supervisor
	// ref is the BoardRef snapshot sup's dial seams were pinned against.
	// supervisor() compares it with the CURRENT registry snapshot on
	// every acquisition: any endpoint drift (Host/IP/Port/USBPath)
	// rebuilds the seams — a USB-only first
	// appearance used to keep a permanent "no TCP endpoint to dial"
	// seam until daemon restart.
	ref board.BoardRef

	connectMu sync.Mutex
	// tapped is the controller the event tap is installed on (interface
	// identity — production dynamic types are pointers, comparable). A
	// redial swaps the controller; the next server-side touch re-taps.
	tapped board.Controller
	// frames is the board's 0x02 consumer fan-out: the
	// connection's sink slot is single, so the per-call collectors of
	// overlapping eval windows and the pending-job buffer below all
	// ride this one hub, asserted on the link around every streaming
	// op. jobBuf buffers stream frames while submitted jobs are
	// pending (jobsPending > 0); each job event drains it onto the
	// event's data (the stream-window primitive — submit is the same primitive, its
	// window ends at the event, not the ack). jobsMu guards
	// jobsPending and jobGen; the buffer's own lock guards its state.
	frames      *board.FrameHub
	jobBuf      *board.FrameCollector
	jobsMu      sync.Mutex
	jobsPending int
	// jobGen counts controller-identity resets (jobReset): a pending
	// window opened at generation g is only alive while jobGen == g —
	// a submit retrying across a redial re-arms its window when it
	// sees the generation move (jobEnsure, the honest-
	// drops fix: the retry's job is acked on the NEW link, so the
	// reset must not swallow its window).
	jobGen uint64
	// the job_wait ledger, all under jobsMu: every tag
	// submitted through this daemon (pending) plus the completion
	// events the tap delivered (done), FIFO-bounded so a long-lived
	// daemon cannot grow it without end. jobWake is the broadcast
	// channel job_wait parks on — closed and replaced on every
	// delivery, so all waiters wake at once.
	jobs    map[string]*jobEntry
	jobFIFO []string
	jobWake chan struct{}
	// bootSeen is the last hello sighting's boot identity:
	// a CHANGED boot_epoch on the next sighting means the board
	// rebooted while we were not connected (panic auto-reboot included
	// — epoch change is epoch change regardless of cause) → the
	// board.reboot event. lastSeen is the daemon's most
	// recent protocol crossing with the board (hello sighting or op
	// reply) — list_boards/board_status's last_seen. Both guarded by
	// the Server mu (like tapped), in-memory only (v1 design): a
	// daemon restart re-baselines silently — first sighting after
	// restart never fires.
	bootSeen *bootSight
	lastSeen time.Time
	// routePin is the LIVE lease's explicit route choice:
	// "tcp"/"usb" when the holder leased with an explicit transport
	// (their refusal of — or demand for — the CDC reboot), "" for the
	// daemon-decides default. route is the last route the board was
	// actually known to ride (the "from" of the next board.transport
	// event — a drift close or a dead link does not reset it). Both
	// under the Server mu; set at lease grant, re-set at every route
	// transition, pin cleared at release.
	routePin string
	route    string

	// secSeen/pskVerdict are the channel-security dial memory (all
	// under the Server mu): secSeen is the route the last COMPLETED
	// TCP dial actually rode ("noise1"|"none"|"" = none completed yet —
	// a refusal leaves the last verdict standing), pskVerdict the
	// Noise key check ("ok"|"mismatch"|"unknown" — a plaintext success
	// reads unknown: old firmware cannot testify about a key).
	// dialBoardLink (secdial.go) is the ONLY writer; the board view's
	// sec/psk columns read.
	secSeen    string
	pskVerdict string

	// ops counts this board's in-flight request op crossings
	// (opEnter/opLeave, supervision.go — one defer pair around each
	// outermost op path): while ops > 0 the lease-period supervision
	// loop skips its tick, an op in flight being the liveness probe
	// itself (busy ≠ dead — the frozen semantics). Atomic — no lock.
	// supervising marks the running supervision goroutine (the
	// startSupervision idempotence flag), under the Server mu.
	// supLinkUp is the supervision loop's up-memory (the down-edge
	// detector's state, under the Server mu): true once the loop has
	// seen a live controller link; the DELIBERATE close sites (the
	// route upgrade's yield, release, drift rebuild, seat-window
	// yield) clear it in-flight so the next nil Client() read
	// re-baselines silently instead of emitting a false link down.
	ops         atomic.Int32
	supervising bool
	supLinkUp   bool
	// The stream subscription bookkeeping (stream.go). The
	// arms ride the CURRENT controller; a controller identity change
	// (redial/drift) resets them (the board cleared the arms on the old
	// link's detach — the next stream_read re-arms). streamSub tracks
	// the `stream` event-source subscription on the controller.
	streamMu   sync.Mutex
	streamArms map[byte]bool
	streamSub  bool
	// pendingBanner is the CDC open's captured boot banner
	// awaiting epoch arbitration at the tap's hello (resolvePendingBanner).
	pendingBanner []byte
	// logSyncMu serializes the board's log syncs (boardlog.go): the
	// background tick, the tap wake, and board_logs' on-demand flush
	// all page log.read off the warm controller — the cursor
	// discipline holds only if one sync per board runs at a time.
	logSyncMu sync.Mutex
}

// bootSight is one hello sighting's boot identity: the fw's
// NVS-persisted epoch, the fw build fingerprint, and when the daemon
// saw it (gap_ms of the reboot event spans last-seen → re-detected).
// The fw semver (fwVersion; empty on older fw) rides the same sighting for the
// fw_version_prev/fw_version event pair; resetReason (the hello's
// canonical mapping name) rides it for the failure seat's reboot
// classification — the re-sight window's verdict reads it off the
// fresh sighting without re-helloing.
type bootSight struct {
	epoch       uint32
	fwBuild     string
	fwVersion   string
	chip        string // hello chip word (the boot-banner anchor cross-check)
	protoVer    int64  // the protocol era the sighting rode (v8 gates)
	resetReason string // the sighting's hello reset reason (the reboot classification's reason source)
	at          time.Time
}

// clientConn is one API connection: reader + writer goroutines over the
// framed JSON stream, plus the bound lease holder.
type clientConn struct {
	srv      *Server
	conn     net.Conn
	outbound chan any

	mu          sync.Mutex
	holder      string
	holderBound bool // holder came from a request (not generated)

	wmu   sync.Mutex
	wdead bool // outbound closed; further sends are no-ops
	dropO sync.Once

	// replyWait bounds the send()-side wait in the all-replies wedge
	// before the logged oldest-reply eviction (handleConn sets the
	// default; tests inject shorter). repliesLost counts replies lost
	// to that last resort (wmu-guarded; logged — never silent).
	replyWait   time.Duration
	repliesLost int64

	// the relay bound to this conn (relay.go): non-nil only after a
	// SUCCESSFUL stream_relay — the conn leaves request mode and this
	// readLoop goroutine becomes the client→board pump. relaying (wmu)
	// is the write-side hand-off flag, landed in the same critical
	// section as the success reply's enqueue — from then on every
	// enqueue refuses (no framed JSON after the reply). relayReady is
	// closed by writeLoop once the reply has fully crossed (or the
	// writer died trying); wloopGone (wmu) marks the writer's exit — a
	// hand-off attempted after it can never cross and tears down
	// instead.
	relay      *relay
	relaying   bool
	relayReady chan struct{}
	wloopGone  bool
}

// New builds the Server and binds the unix socket. A sock file left by
// a dead daemon is probed (a successful dial means a live daemon owns
// it → refuse) and removed otherwise.
func New(o Opts) (*Server, error) {
	if o.Log == nil {
		o.Log = func(string, ...any) {}
	}
	if o.GraceTTL <= 0 {
		o.GraceTTL = lease.DefaultGraceTTL
	}
	if o.RefreshInterval == 0 {
		o.RefreshInterval = defaultRefreshInterval
	}
	if o.AuditTimeout <= 0 {
		o.AuditTimeout = defaultAuditTimeout
	}
	if o.TeardownTimeout <= 0 {
		o.TeardownTimeout = defaultTeardownTimeout
	}
	if o.RequestTimeout <= 0 {
		o.RequestTimeout = defaultRequestTimeout
	}
	// The handshake bound resolves to the default unless the caller
	// picked one — no disable path exists (the bound is the fix).
	if o.NoiseHandshakeTimeout <= 0 {
		o.NoiseHandshakeTimeout = DefaultNoiseHandshakeTimeout
	}
	if o.SupervisionInterval < 0 {
		o.SupervisionInterval = 0 // negative is not a cadence; only 0 disarms and positives arm
	}
	// The DEFAULT supervisor factory lands after the Server is built —
	// its TCP seam is s.secDialTCP (the Noise-aware routing over the
	// live registry and vault). A caller-injected factory keeps full
	// authority (tests dial their own fakes); only the nil case gets
	// the secure default.
	defaultSupervisor := o.NewSupervisor == nil
	if o.BootRecordsDir == "" {
		o.BootRecordsDir = filepath.Join(paths.StateDir(), "boards")
	}
	if o.BoardLogsDir == "" {
		o.BoardLogsDir = boardLogDirDefault()
	}
	if o.CaptureRoot == "" {
		o.CaptureRoot = capturesRoot()
	}
	if o.IdleExit < 0 {
		o.IdleExit = 0 // negative is not a window; only 0 disables and positives arm
	}
	// the seat-window store loads BEFORE the socket binds: its read
	// failure is a construction failure (no listener to unwind).
	seatWindows, err := NewSeatWindowStore(o.SeatWindowPath, nil)
	if err != nil {
		return nil, fmt.Errorf("server: seat window state: %w", err)
	}

	reg := o.Registry
	if reg == nil {
		path := o.BoardsFile
		if path == "" {
			path = defaultBoardsFile()
		}
		aliases, pins, models, err := discover.LoadBoardsFile(path)
		if err != nil {
			return nil, fmt.Errorf("server: boards file: %w", err)
		}
		// the registry keeps the path it was seeded from: the alias
		// write face edits the file a restart re-reads (one source)
		reg = discover.NewRegistry(aliases, pins, discover.WithModels(models), discover.WithBoardsFile(path))
		// boards.conf pins still materialize under DisableDiscovery:
		// Refresh is their materializer and the stand-down skips it —
		// so New pins the file's entries directly, before the listener
		// binds (Pin touches no discover face). The runtime boards_pin
		// RPC keeps the same power; injected registries own their own
		// entries (this branch runs only when Registry is nil).
		if o.DisableDiscovery {
			for mac6, p := range pins {
				if err := reg.Pin(mac6, p.Host, p.Port); err != nil {
					return nil, fmt.Errorf("server: boards file pin %s: %w", mac6, err)
				}
			}
		}
	}

	if o.SockPath == "" {
		o.SockPath = DefaultSockPath()
	}
	ln, pathID, lock, err := bindUnderLock(o.SockPath, o.Log)
	if err != nil {
		return nil, err
	}

	s := &Server{
		opts:         o,
		logf:         o.Log,
		reg:          reg,
		ln:           ln,
		sockPath:     o.SockPath,
		lock:         lock,
		pathID:       pathID,
		sups:         map[string]*daemonBoard{},
		conns:        map[*clientConn]struct{}{},
		watchers:     map[string]map[*clientConn]struct{}{},
		holderConns:  map[string]map[*clientConn]struct{}{},
		relays:       map[*clientConn]*relay{},
		captures:     map[string]*captureSession{},
		captureRoot:  o.CaptureRoot,
		laStore:      la.NewStore(),
		captureOpen:  osCreateCapture,
		noiseDial:    replclient.DialTCPNoiseLink,
		idleExit:     o.IdleExit,
		idleCh:       make(chan struct{}),
		closed:       make(chan struct{}),
		done:         make(chan struct{}),
		bootRec:      NewBootRecordStore(o.BootRecordsDir),
		boardLogs:    NewBoardLogStore(o.BoardLogsDir, o.BoardLogMaxBytes),
		logSyncWake:  make(chan string, 16),
		seatWindows:  seatWindows,
		windowedLast: map[string]bool{},
		supTick:      o.SupervisionInterval,
		supBackoff:   defaultSupervisionBackoff,
		supPing:      supervisionPingDefault,
	}
	if o.VaultDir == "" {
		o.VaultDir = paths.StateDir()
	}
	s.vaultDir = o.VaultDir
	// The reconcile lane's temporary CDC dial seam: the no-reset open
	// (the board's live session is preserved), read through the LIVE
	// opts at dial time (the supervisor dial seams' pattern). The
	// connection is never adopted — provisionObserverLane releases it
	// at the crossing's end.
	s.usbLaneDial = func(ctx context.Context, b discover.Board) (board.Controller, error) {
		return replclient.DialUSB(b.USBPath, replclient.DialOpts{Reset: false, Log: s.opts.Log})
	}
	// The zero-ritual provisioner: the sweep (provision.go)
	// feeds it CDC-sighted boards; the vault and the per-board keys
	// read through the LIVE landing spot so `xuansi creds set` arms it
	// without a restart.
	d := creds.Deps{
		Source: usbSourceFunc{
			usb:         s.provisionLane,
			usbObserver: s.provisionObserverLane,
		},
		Vault: func() (creds.Vault, error) { return creds.Load(s.vaultDir) },
		BoardPSK: func(mac6 string) (string, error) {
			return creds.EnsureBoardPSK(s.vaultDir, mac6)
		},
		// The reconcile's key verdict lands in the board's dial memory
		// (noteSecDial): a successful reconcile is the psk "ok" verdict
		// the board view's psk column reads — no TCP dial needed. The
		// same verdict corrects the hello snapshot's Sec word: the
		// crossing's observer hello lands BEFORE the write (a
		// zero-slot board answers "none") and no hello follows it, so
		// the stale "none" would outrank this fresh verdict in the
		// board view and misroute dialBoardLink's plaintext leg.
		PSKVerdict: func(mac6 string, ok bool) {
			if ok {
				s.noteSecDial(mac6, "noise1", "ok")
				if s.reg.CorrectHelloSec(mac6, "noise1") {
					s.logf("creds: board %s: hello sec snapshot corrected (none -> noise1) after the USB reconcile", mac6)
				}
			}
		},
		Logf: s.logf,
		Emit: s.emitProvisioned,
		// The kill-switch is TWO layers —
		// the sweep's early return AND the provisioner's own Disabled
		// gate. A future caller reaching Consider around the sweep
		// (or a test driving the provisioner directly) stays stood-down
		// under Opts.DisableProvision, not just swept-around.
		Disabled: o.DisableProvision,
	}
	if o.ProvisionWait > 0 {
		d.AssocWait = o.ProvisionWait
		d.Poll = o.ProvisionWait / 75 // the production 30s/400ms ratio, shrunk with the window
	}
	s.prov = creds.NewProvisioner(d)
	// The default supervisor factory installs HERE (the Server and its
	// vault exist; nothing dials at build time — supervisor() calls the
	// factory lazily on the first board touch): its DialTCP seam is
	// s.secDialTCP, the Noise-aware route picker over the live registry
	// and vault. An injected factory was already captured below.
	if defaultSupervisor {
		o.NewSupervisor = func(ref board.BoardRef) *board.Supervisor {
			return board.NewSupervisor(ref, board.SupOpts{Log: o.Log, DialTCP: s.secDialTCP(ref)})
		}
	}
	prevNewSupervisor := o.NewSupervisor
	// The USB dial seam grows the boot-banner capture hook —
	// the drain window's tail is the open-reboot's banner (the
	// zero-false-positive source for the boot-banner classifier). The hook attaches to the
	// LIVE Opts (the dial closure reads it per dial); an Opts that
	// already carries a BootCapture (a test's own capture probe) keeps
	// full authority.
	o.NewSupervisor = func(ref board.BoardRef) *board.Supervisor {
		sup := prevNewSupervisor(ref)
		if so := sup.Opts(); so.BootCapture == nil {
			so.BootCapture = s.bootCaptured(ref.MAC6)
		}
		return sup
	}
	// s.opts was value-copied from o BEFORE the wrap — rebind the copy
	// or supervisor() keeps dialing through the unwrapped factory (the
	// HIL's empty-receipt red proved exactly this).
	s.opts.NewSupervisor = o.NewSupervisor
	s.leases = lease.NewManager(lease.Policy{
		GraceTTL: o.GraceTTL,
		Log:      o.Log,
		OnExpiry: s.leaseTeardown,
	})
	// the fw distribution face: cache root, version, poller
	s.daemonVersion = o.Version
	s.startedAt = time.Now()
	s.fwCacheDir = o.FwCacheDir
	if s.fwCacheDir == "" {
		s.fwCacheDir = filepath.Join(paths.StateDir(), "fw-cache")
	}
	s.fwPollDone = make(chan struct{})
	if o.FwPoll > 0 {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.fwPoller(o.FwPoll)
		}()
	}
	return s, nil
}

// wsaeaddrinuse is Windows' bind-conflict errno (WSAEADDRINUSE 10048,
// text "Only one usage of each socket address (protocol/network
// address/port) is normally permitted."). Go's syscall.EADDRINUSE on
// Windows is an invented APPLICATION_ERROR-offset value real Winsock
// calls never return (there is no stdlib errno mapping for it), so the
// race-loser classification below must know the WSA form too — a
// Windows real-machine finding. On Linux the constant is inert: the
// kernel never reports an errno that high.
const wsaeaddrinuse = syscall.Errno(10048)

// isAddrInUse reports whether err is a bind conflict in any supported
// platform's dress — the errno family a spawn-race loser's bind fails
// with when the winner created the socket file between the loser's
// stat and its bind: Linux EADDRINUSE, Windows WSAEADDRINUSE (10048),
// darwin EEXIST ("file exists"). Matching EEXIST everywhere is safe:
// Linux bind conflicts report EADDRINUSE, so EEXIST cannot
// false-positive there; on darwin it IS the conflict form (the mac
// finding — unclassified losers died bare instead of re-probing into
// the graceful exit). All sides of the spawn race — winner and loser —
// must classify the same conflict so the loser re-probes into the
// graceful ErrAlreadyListening exit instead of a bare exit-1.
func isAddrInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE) ||
		errors.Is(err, wsaeaddrinuse) ||
		errors.Is(err, syscall.EEXIST)
}

// claimSeq makes every racer's claim name unique inside one process
// (the hammer test's goroutines share a pid); combined with the pid it
// is unique across processes on the machine.
var claimSeq atomic.Uint64

// bindSockIdentified probes for a live daemon, clears a stale sock
// file, and claims the listen path — ATOMICALLY on linux/darwin
// (bindClaim: bind-temp + link), under a transition lockfile on
// windows (sockclaim_windows.go: the link protocol is not expressible
// there, and its remove-stale TOCTOU is real — CI disproved the
// "residual, theoretical" call). The platform seam is bindSockPlatform.
// Alongside the listener it reports the identity of the bound path, so
// Close removes only a name that still leads to this daemon; the
// listener itself keeps its name on close (keepNameOnClose — the name
// is Close's to remove, after the identity check).
func bindSockIdentified(path string) (net.Listener, instancelock.FileID, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, instancelock.FileID{}, fmt.Errorf("server: mkdir %s: %w", dir, err)
		}
	}
	return bindSockPlatform(path)
}

// bindDirect is the plain bind: net.Listen, and on a bind-conflict
// errno (isAddrInUse — the three-platform family) re-probe before
// erroring: a live daemon is the graceful already-listening refusal;
// a dead file is stale, clear it and bind once more. Windows's whole
// path (linkClaimSupported is false there), and the fallback for any
// link-incapable filesystem on linux/darwin. The bound path's identity
// is reported with the listener, and the listener keeps its name on
// close.
func bindDirect(path string) (net.Listener, instancelock.FileID, error) {
	ln, err := net.Listen("unix", path)
	if err == nil {
		keepNameOnClose(ln)
		id, ierr := instancelock.PathID(path)
		if ierr != nil {
			os.Remove(path)
			ln.Close()
			return nil, instancelock.FileID{}, fmt.Errorf("server: identify socket path %s: %w", path, ierr)
		}
		return ln, id, nil
	}
	if isAddrInUse(err) {
		if c, derr := net.Dial("unix", path); derr == nil {
			c.Close()
			return nil, instancelock.FileID{}, fmt.Errorf("%w: %s", ErrAlreadyListening, path)
		}
		if rerr := os.Remove(path); rerr == nil {
			if ln2, lerr := net.Listen("unix", path); lerr == nil {
				keepNameOnClose(ln2)
				id, ierr := instancelock.PathID(path)
				if ierr != nil {
					os.Remove(path)
					ln2.Close()
					return nil, instancelock.FileID{}, fmt.Errorf("server: identify socket path %s: %w", path, ierr)
				}
				return ln2, id, nil
			}
		}
	}
	return nil, instancelock.FileID{}, fmt.Errorf("server: listen %s: %w", path, err)
}

// bindClaim claims the socket path atomically (linux/darwin): bind a
// UNIQUE scratch name beside the target and fully arm it (bind+listen
// both done — the listener answers connects), and only then
// os.Link(scratch, target): the target name materializes for an
// already-listening socket, exactly once — link fails EEXIST if
// another racer's claim landed first.
//
// WHY (the darwin TOCTOU, a live finding): with a direct bind the
// socket FILE exists from the bind while listen() may not be armed
// yet; a racing prober's dial on darwin gets ECONNREFUSED inside that
// window, misjudges the socket stale, REMOVES the winner's file and
// binds its own — two winners, the first orphaned on an unlinked
// inode, unreachable forever (and with no connection, never
// idle-exits). Linux hides the window (connect succeeds against the
// backlog), but the defect was portable; only the exposure was
// darwin's. A unix socket is its inode, so the listener keeps
// answering on the linked target after the scratch name is dropped
// (pinned by TestHardLinkedSocketNameAnswers).
//
// EEXIST (lost the link race): re-probe the target — alive is the
// graceful ErrAlreadyListening loser path; dead is stale garbage,
// removed, claim retried (bounded — three lost races in a row is a
// live adversary, not a race). Any other link error (a filesystem
// that refuses socket hard-links) falls back to bindDirect, whose
// conflict classification handles the race the old way. The scratch
// suffix costs ~11 bytes of sun_path headroom beside the target —
// keep target paths comfortably under the 104-byte darwin limit (the
// tests do, via testutil.ShortSockDir).
func bindClaim(path string) (net.Listener, instancelock.FileID, error) {
	sweepClaimScratch(path)
	for attempt := 0; attempt < 3; attempt++ {
		// scratch suffix ".c-" + 8 hex ≈ 11 bytes of sun_path headroom:
		// pid<<10 | seq packed into 32 bits (processes diverge on pid,
		// racers in one process on seq — wraps after 1024 claims, and a
		// collision just costs one EADDRINUSE retry below)
		claim := fmt.Sprintf("%s.c-%08x", path, uint64(os.Getpid())<<10|uint64(claimSeq.Add(1)&((1<<10)-1)))
		ln, err := net.Listen("unix", claim)
		if err != nil {
			if isAddrInUse(err) && attempt < 2 {
				continue // scratch-name collision: draw a fresh name
			}
			return nil, instancelock.FileID{}, fmt.Errorf("server: listen claim %s: %w", claim, err)
		}
		lerr := os.Link(claim, path)
		if lerr == nil {
			// identify through the scratch name while it still stands:
			// linked to the target, it leads to the very file the
			// target names
			id, serr := instancelock.PathID(claim)
			if serr != nil {
				os.Remove(claim)
				os.Remove(path)
				ln.Close()
				return nil, instancelock.FileID{}, fmt.Errorf("server: identify socket path %s: %w", path, serr)
			}
			// the scratch name has done its job; the target answers now
			os.Remove(claim)
			keepNameOnClose(ln)
			return ln, id, nil
		}
		ln.Close() // also drops the scratch name (no keepNameOnClose:
		// this listener never owned the target name, and closing it
		// here is what sweeps the scratch away)
		if !errors.Is(lerr, syscall.EEXIST) {
			// socket hard-links unavailable here: the direct bind
			return bindDirect(path)
		}
		// lost the link race — the target exists; probe it
		if c, derr := net.Dial("unix", path); derr == nil {
			c.Close()
			return nil, instancelock.FileID{}, fmt.Errorf("%w: %s", ErrAlreadyListening, path)
		}
		if rerr := os.Remove(path); rerr != nil && !os.IsNotExist(rerr) {
			return nil, instancelock.FileID{}, fmt.Errorf("server: remove stale sock %s: %w", path, rerr)
		}
	}
	return nil, instancelock.FileID{}, fmt.Errorf("server: claim %s: lost the link race 3 times", path)
}

// isClaimScratch reports whether name is one of target's claim-scratch
// names: exactly target + ".c-" + 8 hex digits (bindClaim's shape —
// the pid<<10|seq packing above). Anything else — the target itself, a
// short/long/malformed suffix, a different prefix — is not sweepable.
func isClaimScratch(target, name string) bool {
	suffix, ok := strings.CutPrefix(name, target+".c-")
	if !ok || len(suffix) != 8 {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// sweepClaimScratch removes DEAD claim-scratch siblings of path: a
// racer killed between its scratch bind and the link (or before the
// post-link scratch remove) leaks its path+".c-XXXXXXXX" socket file
// forever — this bind-time sweep is the only garbage collector that
// name shape has (a review minor). Liveness is a probe-dial: a
// scratch that CONNECTS is an active racer's armed listener and is
// left strictly alone; a socket that refuses the dial, or a regular
// file wearing the name, is garbage and removed. The main sock path
// never matches the scratch shape, and nothing else in the directory
// is touched. The tiny bind-but-not-yet-listening window inside a
// live racer's net.Listen can cost it its scratch file — its link
// then fails ENOENT, which bindClaim routes to bindDirect, the exact
// pre-claim conflict handling: degraded, never orphaned.
func sweepClaimScratch(path string) {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return // the MkdirAll/bind below surfaces a real problem
	}
	base := filepath.Base(path)
	for _, e := range entries {
		if !isClaimScratch(base, e.Name()) {
			continue
		}
		scratch := filepath.Join(dir, e.Name())
		if fi, ierr := e.Info(); ierr == nil && fi.Mode()&os.ModeSocket != 0 {
			if c, derr := net.Dial("unix", scratch); derr == nil {
				c.Close()
				continue // an active racer still holds this scratch
			}
		}
		os.Remove(scratch)
	}
}

// Start launches the serving loops: accept, the initial discovery sweep
// + startup orphan audit (report only — nothing killed, the
// single-operator design), and the refresh loop when enabled.
func (s *Server) Start() error {
	var actx context.Context
	actx, s.auditCancel = context.WithCancel(context.Background())

	s.wg.Add(2)
	go s.acceptLoop()
	go s.startupAudit(actx)

	// the instance patrol runs unconditionally — unlike the optional
	// loops below, the self-inspection is not a setting. The cadence is
	// read HERE, at the go statement (the calling goroutine): tests
	// swap the seam before Start and restore it at cleanup, and the
	// goroutine must not touch the variable after the caller has moved
	// on (pathAlive's capture-before-spawn rule).
	s.wg.Add(1)
	go s.instancePatrol(instanceCheckEvery)

	// DisableDiscovery keeps the refresh loop off whole: the interval
	// is moot when the discover faces must never run.
	if s.opts.RefreshInterval > 0 && !s.opts.DisableDiscovery {
		s.wg.Add(1)
		go s.refreshLoop(actx)
	}
	if s.opts.KeepaliveInterval > 0 {
		s.wg.Add(1)
		go s.keepaliveLoop(actx)
	}
	if s.opts.BoardLogSyncInterval > 0 {
		s.wg.Add(1)
		go s.boardLogSyncLoop(actx)
	}
	s.logf("server: serving %s (grace_ttl=%s)", s.sockPath, s.opts.GraceTTL)
	return nil
}

// Addr is the bound listener address (the unix sock path).
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// SockPath is the daemon socket path.
func (s *Server) SockPath() string { return s.sockPath }

// Leases exposes the lease manager (observation; the API routes all
// mutations through it).
func (s *Server) Leases() *lease.Manager { return s.leases }

// Done closes once every server goroutine has exited after Close.
func (s *Server) Done() <-chan struct{} { return s.done }

// IdleExited closes (exactly once) when the idle-exit window fired with
// no API connections and no live captures — Opts.IdleExit > 0 enables
// the face. The server NEVER Closes itself on idle: serve's main loop
// selects on this and walks its existing graceful shutdown path.
func (s *Server) IdleExited() <-chan struct{} { return s.idleCh }

// idleArmLocked arms the idle-exit timer for the FULL window (caller
// holds mu and has verified no live conns). Live captures do not block
// the arming: the fire closure re-checks them under the lock — a
// capture alive at fire time stands the timer down, and the capture's
// own ending re-arms (captureEnd's hook).
func (s *Server) idleArmLocked() {
	if s.idleExit <= 0 || s.idleFired || s.idleHalted || s.idleTimer != nil {
		return
	}
	s.idleTimer = afterFunc(s.idleExit, s.idleFire)
}

// idleFire is the armed timer's closure: re-verify under the lock that
// the daemon is truly idle (a client may have re-registered after the
// arming; a capture may outlive the window) and only then trigger — one
// log line and the close-once idleCh. Anything else stands the timer
// down silently; whichever ending re-empties the daemon re-arms it.
func (s *Server) idleFire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.idleTimer = nil // this arming is spent either way
	if s.idleExit <= 0 || s.idleFired || s.idleHalted {
		return
	}
	if len(s.conns) > 0 || len(s.captures) > 0 {
		return // a client returned or a capture outlives the window
	}
	s.idleFired = true
	s.logf("idle exit: no clients for %s", s.idleExit)
	close(s.idleCh)
}

// Close shuts the daemon down gracefully: remove the socket path (only
// when it still leads to this daemon), stop accepting, drop every API
// connection (agent-gone), stop the lease reaper, and close every
// board controller connection (TCP close releases the board's
// controller slot — scripts keep running; the next daemon's startup
// audit reports them). The instance lock is released after all that,
// in the trailing goroutine that first waits for the last server
// goroutine to drain and then closes Done. Three corollaries: when
// Done() closes the instance lock is already free; when Close()
// returns the managed board links are already closed while the lock
// may still be held until the drain settles; and a caller whose Done()
// wait budget runs out exits the process — a killed holder's lock is
// released by the OS. Idempotent.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		if s.auditCancel != nil {
			s.auditCancel()
		}
		// the socket name goes first, while the listener is still open
		// and the lock still held: the path-identity check in
		// removeOwnSockPath is only honest against an open listener —
		// and the listener itself never unlinks its own name
		s.removeOwnSockPath()
		closeListener(s.ln)

		// the idle exit stands down for good, BEFORE any ending below
		// can re-arm it: stopCapturesShutdown's capture endings and the
		// conn drops both hook into idleArmLocked, and a window armed
		// mid-shutdown would log a bogus "idle exit" on its way out
		s.mu.Lock()
		s.idleHalted = true
		if s.idleTimer != nil {
			s.idleTimer.Stop()
			s.idleTimer = nil
		}
		s.mu.Unlock()

		// live captures end deliberately at shutdown (files closed,
		// done pushes "stopped" — best effort toward connections that
		// drop moments later; proto.go's capture contract)
		s.stopCapturesShutdown()

		s.mu.Lock()
		conns := make([]*clientConn, 0, len(s.conns))
		for cc := range s.conns {
			conns = append(conns, cc)
		}
		sups := make([]*daemonBoard, 0, len(s.sups))
		for _, db := range s.sups {
			sups = append(sups, db)
		}
		s.mu.Unlock()
		for _, cc := range conns {
			cc.drop()
		}
		// live relays end with the daemon: every board-side link closes
		// here (r.end drops the relay's conn — the drop above already
		// accounted most of it, each teardown once-guarded), so the two
		// pumps see the end and the wg settles inside its budget.
		s.mu.Lock()
		relays := make([]*relay, 0, len(s.relays))
		for _, r := range s.relays {
			relays = append(relays, r)
		}
		s.mu.Unlock()
		for _, r := range relays {
			r.end()
		}
		s.leases.Close()
		if closeAtSups != nil {
			closeAtSups()
		}
		for _, db := range sups {
			// under connectMu: an in-flight connect (warmController /
			// lease USB / teardown) finishes first, so the controller it
			// installs is the one sup.Close reclaims — outside the
			// critical section a re-dial racing the close leaks one
			// extra controller connection (benign at exit, still wrong).
			db.connectMu.Lock()
			db.sup.Close()
			db.connectMu.Unlock()
		}
		go func() {
			s.wg.Wait()
			// the lock goes only after the drain — an in-flight board
			// crossing (a reconcile, say) keeps it held past Close's
			// return, so a Done() waiter never sees a free lock with
			// the daemon still working. A failed release is one line;
			// Done() closes either way.
			if err := s.releaseInstanceLock(); err != nil {
				s.logf("instance lock: release failed: %v", err)
			}
			close(s.done)
		}()
	})
}

// ---------------------------------------------------------------------------
// loops
// ---------------------------------------------------------------------------

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			if isTemporary(err) {
				continue
			}
			s.logf("server: accept: %v", err)
			return
		}
		s.handleConn(c)
	}
}

// isTemporary reports accept errors worth retrying.
func isTemporary(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Temporary()
}

// handleConn wires one accepted connection: registers it, launches the
// writer and reader goroutines.
func (s *Server) handleConn(c net.Conn) {
	s.mu.Lock()
	s.connSeq++
	cc := &clientConn{
		srv:        s,
		conn:       c,
		outbound:   make(chan any, outboundQ),
		holder:     fmt.Sprintf("conn-%d", s.connSeq),
		replyWait:  defaultReplyWait,
		relayReady: make(chan struct{}),
	}
	s.conns[cc] = struct{}{}
	// every connection is born into its own generated holder's set; a
	// later request carrying a holder moves it (bindHolder)
	if s.holderConns[cc.holder] == nil {
		s.holderConns[cc.holder] = map[*clientConn]struct{}{}
	}
	s.holderConns[cc.holder][cc] = struct{}{}
	// idle-exit hook: a live connection disarms the pending window (a
	// client returned; the fire closure re-checks under this same lock,
	// so a Stop()-too-late race is still refused)
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	s.mu.Unlock()

	s.wg.Add(2)
	go cc.writeLoop()
	go cc.readLoop()
}

// writeLoop serializes every outbound message onto the connection.
// An OVERSIZE message (ErrMsgOversize — a reply some face built above
// MaxMsgBytes) is the daemon's own construction bug, never a dead
// peer: a Reply gets the honest same-id server-class refusal (the
// caller gets an answer naming the cap — never the silent stall a
// dropped reply would leave), anything else is dropped with
// accounting. The connection survives either way.
func (cc *clientConn) writeLoop() {
	defer cc.srv.wg.Done()
	for m := range cc.outbound {
		if hm, ok := m.(relayHandoffMsg); ok {
			// the relay's success reply — this conn's LAST framed
			// JSON. Write it, signal the relay body (the reply is
			// fully written before any board byte is pumped), and exit
			// WITHOUT closing the conn — the two pumps own it from
			// here. A write failure falls through to the loop's end:
			// relayReady still closes there, and the teardown owns the
			// conn.
			if err := WriteMsg(cc.conn, hm.reply); err != nil {
				break // dead peer
			}
			close(cc.relayReady)
			return
		}
		if err := WriteMsg(cc.conn, m); err != nil {
			if !errors.Is(err, ErrMsgOversize) {
				break // dead peer: the reader's error path drops the conn
			}
			cc.srv.logf("server: outbound message above the %d-byte cap (%v) — replaced/dropped, connection kept", MaxMsgBytes, err)
			if rep, ok := m.(*Reply); ok {
				if werr := WriteMsg(cc.conn, &Reply{Type: "reply", ID: rep.ID,
					Error: &RPCError{Class: "server", Msg: fmt.Sprintf(
						"reply exceeded the internal wire's %d-byte message cap — the call ran but its result cannot cross whole; narrow the ask (bounded views, windows, previews)", MaxMsgBytes)}}); werr == nil {
					continue
				}
			}
			continue
		}
	}
	// the writer is leaving. wloopGone (under wmu) closes the
	// beginRelay window: a hand-off attempted after this point refuses
	// and tears down instead of waiting on a relayReady that would
	// never close. When the hand-off was already queued but never
	// written (the writer died on an earlier message), relayReady
	// closes HERE — runRelay proceeds onto a dead conn and the pumps'
	// teardown takes it from there. Exactly one of the two close sites
	// can run: the hand-off return above never reaches this line.
	cc.wmu.Lock()
	cc.wloopGone = true
	handoff := cc.relaying
	cc.wmu.Unlock()
	if handoff {
		close(cc.relayReady)
	}
	cc.conn.Close()
}

// readLoop dispatches requests until the stream ends. A frame-layer
// violation (oversize) ends the connection; a payload that is not JSON
// keeps the framing in sync and gets a server-class error reply. A
// SUCCESSFUL stream_relay ends the dispatching for good: the reply is
// handed over (beginRelay — the conn's last framed JSON) and this
// goroutine becomes the relay's client→board pump (runRelay).
func (cc *clientConn) readLoop() {
	defer cc.srv.wg.Done()
	s := cc.srv
	for {
		payload, err := ReadFrame(cc.conn)
		if err != nil {
			s.dropConn(cc)
			return
		}
		var req Request
		if jerr := json.Unmarshal(payload, &req); jerr != nil {
			if !cc.send(&Reply{Type: "reply", Error: &RPCError{Class: "server", Msg: "malformed JSON payload: " + jerr.Error()}}) {
				return
			}
			continue
		}
		reply := s.process(cc, &req)
		if cc.relay != nil {
			// the relay's success reply is this conn's last framed
			// JSON — hand the socket over to the two pumps.
			if !cc.beginRelay(reply) {
				cc.relay.end() // the reply can never cross: close the board link, drop the conn
				return
			}
			cc.runRelay()
			return
		}
		if !cc.send(reply) {
			return
		}
	}
}

// dropConn is the one-way teardown of a connection: unsubscribe from
// every board's events, signal agent-gone for its holder when it was
// the holder's last live connection, stop the writer. Idempotent per
// connection.
func (s *Server) dropConn(cc *clientConn) { cc.drop() }

func (cc *clientConn) drop() {
	cc.dropO.Do(func() {
		s := cc.srv
		s.mu.Lock()
		delete(s.conns, cc)
		for mac6, set := range s.watchers {
			delete(set, cc)
			if len(set) == 0 {
				delete(s.watchers, mac6)
			}
		}
		// per-holder liveness: the grace countdown starts only when this
		// was the holder's LAST live connection — two processes may
		// present one holder id (one agent's CLI and its MCP server),
		// and the survivor's lease must not wobble. Holder-less conns
		// ride the same sets under their generated ids; no lease sits
		// under those, so the agent-gone call there is a no-op.
		holder := cc.holder_()
		// last defaults true (no set — a conn that never joined one): the over-fire direction is deliberate — it restores pre-change behavior and a live peer recovers via adopt-within-TTL, while under-fire would leak leases (live forever, holder gone).
		last := true
		if set := s.holderConns[holder]; set != nil {
			delete(set, cc)
			if len(set) == 0 {
				delete(s.holderConns, holder)
			} else {
				last = false
			}
		}
		// idle-exit hook: the LAST departure arms the window (captures
		// do not block arming — the fire closure re-checks them under
		// this lock and a live capture stands it down instead)
		if len(s.conns) == 0 {
			s.idleArmLocked()
		}
		s.mu.Unlock()

		// Re-check seam: `last` was computed above,
		// but this goroutine released s.mu before acting on it — a
		// same-holder bindHolder may have joined the set in that gap, and
		// firing agent-gone then would grace a holder that demonstrably
		// has a live connection. Two-phase check: re-acquire s.mu and
		// re-check the set (leases are never called under s.mu anywhere,
		// so re-acquiring here opens no lock-ordering edge; a bind
		// landing in the residual gap after the re-check still over-fires
		// — the safe direction, see the last-fallback note above).
		if last {
			s.mu.Lock()
			last = len(s.holderConns[holder]) == 0
			s.mu.Unlock()
		}
		if last {
			s.leases.OnAgentGone(holder)
		}
		s.logf("server: conn dropped (holder=%s)", holder)

		cc.wmu.Lock()
		cc.wdead = true
		close(cc.outbound)
		cc.wmu.Unlock()
		cc.conn.Close()
	})
}

// send queues one message; false means the connection is gone and the
// reader should stop. Never panics after drop (flag + close share wmu).
// A reply that meets a full all-replies queue (a pipelining client
// that stopped reading — the original wedge) does NOT block: it
// waits up to replyWait for the writer to drain a slot, with wmu
// RELEASED between polls (broadcast and every other connection keep
// flowing; only this connection's reader pauses), and only then takes
// the last resort — evicting the oldest queued reply, logged and
// counted. Never a stall, never a silent drop.
func (cc *clientConn) send(m any) bool {
	wait := cc.replyWait
	if wait <= 0 {
		wait = defaultReplyWait
	}
	deadline := time.Now().Add(wait)
	for {
		cc.wmu.Lock()
		res := cc.enqueueLocked(m)
		if res != qWedged {
			cc.wmu.Unlock()
			return res == qEnqueued
		}
		cc.wmu.Unlock()
		if time.Now().After(deadline) {
			cc.wmu.Lock()
			defer cc.wmu.Unlock()
			return cc.lastResortEvictEnqueueLocked(m)
		}
		time.Sleep(replyWaitPoll) // wmu released: the writer (and only it) may drain
	}
}

// sendLocked is send() for callers already holding srv.mu (both
// serialize on cc.wmu; the server lock only guards the watcher set).
// It NEVER waits: events drop themselves on a full queue, and a reply
// reaching the wedge here (broadcast never sends one — belt and
// braces) is dropped with accounting rather than stall the daemon
// under srv.mu.
func (cc *clientConn) sendLocked(m any) bool {
	cc.wmu.Lock()
	defer cc.wmu.Unlock()
	switch cc.enqueueLocked(m) {
	case qGone:
		return false
	case qWedged:
		cc.repliesLost++
		cc.srv.logf("server: outbound queue wedged (holder=%s) — message dropped under srv.mu rather than stall the daemon (reply lost #%d)", cc.holder_(), cc.repliesLost)
		return true
	default:
		return true
	}
}

// enqueueResult is the non-blocking enqueue outcome.
type enqueueResult int

const (
	qEnqueued enqueueResult = iota // queued (or an event dropped per policy)
	qWedged                        // full queue, no event to evict — caller decides; never resolve it here
	qGone                          // connection is dead
)

// enqueueLocked queues one outbound message (caller holds wmu). The
// delivery policy (proto.go): events are fire-and-forget — an event
// meeting a full queue drops itself (the fw's tap semantics — a slow
// agent must not stall the board's read loop); a reply meeting a full
// queue evicts the oldest QUEUED EVENT and never blocks. The one shape
// enqueueLocked refuses to resolve here is a full queue holding NO
// events — a pipelining client that parked 256+ replies and stopped
// reading (send() waits boundedly for that one; sendLocked accounts
// and drops) — because every resolution available under wmu is either
// a block or a reply eviction, and those are the caller's call.
func (cc *clientConn) enqueueLocked(m any) enqueueResult {
	if cc.wdead || cc.relaying {
		// relaying: the relay reply was the last framed JSON this conn
		// ever carries — later enqueues (events, capture pushes) refuse
		// exactly like a dead conn's.
		return qGone
	}
	for {
		select {
		case cc.outbound <- m:
			return qEnqueued
		default:
		}
		if _, isEvent := m.(EventPush); isEvent {
			cc.srv.logf("server: outbound queue full (holder=%s) — event dropped", cc.holder_())
			return qEnqueued // per policy: done, nothing further to do
		}
		if cc.evictOldestEventLocked() {
			cc.srv.logf("server: outbound queue full (holder=%s) — oldest queued event evicted for the reply (replies are never silently dropped)", cc.holder_())
			continue // the freed slot is ours (only wmu holders enqueue): retry
		}
		return qWedged
	}
}

// lastResortEvictEnqueueLocked ends the bounded reply wait: the queue
// is still full of replies and the writer has not drained a slot. The
// oldest queued message goes — logged and counted, never silent — and
// ours takes the slot. Strictly non-blocking: the caller holds wmu,
// the popped slot is refilled by us (the only enqueuer under wmu), and
// the writer only ever receives.
func (cc *clientConn) lastResortEvictEnqueueLocked(m any) bool {
	if cc.wdead {
		return false
	}
	select {
	case old := <-cc.outbound:
		if _, isEvent := old.(EventPush); isEvent {
			cc.srv.logf("server: outbound queue (holder=%s) — oldest queued event evicted after the bounded wait", cc.holder_())
		} else {
			cc.repliesLost++
			cc.srv.logf("server: outbound queue wedged (holder=%s) — oldest queued reply (id %v) evicted after %s (reply lost #%d)", cc.holder_(), replyID(old), cc.replyWait, cc.repliesLost)
		}
		cc.outbound <- m // the slot we just freed: cannot block under wmu
		return true
	default:
		// the writer drained during the wait — a plain enqueue fits
		select {
		case cc.outbound <- m:
			return true
		default:
			// unreachable under wmu (only wmu holders enqueue, and we
			// hold it); account the loss loudly rather than stall
			cc.repliesLost++
			cc.srv.logf("server: outbound queue (holder=%s) — reply dropped in the unreachable full-after-drain shape (reply lost #%d)", cc.holder_(), cc.repliesLost)
			return true
		}
	}
}

// replyID digs the id out of a queued reply for the eviction log.
func replyID(m any) any {
	if r, ok := m.(*Reply); ok {
		return r.ID
	}
	return "?"
}

// evictOldestEventLocked removes the OLDEST queued event from the
// outbound queue (caller holds wmu), reporting whether one was found.
// Every receive is non-blocking — the writer goroutine also receives
// from the queue and may drain it concurrently, so a bare receive
// could block under wmu. Queued replies encountered
// on the way rotate to the back — preserved, never dropped.
func (cc *clientConn) evictOldestEventLocked() bool {
	n := len(cc.outbound)
	for i := 0; i < n; i++ {
		select {
		case m := <-cc.outbound:
			if _, isEvent := m.(EventPush); isEvent {
				return true
			}
			cc.outbound <- m // the slot just freed: cannot block under wmu
		default:
			return false // the writer drained it: nothing to evict
		}
	}
	return false
}

// holder_ reads the bound holder.
func (cc *clientConn) holder_() string {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	return cc.holder
}

// bindHolder applies the holder rules: the first request carrying a
// holder binds the connection; a conflicting one is a protocol error.
// A first bind also moves the connection into the holder's live set
// (holderConns) — out of the generated id it was born under.
func (cc *clientConn) bindHolder(h string) *RPCError {
	if h == "" {
		return nil
	}
	from := ""
	cc.mu.Lock()
	if cc.holderBound && cc.holder != h {
		err := &RPCError{Class: "holder", Msg: fmt.Sprintf("connection bound to holder %q, request says %q", cc.holder, h)}
		cc.mu.Unlock()
		return err
	}
	if !cc.holderBound {
		from = cc.holder
		cc.holder = h
		cc.holderBound = true
	}
	// cc.mu is released BEFORE srv.mu is taken: srv.mu nests ABOVE
	// conn.mu elsewhere (holder_() under srv.mu in sendLocked and
	// broadcast), so the two must never be held the other way round.
	cc.mu.Unlock()
	if from == "" {
		return nil // already bound to this holder: nothing moves
	}
	s := cc.srv
	s.mu.Lock()
	// leave the generated id's set (delete on a nil map — a conn built
	// outside handleConn never joined one — is a no-op)
	delete(s.holderConns[from], cc)
	if len(s.holderConns[from]) == 0 {
		delete(s.holderConns, from)
	}
	// join the holder's set — unless a concurrent drop (server Close)
	// already tore this conn out of s.conns: that drop accounted it
	// under the holder above, and re-adding would pin the set open
	if _, live := s.conns[cc]; live {
		if s.holderConns[h] == nil {
			s.holderConns[h] = map[*clientConn]struct{}{}
		}
		s.holderConns[h][cc] = struct{}{}
	}
	s.mu.Unlock()
	return nil
}

// ---------------------------------------------------------------------------
// request dispatch
// ---------------------------------------------------------------------------

// process runs one request to its reply.
func (s *Server) process(cc *clientConn, req *Request) *Reply {
	// la_capture owns its own ceiling: the blocking pull rides the
	// arm's max_ms bound (seconds clamped, the 600s fw cap when
	// omitted) plus the read-back slack — the generic 60s would kill
	// every honest long capture mid-pull and land it incomplete.
	timeout := s.opts.RequestTimeout
	if req.Type == "la_capture" {
		timeout = laCaptureCeil(req.MaxSeconds)
	}
	if req.Type == "ota.push" {
		// the activate leg's reboot-return wait alone is bounded at 60s
		// (ota.ReturnWaitBound; the TCP return measured at ~8s) — the
		// default ceiling would kill every honest push mid-wait
		timeout = s.opts.RequestTimeout + otaPushCeil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if herr := cc.bindHolder(req.Holder); herr != nil {
		return &Reply{Type: "reply", ID: req.ID, Error: herr}
	}

	// the seat-window gate: a board-touching request whose target sits
	// inside an active maintenance window refuses class busy BEFORE
	// its handler runs — zero dial, zero op, zero subscription (the
	// read-only faces and the window face itself pass through).
	if werr := s.seatWindowGate(req); werr != nil {
		return &Reply{Type: "reply", ID: req.ID, Error: werr}
	}

	var result any
	var err error
	switch req.Type {
	case "daemon_info": // the daemon's identity: version/pid/sock/started_at (v0.8.1)
		result, err = s.hDaemonInfo()
	case "ping": // daemon_info + ok:true — the backwards-compatible liveness probe
		result, err = s.hPing()
	case "shutdown_if_idle": // the idle handoff: a version-mismatched spawner's clean exit request
		result, err = s.hShutdownIfIdle(cc)
	case "list_boards":
		result, err = s.hListBoards()
	case "board_status":
		result, err = s.hBoardStatus(ctx, req)
	case "lease":
		result, err = s.hLease(ctx, cc, req)
	case "release":
		result, err = s.hRelease(cc, req)
	case "eval":
		result, err = s.hEval(ctx, cc, req, false)
	case "submit":
		result, err = s.hEval(ctx, cc, req, true)
	case "script_start":
		result, err = s.hScriptStart(ctx, cc, req)
	case "script_stop":
		result, err = s.hScriptStop(ctx, cc, req)
	case "fs_write":
		result, err = s.hFsWrite(ctx, cc, req)
	case "fs_read":
		result, err = s.hFsRead(ctx, req)
	case "fs_rm":
		result, err = s.hFsRm(ctx, cc, req)
	case "session_reset":
		result, err = s.hSessionReset(ctx, cc, req)
	case "op":
		result, err = s.hOp(ctx, cc, req)
	case "watch_events":
		result, err = s.hWatchEvents(ctx, cc, req)
	case "stream_read": // board→host subscription drain (v8 face)
		result, err = s.hStreamRead(ctx, cc, req)
	case "boot_receipts": // the banner receipt history view
		result, err = s.hBootReceipts(ctx, req)
	case "board_logs": // the per-board persisted log history (offline-capable)
		result, err = s.hBoardLogs(ctx, req)
	case "window_open": // the seat window: the maintenance stand-down (see proto.go's seat-window section)
		result, err = s.hWindowOpen(req)
	case "window_close": // …and its two endings: one board, or all maintenance
		result, err = s.hWindowClose(req)
	case "window_status": // the active windows (ro, daemon-local)
		result, err = s.hWindowStatus()
	case "stream_relay": // the raw byte relay over the board link (relay.go; the window's token exception is the one passage)
		result, err = s.hStreamRelay(cc, req)
	case "job_wait":
		result, err = s.hJobWait(ctx, req)
	case "capture_start":
		result, err = s.hCaptureStart(ctx, cc, req)
	case "capture_stop":
		result, err = s.hCaptureStop(req)
	case "boards_pin":
		result, err = s.hBoardsPin(req)
	case "boards_unpin":
		result, err = s.hBoardsUnpin(req)
	case "boards_alias": // the alias write face: name a board in boards.conf
		result, err = s.hBoardsAlias(req)
	case "boards_unalias": // …and remove a pure alias line again
		result, err = s.hBoardsUnalias(req)
	case "creds.psk_clear": // the owner's USB-only board PSK wipe + immediate self-reconcile (pskclear.go)
		result, err = s.hCredsPSKClear(ctx, cc, req)
	case "la_capture": // the blocking listen capture (own ceiling, above)
		result, err = s.hLaCapture(ctx, cc, req)
	case "la_list": // the landed-object reads + L1 crossings (local)
		result, err = s.hLaList(req)
	case "la_info":
		result, err = s.hLaInfo(req)
	case "la_frames":
		result, err = s.hLaFrames(req)
	case "la_repeat":
		result, err = s.hLaRepeat(req)
	case "la_decode_uart":
		result, err = s.hLaDecodeUART(req)
	case "la_edges": // the edge analysis crossings (daemon-local)
		result, err = s.hLaEdges(req)
	case "la_runs":
		result, err = s.hLaRuns(req)
	case "la_hist":
		result, err = s.hLaHist(req)
	case "la_measure":
		result, err = s.hLaMeasure(req)
	case "la_diff":
		result, err = s.hLaDiff(req)
	case "la_decode_wire":
		result, err = s.hLaDecodeWire(req)
	case "la_decode_bus": // the samples capture's i2c/spi decode
		result, err = s.hLaDecodeBus(req)
	case "la_search": // the analysis crossings (daemon-local)
		result, err = s.hLaSearch(req)
	case "la_activity":
		result, err = s.hLaActivity(req)
	case "la_bits":
		result, err = s.hLaBits(req)
	case "la_adjacent":
		result, err = s.hLaAdjacent(req)
	case "la_glitch":
		result, err = s.hLaGlitch(req)
	case "la_eye":
		result, err = s.hLaEye(req)
	case "la_align":
		result, err = s.hLaAlign(req)
	case "la_export":
		result, err = s.hLaExport(req)
	case "ota.push": // the fleet push (own ceiling, above; lease-gated)
		result, err = s.hOtaPush(ctx, cc, req)
	case "ota.status": // the ro ota observation (no lease)
		result, err = s.hOtaStatus(ctx, req)
	case "fw_versions": // the fleet reconciliation view (ro, no board contact)
		result, err = s.hFwVersions(ctx, req)
	case "fw_fetch": // the sha-pinned image download (ro, no board contact)
		result, err = s.hFwFetch(ctx, req)
	default:
		err = &RPCError{Class: "server", Msg: "unknown request type " + strconv.Quote(req.Type)}
	}
	if err != nil {
		return &Reply{Type: "reply", ID: req.ID, Error: s.toRPC(err)}
	}
	return &Reply{Type: "reply", ID: req.ID, Result: result}
}

// toRPC maps an error into the wire taxonomy (proto.go): board classes
// verbatim, lease/resolve/holder/unreachable classes structured. A
// board-touching failure (boardErr) additionally carries the
// pathology fields — cause (four-value taxonomy), last_seen_age_ms,
// lease_state — and (spec §6.2) an agent-facing Msg: the composed
// sentence for the machine-chain wraps (the raw Go chain is
// daemon-log material, never the seat's text — the anti-goal), or the
// wrap's own authored text verbatim for the coached refusals
// (boardFailVerbatim's sites).
func (s *Server) toRPC(err error) *RPCError {
	var operr *replclient.OpError
	if errors.As(err, &operr) {
		return &RPCError{Class: operr.Class, Msg: operr.Msg}
	}
	var held *lease.ErrHeld
	if errors.As(err, &held) {
		e := &RPCError{Class: "held", Msg: held.Error(), Holder: held.Holder, Since: held.Since.Format(time.RFC3339)}
		if held.GraceExpiring() {
			e.GraceExpiry = held.GraceExpiry.Format(time.RFC3339)
		}
		return e
	}
	var rpc *RPCError
	if errors.As(err, &rpc) {
		// a pre-shaped RPCError crosses as-is (its class is deliberate —
		// the api-class daemon refusals); the pathology fields still
		// attach when a boardErr wraps it. Copy-on-annotate (a review
		// minor): the found RPCError is the caller's
		// object (an error value handed to the daemon — a cached or
		// shared refusal, an errors.Join limb); annotating it in place
		// would leak THIS crossing's cause/last_seen into every later
		// sighting of the same error. The copy keeps the original
		// untouched and the annotation per-reply.
		var be *boardErr
		if errors.As(err, &be) {
			cp := *rpc
			age := s.lastSeenAgeMS(be.mac6)
			cp.Cause = boardOpCause(err)
			cp.LastSeenAgeMS = &age
			cp.LeaseState = s.leaseStateOf(be.mac6)
			return &cp
		}
		return rpc
	}
	var e *RPCError
	switch {
	case errors.Is(err, lease.ErrNotHeld):
		e = &RPCError{Class: "not_held", Msg: err.Error()}
	case errors.Is(err, lease.ErrTeardownInProgress):
		e = &RPCError{Class: "teardown", Msg: err.Error()}
	case errors.Is(err, board.ErrControllerSlotHeld):
		e = &RPCError{Class: "slot_held", Msg: err.Error()}
	// The two channel-security verdicts (checked before the
	// unreachable wrap they ride inside — the class IS the verdict an
	// agent branches on; the hint carries the remedy).
	case errors.Is(err, replclient.ErrPSKMismatch):
		e = &RPCError{Class: "psk_mismatch", Msg: err.Error(), Hint: hintPSKMismatch}
	case errors.Is(err, ErrLegacyRefused):
		e = &RPCError{Class: "legacy_refused", Msg: err.Error(), Hint: hintLegacyRefused}
	// The transient full-board refusal (the live-noise-link guard, the
	// undelivered message 1): no key verdict, no plaintext route — the
	// unreachable class with the close-the-relays coaching, the raw
	// chain staying daemon-log material.
	case errors.Is(err, errSecDialTransient):
		e = &RPCError{Class: "unreachable", Msg: err.Error(), Hint: hintSecDialTransient}
	case errors.Is(err, errUnreachable):
		e = &RPCError{Class: "unreachable", Msg: err.Error()}
	default:
		e = &RPCError{Class: "server", Msg: err.Error()}
	}
	var be *boardErr
	if errors.As(err, &be) {
		age := s.lastSeenAgeMS(be.mac6)
		lease := s.leaseStateOf(be.mac6)
		e.Cause = boardOpCause(err)
		e.LastSeenAgeMS = &age
		e.LeaseState = lease
		if !be.verbatim {
			// spec §6.2: the machine Go chain (dial tcp/read
			// tcp/replclient) never reaches the seat — the Msg is the
			// composed sentence (op, cause taxonomy, last-seen, lease
			// word, retry coaching; agentFail's plain shape), the raw
			// chain rides the daemon log only.
			what := be.op
			if what == "" {
				what = "request"
			}
			s.logf("server: board %s %s failed (cause: %s): %v", be.mac6, what, e.Cause, err)
			e.Msg = fmt.Sprintf("board %s: %s failed (cause: %s; %s); lease %s; retry shortly",
				be.mac6, what, e.Cause, lastSeenClause(age), lease)
		}
	}
	return e
}

// resolve maps a selector to one board, classifying resolve failures.
func (s *Server) resolve(selector string) (discover.Board, *RPCError) {
	b, err := s.reg.Resolve(selector)
	if err != nil {
		class := "no_board"
		if strings.Contains(err.Error(), "ambiguous") {
			class = "ambiguous"
		}
		return discover.Board{}, &RPCError{Class: class, Msg: err.Error()}
	}
	return b, nil
}

// staleAfter is the staleness window: a board with no live
// discovery source whose last protocol crossing is older than this (or
// never happened) reports stale:true — last-known only, nothing
// dialable. A live source or a fresh crossing keeps the board current.
const staleAfter = 30 * time.Second

// boardView renders one registry entry for list/status replies. The
// boot-identity fields ride the same enriched hello the
// fw/fw_version pair does — boot_epoch/reset_reason appear once the
// daemon has sighted the board, absent before (honest: nothing to
// report), epoch 0 = a fw without the counter. last_seen is the
// daemon's most recent protocol crossing (tap hello or op reply),
// from the daemon-side board state. The freshness face adds the explicit
// freshness face: transport (the current ACTUAL route, "" when never
// connected), last_seen_age_ms (numeric; -1 = never crossed), and
// stale (no live source AND no crossing within staleAfter —
// never-crossed counts as infinitely old). The model pair closes the
// view: model_source is ALWAYS present — conf (a boards.conf model=
// override), efuse (the board's eFuse model record: the daemon's model
// table names it, or on a table miss leaves it unnamed), or unknown —
// and model rides along only when a link names one, so an unknown
// board and a table miss both have no model key at all (honest
// absence, not a blank; the source tells them apart). The raw record
// (model_id + mfg_date) is shown beside the verdict whenever the
// sighting carried it — under a conf override or a table miss too —
// and neither key exists without it.
func (s *Server) boardView(b discover.Board) map[string]any {
	v := map[string]any{
		"mac6":     b.MAC6,
		"alias":    b.Alias,
		"sources":  b.Sources,
		"host":     b.Host,
		"ip":       b.IP, // browse-resolved A/AAAA — the address the daemon dials first
		"port":     b.Port,
		"usb_path": b.USBPath,
	}
	fw, fwVer := "", ""
	if b.Hello != nil {
		fw = b.Hello.FwBuild
		fwVer = b.Hello.FwVersion // semver beside the build id (esp_app_desc face)
		v["boot_epoch"] = int64(b.Hello.BootEpoch)
		v["reset_reason"] = b.Hello.ResetReason
		v["protocol_ver"] = b.Hello.ProtocolVer // the protocol era the hello sighted (v7 = the log/script event sources, bench.wasm.plan, the numeric caps table) — the seat's feature gate
		if b.Hello.Chip != "" {                 // the pairing source rides the same sighting
			v["chip"] = b.Hello.Chip
		}
		if b.Hello.PanicLast != nil { // the last-panic summary, verbatim passthrough
			v["panic_last"] = b.Hello.PanicLast
		}
		if b.Hello.OtaSlot != "" { // the v10 ota identity trio, hello passthrough (absent on pre-v10 fw — honest nothing)
			v["ota_slot"] = b.Hello.OtaSlot
			v["ota_img_state"] = b.Hello.OtaImgState
			v["ota_sha"] = b.Hello.OtaSha
		}
	}
	v["fw"] = fw
	v["fw_version"] = fwVer
	if b.Model != "" {
		v["model"] = b.Model
	}
	v["model_source"] = b.ModelSource
	if b.HasEfuseModel { // the raw eFuse identity, whatever the verdict above
		v["model_id"] = b.ModelID
		v["mfg_date"] = b.MfgDate
	}
	s.mu.Lock()
	db := s.sups[b.MAC6]
	var last time.Time
	var transport string
	var secSeen, pskVerdict string
	if db != nil {
		last = db.lastSeen
		transport = db.sup.Transport()
		secSeen, pskVerdict = db.secSeen, db.pskVerdict
	}
	s.mu.Unlock()
	age := int64(-1)
	if !last.IsZero() {
		age = time.Since(last).Milliseconds()
	}
	v["transport"] = transport
	v["last_seen_age_ms"] = age
	v["stale"] = len(b.Sources) == 0 && (last.IsZero() || time.Since(last) >= staleAfter)
	if !last.IsZero() {
		v["last_seen"] = last.UTC().Format(time.RFC3339)
	}
	// Channel-security face: sec — the hello sighting's own word when
	// it carries one, else the daemon's dial memory, else the TXT
	// advertisement, else unknown; psk — the Noise key check's verdict
	// ("unknown" until a Noise dial has actually run — a plaintext
	// success says nothing about a key). Status words only: no key
	// material ever crosses this view.
	sec := "unknown"
	if b.Hello != nil && b.Hello.Sec != "" {
		sec = b.Hello.Sec
	} else if secSeen != "" {
		sec = secSeen
	} else if txt := b.Sec(); txt != "" {
		sec = txt
	}
	v["sec"] = sec
	if pskVerdict == "" {
		pskVerdict = "unknown"
	}
	v["psk"] = pskVerdict
	// provision_state (the provision face): state + coaching only —
	// ok | credless | vault-empty | vault-error, absent before any
	// sighting (the daemon cannot know a never-crossed board's
	// credentials without the crossing this view must never trigger).
	if st := s.provisionStateOf(b); st != "" {
		v["provision_state"] = string(st)
	}
	// fw_update: the reminder poller's behind-board
	// annotation — honestly absent with no snapshot, no sighting, or a
	// current board.
	if u := s.fwUpdateFor(b.Hello); u != nil {
		v["fw_update"] = u
	}
	return v
}

// leaseSummaryOf renders one LeaseState in the shape board_status's
// lease leg already serializes: holder/session/since always,
// grace_deadline only while grace counts down. The list column
// mirrors it verbatim — one lease shape across both faces.
func leaseSummaryOf(ls lease.LeaseState) map[string]any {
	m := map[string]any{
		"holder": ls.Holder, "session": ls.Session,
		"since": ls.Since.Format(time.RFC3339),
	}
	if !ls.GraceDeadline.IsZero() {
		m["grace_deadline"] = ls.GraceDeadline.Format(time.RFC3339)
	}
	return m
}

// ---------------------------------------------------------------------------
// the daemon-self face: daemon_info / ping / shutdown_if_idle (v0.8.1)
//
// Three holder-less, zero-board-contact requests. daemon_info and ping
// answer the daemon's own identity — the version-handoff pair's read
// half (a client's ensureDaemon probes daemon_info and compares
// versions before deciding to hand the socket over). shutdown_if_idle
// is the pair's action half: an idle daemon asked by a newer client
// stands itself down so the spawner can replace it; a busy one refuses
// with the census (never killed).
// ---------------------------------------------------------------------------

// daemonInfoMap is the identity both daemon_info and ping carry.
// daemonVersion/startedAt are written once in New but read here under
// s.mu anyway (the captureRoot precedent): tests retarget the version
// string post-start under the same lock, and the pair costs one
// critical section on a rare request.
func (s *Server) daemonInfoMap() map[string]any {
	s.mu.Lock()
	ver, born := s.daemonVersion, s.startedAt
	s.mu.Unlock()
	m := map[string]any{
		"version":        ver,
		"pid":            os.Getpid(),
		"sock":           s.sockPath,
		"started_at":     born.UTC().Format(time.RFC3339),
		"board_logs_dir": s.boardLogs.Dir(),
	}
	// the instance lock the daemon holds beside its socket (the
	// one-daemon guarantee) — a daemon predating the lock omits the key.
	if s.lock != nil {
		m["instance_lock"] = s.lock.Path()
	}
	// the seat windows while any is active (one snapshot: the count and
	// the map cannot disagree) — the maintenance state an idle probe
	// needs before it pokes a board.
	if snap := s.seatWindows.Snapshot(); snap.All != nil || len(snap.Boards) > 0 {
		m["seat_windows"] = seatWindowsMap(snap, time.Now())
	}
	return m
}

// hDaemonInfo answers the daemon's identity: version, pid, sock,
// started_at. Pure read, no state touched.
func (s *Server) hDaemonInfo() (any, error) {
	return s.daemonInfoMap(), nil
}

// hPing answers daemon_info plus ok:true — a liveness probe older
// clients can call without knowing daemon_info exists.
func (s *Server) hPing() (any, error) {
	m := s.daemonInfoMap()
	m["ok"] = true
	return m, nil
}

// shutdownHandoffDelay is the reply-flush window between
// shutdown_if_idle answering {"shutdown":true} and the idle channel
// closing: the reply rides the caller's own outbound queue, and the
// graceful shutdown that follows would drop the connection before the
// bytes crossed. 25ms is many orders beyond a local unix-socket write.
const shutdownHandoffDelay = 25 * time.Millisecond

// hShutdownIfIdle is the idle handoff. The caller — typically a newer
// client's ensureDaemon that found an older daemon on the socket —
// asks the daemon to stand down so a matching version can take the
// socket. The daemon's side of the bargain:
//
//   - BUSY (other connections live, captures running, leases held, or
//     a maintenance window open): refuse with the census —
//     {shutdown:false, busy:true, ...}. A working daemon is never
//     killed on a version probe.
//   - IDLE: answer {shutdown:true} and arm one short handoff timer
//     that closes the idle channel — the exact signal the idle-exit
//     face already uses — so serve's main loop walks its EXISTING
//     graceful shutdown (socket removed, board links closed, scripts
//     keep running). The 25ms window lets the reply flush first.
//
// Concurrency: the lease snapshot is read BEFORE s.mu (the manager's
// own locks never nest under the server lock — its callbacks re-enter
// server code); the seat-window count rides the store's own leaf lock
// the same way. The busy census itself runs under s.mu; the handoff
// timer's closure re-checks idleFired under the same lock, so
// idleFire and the handoff can never double-close the channel, and a
// Close that already started stands the closure down (the closed
// channel check) without a panic anywhere.
func (s *Server) hShutdownIfIdle(cc *clientConn) (any, error) {
	// The lease count rides the manager's own lock — taken BEFORE s.mu
	// and never under it (lease expiry callbacks call back into server
	// code; nesting would invert the lock order). The seat-window
	// count rides the store's own leaf lock the same way: an active
	// maintenance window is work-in-progress the census must count.
	leases := len(s.leases.Snapshot())
	seatWindows := s.seatWindows.ActiveCount()

	s.mu.Lock()
	// already on the way out (an earlier handoff armed, the idle exit
	// fired, or Close began): the honest answer is the same promise.
	if s.idleFired || s.idleHalted {
		s.mu.Unlock()
		return map[string]any{"shutdown": true, "pid": os.Getpid()}, nil
	}
	otherConns := 0
	for c := range s.conns {
		if c != cc {
			otherConns++
		}
	}
	captures := len(s.captures)
	if otherConns > 0 || captures > 0 || leases > 0 || seatWindows > 0 {
		s.mu.Unlock()
		busy := map[string]any{
			"shutdown": false, "busy": true,
			"clients": otherConns, "leases": leases, "captures": captures,
			"pid": os.Getpid(),
		}
		if seatWindows > 0 {
			busy["seat_windows"] = seatWindows
		}
		return busy, nil
	}
	// idle: this exit is the handoff's now — stand the regular idle
	// machinery down (idleFire refuses under idleHalted) so nothing
	// else can race the promise, then arm the reply-flush timer.
	s.idleHalted = true
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	s.mu.Unlock()

	afterFunc(shutdownHandoffDelay, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		select {
		case <-s.closed:
			return // Close already ran: the shutdown is complete
		default:
		}
		if s.idleFired {
			return // idleFire (or an earlier handoff) won: exactly-once holds
		}
		s.idleFired = true
		s.logf("idle handoff: shutdown_if_idle answered; the daemon stands down")
		close(s.idleCh)
	})
	return map[string]any{"shutdown": true, "pid": os.Getpid()}, nil
}

func (s *Server) hListBoards() (any, error) {
	boards := s.reg.Snapshot()
	// One lease snapshot joined per row: who holds each board,
	// visible from the listing alone — null when the board is free.
	byBoard := map[string]lease.LeaseState{}
	for _, ls := range s.leases.Snapshot() {
		byBoard[ls.Board] = ls
	}
	now := time.Now()
	out := make([]any, 0, len(boards))
	for _, b := range boards {
		v := s.boardView(b)
		if ls, held := byBoard[b.MAC6]; held {
			v["lease"] = leaseSummaryOf(ls)
		} else {
			v["lease"] = nil
		}
		// the maintenance window column, present exactly while the
		// board sits inside one (the fleet window covers every row).
		if w, blocked := s.seatWindowBlocked(b.MAC6); blocked {
			v["seat_window"] = seatWindowMap(w, now)
		}
		out = append(out, v)
	}
	// The honest mDNS face: under the stand-down the browse is not
	// running, and MDNSError's "" would read as "browse healthy, no
	// trouble" — the opposite of the truth (no sweep ever ran). The
	// one-line marker keeps the column honest for whoever asks why
	// no boards are appearing.
	mdnsErr := s.reg.MDNSError()
	if s.opts.DisableDiscovery {
		mdnsErr = "discovery disabled — no mDNS browse is running (registry holds pins/boards.conf entries only)"
	}
	return map[string]any{"boards": out, "mdns_error": mdnsErr}, nil
}

// cachedClient snapshots the board's live controller for cache-first
// reads: db.sup is read under s.mu —
// the same lock the drift rebuild swaps it under, so the pointer is
// whole — and Client() rides the supervisor's own lock. connectMu is
// deliberately NOT taken: a status read must not queue behind an
// in-flight dial.
func cachedClient(s *Server, db *daemonBoard) board.Controller {
	s.mu.Lock()
	defer s.mu.Unlock()
	return db.sup.Client()
}

func (s *Server) hBoardStatus(ctx context.Context, req *Request) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	res := map[string]any{"board": s.boardView(b), "connected": false, "lease": nil}
	// the maintenance window column: while the board sits inside a
	// window its status answers WITHOUT touching it (no script.list —
	// the connected verdict stays a warm-link fact, never a dial).
	win, winActive := s.seatWindowBlocked(b.MAC6)
	if winActive {
		res["seat_window"] = seatWindowMap(win, time.Now())
	}

	var db *daemonBoard
	s.mu.Lock()
	db = s.sups[b.MAC6]
	s.mu.Unlock()
	if db != nil {
		// Cache-first liveness: the
		// connected verdict comes from the supervisor snapshot read
		// under s.mu (the drift swap also happens under s.mu, so the
		// pointer is whole) — a status read must NEVER queue behind an
		// in-flight dial (connectMu is held across connects, the
		// bounded ~18s worst case the review flagged). script.list
		// still serializes with connects, but only when the lock is
		// free THIS instant (TryLock): while a dial or rebuild runs,
		// the view answers connected with the scripts leg simply
		// absent — honest freshness beats a blocked status face.
		if ctl := cachedClient(s, db); ctl != nil {
			res["connected"] = true
			if !winActive && db.connectMu.TryLock() {
				sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				scripts, serr := db.sup.ScriptList(sctx)
				db.connectMu.Unlock()
				cancel()
				if serr != nil {
					res["scripts_error"] = serr.Error()
				} else {
					res["scripts"] = scripts
					s.noteBoardContact(b.MAC6) // script.list's reply is a protocol crossing (last_seen)
				}
			}
		}
	}
	for _, ls := range s.leases.Snapshot() {
		if ls.Board != b.MAC6 {
			continue
		}
		res["lease"] = leaseSummaryOf(ls)
	}
	return res, nil
}

// tcpDialable reports whether b carries a live TCP-capable source with
// a dialable endpoint — the pin/mdns face (the pin counts here: a
// pinned cross-subnet board's route IS the pin). The route decision
// turns on this.
func tcpDialable(b discover.Board) bool {
	if !hasSource(b, discover.SourcePin) && !hasSource(b, discover.SourceMDNS) {
		return false
	}
	return b.Port != 0 && (b.IP != "" || b.Host != "")
}

// decideRoute is the transport decision — the ONE truth every
// route-choosing site applies: the lease grant, the
// endpoint-drift rebuild, and the cold-redial fallback below all
// resolve the route through here, so the promise cannot hold at one
// seam and fail at another (the earlier board run: the lease fell back to USB, the
// drift rebuild then closed that very link and redialed TCP-only —
// "no TCP endpoint to dial" until a release→re-lease). requested is
// the lease's explicit choice ("" = the daemon decides); the caller
// validates it. Resolution: a live TCP-capable source wins (NEVER a
// gratuitous USB reboot); only-USB-live is the auto-fallback; nothing
// live keeps "tcp" so the honest dial failure carries the
// taxonomy (source gone / no endpoint) instead of a phantom route.
func decideRoute(b discover.Board, requested string) string {
	if requested != "" {
		return requested
	}
	if tcpDialable(b) {
		return "tcp"
	}
	if hasSource(b, discover.SourceUSB) && b.USBPath != "" {
		return "usb"
	}
	return "tcp"
}

// noteTransport broadcasts the synthetic board transport
// event — the switch notification, following the board.reboot
// precedent (same "board" source, kind inside data): data carries
// {kind:"transport", from, to, rebooted}. from is the route in hand
// before the switch ("" when the daemon held no live controller);
// rebooted is the honest two-state verdict: false when the switch took
// the USB route through a no-reset CDC open (board state preserved) or
// upgraded back to TCP (a redial is not a reboot); true only when
// the switch rebooted the board — the one-shot reset fallback after an
// unresponsive no-reset open. Fired on every actual switch of a
// daemon-held controller link — a lease taking the USB route with a
// fresh open (auto-fallback or explicit), the USB→TCP upgrade at a
// default lease (TCP revived, endpoint unchanged), and the
// endpoint-drift seam rebuild closing a live USB route with TCP
// capable in the fresh resolution (supervisor()'s rebuild branch —
// the upgrade completing outside any lease), and the cold-redial
// fallback (TCP dead + USB live at the next op after the
// route died under a live lease). Never on a same-route re-lease, a
// release/shutdown yield (the route drops to none, not to another
// route), or a mere redial (redial ≠ reboot). The from==to guard
// also swallows the SAME-ROUTE fresh re-open (usb died, usb re-dialed): the route did not switch, and the
// reboot half of that story rides the board.reboot event (the reset
// fallback's epoch bump) instead — never double-billed. The same silence list
// covers the drift rebuild that drops a route to NONE (endpoint
// vanished, no live source to land on): no switch, no event; the
// drift log line is the record (the observation, named).
func (s *Server) noteTransport(mac6, from, to string, rebooted bool) {
	if from == to {
		return
	}
	s.logf("server: board %s transport %q → %q (rebooted=%v) — board.transport event", mac6, from, to, rebooted)
	s.broadcast(mac6, replclient.Event{Source: "board", Data: map[string]any{
		"kind":     "transport",
		"from":     from,
		"to":       to,
		"rebooted": rebooted,
	}})
}

// hLease serves lease with the transport decision. The
// explicit transport param still overrides; OMITTED, the DAEMON
// resolves the route from the live sources:
//
//	TCP-capable source live (pin/mdns)  → tcp  — never a gratuitous
//	                                      USB route, whatever USB's
//	                                      state; the lease call itself
//	                                      dials nothing — the supervision
//	                                      it arms establishes the link in
//	                                      the background (first
//	                                      establishment silent) or the
//	                                      next op dials, whichever first.
//	only USB live                       → usb  — the auto-fallback:
//	                                      the CDC open happens AT
//	                                      LEASE TIME without rebooting
//	                                      (rebooted:false + the
//	                                      no-reset note; scripts,
//	                                      pins, boot_epoch survive)
//	                                      — never silent, and a
//	                                      reboot only ever shows up
//	                                      as the disclosed one-shot
//	                                      reset fallback (rebooted:
//	                                      true + the reboot note).
//	no live source at all               → tcp  — the host-side lease
//	                                      of an unreachable board
//	                                      (ops refuse fast with
//	                                      cause "source gone").
//
// A default lease that finds a warm USB controller with TCP now live
// upgrades back to TCP: the controller-slot yield, the board.transport event
// (usb→tcp, no reboot), the next op dials TCP. The refusal
// checks run before any USB open (a board leased by someone else must
// not be rebooted); a lease whose USB open then fails stays held
// host-side (release or retry). Warm-controller reuse stays
// transport-agnostic: a USB-route lease with the USB controller
// already warm rides it without a second open (rebooted:false, the
// warm note).
func (s *Server) hLease(ctx context.Context, cc *clientConn, req *Request) (any, error) {
	switch req.Transport {
	case "", "tcp", "usb":
	default:
		return nil, &RPCError{Class: "server",
			Msg: fmt.Sprintf("unknown transport %q (lease accepts \"tcp\" or \"usb\"; omitted = the daemon decides: TCP when a TCP-capable source is live, USB — with the reboot disclosure — when only USB is)", req.Transport)}
	}
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	holder := connHolder(cc, req)
	if err := s.leases.Acquire(b.MAC6, holder); err != nil {
		return nil, err
	}
	sess, _ := s.leases.Session(b.MAC6)
	res := map[string]any{"board": b.MAC6, "holder": holder, "session": sess, "rebooted": false}

	// The lease's route choice is the live route pin: the
	// explicit choice survives drift and redial (an explicit-tcp lease
	// never repays the holder with a silent USB reboot at op time; an
	// explicit-usb lease keeps riding/dialing USB), and the default
	// leases the daemon-decides truth that the drift and cold-redial
	// seams re-apply below.
	dbRoute := s.supervisor(b)
	s.mu.Lock()
	dbRoute.routePin = req.Transport
	s.mu.Unlock()

	usbLive := hasSource(b, discover.SourceUSB) && b.USBPath != ""
	tcpLive := tcpDialable(b)
	route := decideRoute(b, req.Transport)

	if route != "usb" {
		res["transport"] = "tcp"
		s.mu.Lock()
		dbRoute.route = "tcp"
		s.mu.Unlock()
		// Route upgrade: a warm USB controller with TCP now live — a
		// default (or explicit-tcp) lease yields the controller slot and
		// re-arms the TCP route. No board touch on this call: the armed
		// supervision loop establishes the link in the background (a
		// first establishment is silent on the events face) or the next
		// op dials, whichever first.
		dbRoute.connectMu.Lock()
		if prev := dbRoute.sup.Transport(); prev == "usb" && tcpLive {
			if dbRoute.sup.YieldUSBController() {
				// A deliberate yield, not a death: clear the loop's
				// up-memory (inside connectMu) so its next nil Client()
				// read re-baselines silently — the route switch speaks
				// through board.transport alone, never a false link down.
				s.mu.Lock()
				dbRoute.supLinkUp = false
				s.mu.Unlock()
				s.logf("server: board %s: TCP source live again — USB controller yielded, route upgraded to TCP", b.MAC6)
				s.noteTransport(b.MAC6, "usb", "tcp", false)
			}
		}
		dbRoute.connectMu.Unlock()
		// the lease-period link supervisor arms here (fire-and-forget,
		// idempotent — supervision.go): the lease's whole life gets
		// board.link events and the route-aware never-reset redial.
		s.startSupervision(b)
		return res, nil
	}

	// route == usb (explicit or the auto-fallback)
	if !usbLive {
		// fast-fail: the registry's current snapshot shows no
		// live USB source — refuse with zero dial (cause "source gone").
		// Wrapped in errUnreachable (the class-vocabulary
		// harmonization): every source-gone refusal
		// reads class unreachable + cause "source gone" — the eval
		// path's shape (preflightSource), never a bare server class.
		return nil, s.boardFailVerbatim(b.MAC6, fmt.Errorf("%w: board %s: usb lease: %w", errUnreachable, b.MAC6, errSourceGone))
	}
	db := dbRoute
	db.connectMu.Lock() // deliberate: held across ConnectUSB (no-reset open + arbitration-wait hello; the rare one-shot reset fallback adds its drain); connects and Close serialize behind it
	// the seat window's dial-seam re-check (warmController's pattern):
	// this lease passed the process() gate in the last instant before
	// window_open persisted and queued HERE behind connectMu — the gate
	// armed while it waited. Refuse busy with zero dial; the lease this
	// call acquired is dropped WITHOUT teardown (window_open force's
	// shape) and the route pin dies with it (release's pattern). The
	// unlock runs FIRST: connectMu is never held across the lease
	// manager's mu (hWindowOpen takes its connectMu only after its
	// drops — same order here).
	if w, blocked := s.seatWindowBlocked(b.MAC6); blocked {
		db.connectMu.Unlock()
		_, _ = s.leases.DropWithoutTeardown(b.MAC6)
		s.mu.Lock()
		db.routePin = ""
		s.mu.Unlock()
		s.logf("server: seat window: board %s lease (%s) refused at the USB dial seam — dropped without teardown, zero dial", b.MAC6, holder)
		return nil, seatWindowBusyRPC(b.MAC6, w)
	}
	prev := db.sup.Transport()
	var ctl board.Controller
	if prev == "usb" {
		ctl = db.sup.Client() // warm USB: ride the existing session — no new open, no reboot
	}
	// fresh labels whether THIS call opens the CDC port — the branch
	// the reply rides: if Dead() flipped in the
	// Transport()→Client() gap, Client() answers nil and the fresh
	// open below is an actual connect; labeling it from the stale
	// prev=="usb" reading would have said the warm note.
	fresh := ctl == nil
	var cerr error
	var rebooted bool
	if fresh {
		ctl, rebooted, cerr = db.sup.ConnectUSB(ctx)
	}
	db.connectMu.Unlock()
	if cerr != nil {
		if usbDialAuthored(cerr) {
			return nil, s.boardFailVerbatim(b.MAC6, fmt.Errorf("%w: usb lease: %v", errUnreachable, cerr))
		}
		// the dial machinery's machine chain ("dial failed after N
		// attempts: replclient: open /dev/..."): the composed face —
		// the raw chain rides the daemon log, the seat reads the agent
		// sentence with the lease word (toRPC's non-verbatim shape),
		// class unreachable preserved. hLease has no outer stamper, so
		// the stamp names the lease's own USB dial leg.
		return nil, s.boardFailOp(b.MAC6, "usb lease", fmt.Errorf("%w: usb lease: %v", errUnreachable, cerr))
	}
	s.tap(b.MAC6, db, ctl)
	s.mu.Lock()
	db.route = "usb"
	s.mu.Unlock()
	res["transport"] = "usb"
	if !fresh {
		res["transport_note"] = USBWarmNote
		s.logf("server: board %s leased over the warm USB controller by holder %s — no new open", b.MAC6, holder)
		s.startSupervision(b) // the lease-period link supervisor (idempotent)
		return res, nil
	}
	// The honest two-state disclosure: rebooted reflects what
	// ConnectUSB actually did — false on the no-reset open (board
	// state preserved), true only when the one-shot reset fallback
	// recovered an unresponsive board.
	res["rebooted"] = rebooted
	if rebooted {
		res["transport_note"] = USBTransportNote
		s.noteTransport(b.MAC6, prev, "usb", true)
		s.logf("server: board %s leased over USB by holder %s — board REBOOTED via the one-shot reset fallback — %s", b.MAC6, holder, USBTransportNote)
	} else {
		res["transport_note"] = USBNoResetNote
		s.noteTransport(b.MAC6, prev, "usb", false)
		s.logf("server: board %s leased over USB (no reset) by holder %s — %s", b.MAC6, holder, USBNoResetNote)
	}
	s.startSupervision(b) // the lease-period link supervisor (idempotent)
	return res, nil
}

func (s *Server) hRelease(cc *clientConn, req *Request) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	holder := connHolder(cc, req)
	if err := s.leases.Release(b.MAC6, holder); err != nil {
		return nil, err
	}
	// The lease's end disarms the stream subscriptions —
	// arming was the holder's explicit intent, release ends it (the
	// intent-end rule). Best-effort board disarm + bookkeeping clear.
	s.streamDisarmAll(context.Background(), b.MAC6, "release")
	// The same intent-end sweeps the la listen
	// engine's residual captures (the streamDisarmAll precedent).
	s.laDisarmAll(context.Background(), b.MAC6, "release")
	// The lease's route pin dies with the lease: later
	// unleased crossings keep the TCP-only redial — no USB open
	// without a holder's route consent.
	db := s.supervisor(b)
	s.mu.Lock()
	db.routePin = ""
	s.mu.Unlock()
	// a USB-transport lease leaves a USB controller warm; the board
	// cannot see a CDC close, so releasing yields the controller slot
	// (observer hello) and drops the link — the next lease dials TCP
	// into a free slot, no headless-reopen ritual. A TCP controller is
	// left warm exactly as before (its close releases the slot by
	// itself — nothing to yield).
	db.connectMu.Lock()
	yielded := db.sup.YieldUSBController()
	if yielded {
		// A deliberate yield at the lease's own end, not a death: clear
		// the loop's up-memory (inside connectMu — the loop that is
		// mid-tick past its lease check re-baselines silently instead of
		// emitting a false board.link down at release).
		s.mu.Lock()
		db.supLinkUp = false
		s.mu.Unlock()
	}
	db.connectMu.Unlock()
	if yielded {
		s.logf("server: board %s: USB controller yielded on release (controller-slot yield) — next lease dials TCP", b.MAC6)
	}
	return map[string]any{"board": b.MAC6, "holder": holder}, nil
}

// hBoardsPin serves boards_pin: declare the registry's
// pin source for mac6 at ip:port — validated and applied by the
// registry (immediate effect, survives refreshes). No lease, no board
// contact: the pin is daemon-side routing state; the NEXT lease/op
// dials the endpoint. The reply echoes {pinned, endpoint} from the
// NORMALIZED values (the registry stores trimmed/lowercased — the
// echoed endpoint is exactly what was pinned; JoinHostPort renders a
// v6 address bracketed).
func (s *Server) hBoardsPin(req *Request) (any, error) {
	mac6 := strings.ToLower(strings.TrimSpace(req.Mac6))
	ip := strings.TrimSpace(req.IP)
	if err := s.reg.Pin(mac6, ip, req.Port); err != nil {
		return nil, &RPCError{Class: "server", Msg: err.Error()}
	}
	ep := net.JoinHostPort(ip, strconv.Itoa(req.Port))
	s.logf("server: boards_pin %s → %s (registry pin source; dial priority usb > pin > mdns)", mac6, ep)
	return map[string]any{"pinned": mac6, "endpoint": ep}, nil
}

// hBoardsUnpin serves boards_unpin: remove exactly the pin
// declaration — idempotent-shaped (unpinning a never-pinned mac6
// echoes success); the board keeps every other live source. No lease,
// no board contact.
func (s *Server) hBoardsUnpin(req *Request) (any, error) {
	mac6 := strings.ToLower(strings.TrimSpace(req.Mac6))
	if !discover.IsMac6(mac6) {
		return nil, &RPCError{Class: "server",
			Msg: fmt.Sprintf("boards_unpin: %q is not a mac6 (6 lowercase hex chars)", mac6)}
	}
	if s.reg.Unpin(mac6) {
		s.logf("server: boards_unpin %s (pin removed; other live sources kept)", mac6)
	}
	return map[string]any{"unpinned": mac6}, nil
}

// hBoardsAlias serves boards_alias: name a board. The board selector
// resolves through the registry like every board-addressed request
// (mac6 / current alias / hostname prefix — so a board can be
// renamed by the alias it already has); the registry then validates
// the alias against the world, writes boards.conf and syncs its alias
// map — live at once, and what the next daemon start reads. The
// refusal classes ride their own paths: a selector that names no
// board or more than one is no_board / ambiguous (resolve), an alias
// the registry refuses is a "server" class refusal carrying the
// registry's coach (the registry is the validator — the pin pair's
// precedent). No lease, no board contact. The reply echoes the
// resolved mac6 and the alias exactly as written.
func (s *Server) hBoardsAlias(req *Request) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	if err := s.reg.SetAlias(b.MAC6, req.Alias); err != nil {
		return nil, &RPCError{Class: "server", Msg: err.Error()}
	}
	s.logf("server: boards_alias %s → %q (was %q; %s)", b.MAC6, req.Alias, b.Alias, s.reg.BoardsFile())
	return map[string]any{"aliased": b.MAC6, "alias": req.Alias}, nil
}

// hBoardsUnalias serves boards_unalias: remove a board's alias — the
// inverse of boards_alias, through the same selector and the same
// validate → edit → sync order. Idempotent-shaped: a board that was
// never aliased answers success. A line carrying more than the alias
// is refused with the coach naming the safe edit (rename the name to
// the board's own mac6 — one boards_alias call) and nothing is
// written.
// No lease, no board contact.
func (s *Server) hBoardsUnalias(req *Request) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	if err := s.reg.ClearAlias(b.MAC6); err != nil {
		return nil, &RPCError{Class: "server", Msg: err.Error()}
	}
	s.logf("server: boards_unalias %s (was %q; %s)", b.MAC6, b.Alias, s.reg.BoardsFile())
	return map[string]any{"unaliased": b.MAC6}, nil
}

// connHolder returns the effective holder for a request: the request's
// explicit holder (already bound to the connection by process) or the
// connection's generated id.
func connHolder(cc *clientConn, req *Request) string {
	if req.Holder != "" {
		return req.Holder
	}
	return cc.holder_()
}

// ensureLiveLease is the holder gate for mutating board ops: the board
// must be leased by THIS holder — a grace lease of the same holder is
// adopted back live first (the adopt-within-TTL rule, proto.go). At the
// grace-expiry boundary the adopt itself can fail (the manager expires
// the due lease and runs the teardown synchronously inside Adopt) —
// that MUST refuse, not proceed (review I-1); a mid-teardown entry
// (visible in Snapshot without a grace deadline) refuses the same way,
// probed via Session (the only tearing-visible API).
func (s *Server) ensureLiveLease(cc *clientConn, req *Request, mac6 string) error {
	h := connHolder(cc, req)
	for _, ls := range s.leases.Snapshot() {
		if ls.Board != mac6 {
			continue
		}
		if ls.Holder != h {
			err := &lease.ErrHeld{Board: ls.Board, Holder: ls.Holder, Since: ls.Since}
			if !ls.GraceDeadline.IsZero() {
				err.GraceExpiry = ls.GraceDeadline
			}
			return err
		}
		if !ls.GraceDeadline.IsZero() {
			if !s.leases.Adopt(h) {
				return &RPCError{Class: "not_held",
					Msg: fmt.Sprintf("grace TTL expired on board %s (holder %s) — the lease was torn down at adopt; lease it fresh", mac6, h)}
			}
			s.logf("server: holder %s adopted board %s back live", h, mac6)
		}
		if _, ok := s.leases.Session(mac6); !ok {
			return &RPCError{Class: "not_held",
				Msg: fmt.Sprintf("lease on board %s is mid-teardown (holder %s) — retry shortly or lease it fresh", mac6, h)}
		}
		return nil
	}
	return &RPCError{Class: "not_held", Msg: fmt.Sprintf("no lease on board %s — lease it first (holder %s)", mac6, h)}
}

// hEval serves eval and submit (async=true) through the warm controller
// connection, lease-gated.
func (s *Server) hEval(ctx context.Context, cc *clientConn, req *Request, async bool) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	if err := s.ensureLiveLease(cc, req, b.MAC6); err != nil {
		return nil, err
	}
	args := map[string]any{"code": req.Code}
	if req.Args != nil {
		v, verr := validateArgs("eval args", req.Args)
		if verr != nil {
			return nil, verr
		}
		args["args"] = v
	}
	if req.BudgetMs > 0 {
		args["budget_ms"] = req.BudgetMs // per-call override — this key only
	}
	op := "eval"
	if async {
		op = "submit"
		args["tag"] = req.Tag
	}
	db := s.supervisor(b)
	if async {
		// The pending-job frame window opens BEFORE the op: the board
		// may start the job the moment it writes the ack, and the
		// router dispatches stream chunks in arrival order — opening
		// after the ack reply would race the job's first chunks. The
		// window ends at the job event (tap drains jobBuf onto it).
		// Across a redial the tap's jobReset retires the window (it
		// must — the old link's OTHER jobs are orphans); the ensure
		// closure re-arms THIS submit's window right before every
		// attempt's op, wherever the redial landed (a review
		// finding: the retry acks on the new link, its frames are
		// ours to report — never silently dropped).
		gen := db.jobSubmit()
		db.jobTagSubmit(req.Tag) // the job_wait ledger tracks the tag from its submit
		ensure := func() {
			gen = db.jobEnsure(gen)
			db.jobTagSubmit(req.Tag) // a redial's jobReset dropped it; the retry re-records
		}
		res, err := s.boardOpStream(ctx, b, op, args, db, nil, ensure)
		if err != nil {
			db.jobRollback() // never queued: close the window
			db.jobTagRollback(req.Tag)
			return nil, err
		}
		// The reboot disclosure (a success that landed on a changed
		// boot epoch) never rides the submit ack — its shape is frozen
		// byte-for-byte; the async face's story is the board.reboot
		// event.
		delete(res, "rebooted_during_op")
		delete(res, "reset_reason")
		return res, nil // board ack {tag, queued} — byte-unchanged
	}
	// The eval window: a per-call collector rides the board's frame
	// hub for exactly this op; whatever 0x02 frames complete inside
	// the window ride the reply (the stream-window primitive) — absent when none did.
	col := board.NewFrameCollector()
	remove := db.frames.Add(col.Sink)
	defer remove()
	res, err := s.boardOpStream(ctx, b, op, args, db, col, nil)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"out": res["out"]}
	if v, ok := res["value"]; ok && v != nil {
		out["value"] = v
	}
	// The reboot disclosure (spec §6.2): the sync eval face copies the
	// two keys when the op landed on a changed boot epoch — the reply
	// honestly says its result came from the fresh boot (the retry
	// after a redial, say). Daemon-side additive keys, the
	// out/value/frames precedent.
	if v, ok := res["rebooted_during_op"]; ok {
		out["rebooted_during_op"] = v
	}
	if v, ok := res["reset_reason"]; ok {
		out["reset_reason"] = v
	}
	if snap := col.Snapshot(); len(snap.Frames) > 0 || snap.Dropped > 0 {
		// The render is wire-bounded (framesWireMax) — a window
		// the collector legitimately swallowed (≤1 MiB raw) can render
		// past the message cap once base64 inflates it; the cut rides
		// frames_dropped like every other bound.
		frames, wireCut := wireFrames(snap)
		if len(frames) > 0 {
			out["frames"] = frames
		}
		if dropped := snap.Dropped + wireCut; dropped > 0 {
			out["frames_dropped"] = int64(dropped)
		}
	}
	return out, nil
}

// validateArgs walks the eval/submit/op args tree and repairs the
// JSON→msgpack number shape (found by the full-suite board HIL): every JSON
// number decodes to float64, but the board's v3 args bridge
// accepts integers only — an integral float64 must cross as int64.
// The two float shapes that cannot cross honestly are refused
// daemon-side, before any board contact, naming the offending path
// (e.g. a.b[2]) under the calling face's prefix ("eval args:" /
// "op args:"):
//
//   - non-integral floats (the fw would refuse them anyway — this
//     error names the exact leaf instead of the fw's whole-args msg);
//   - floats at or beyond ±2^53 (controller rule: the guard exists
//     because JSON-authored integers beyond ±2^53 may have already
//     lost precision client-side before the daemon sees them — the
//     hazard is sign-symmetric, so the rule is too; 9007199254740993
//     would silently cross as 9007199254740992). The largest integers
//     that cross are ±(2^53-1).
//
// map/array/bin (and any non-float scalar — wifi.setup's strings
// included) pass through untouched — bin/ext stay the fw bridge's
// verdict to give, not the daemon's.
func validateArgs(prefix string, v any) (any, *RPCError) {
	return validateArgsPath(prefix, v, "")
}

func validateArgsPath(prefix string, v any, path string) (any, *RPCError) {
	switch x := v.(type) {
	case float64:
		if x != math.Trunc(x) || x >= 1<<53 || x <= -(1<<53) {
			if path == "" {
				path = "args"
			}
			return nil, &RPCError{Class: "api",
				Msg: fmt.Sprintf("%s: %s: non-integer or |v|≥2^53 number", prefix, path)}
		}
		return int64(x), nil
	case map[string]any:
		for k, e := range x {
			kp := path + "." + k
			if path == "" {
				kp = k
			}
			ce, verr := validateArgsPath(prefix, e, kp)
			if verr != nil {
				return nil, verr
			}
			x[k] = ce
		}
		return x, nil
	case []any:
		for i, e := range x {
			ce, verr := validateArgsPath(prefix, e, fmt.Sprintf("%s[%d]", path, i))
			if verr != nil {
				return nil, verr
			}
			x[i] = ce
		}
		return x, nil
	default:
		return v, nil
	}
}

// opAllowlist is the ops face: the board ops an agent may reach
// DIRECTLY through the op passthrough request type. Deliberately
// narrow — the bench surface the MCP tools need (budget, wifi,
// log, caps, diagnostics) plus diag.i2cslave, the board's internal
// I2C echo-slave loopback fixture toggle ({mode:-1..1} = status/off/
// on) the generated-driver loopback rides. The same additions
// brought in
// lua.check — the fw's ro syntax ground truth (luaL_loadbuffer +
// discard, zero side effects), the op xuansi_lua_lint's Desc names as
// the authority its token-level findings defer to (the log.read/caps
// ro precedent). The fw's stills trio left with the stills face's
// retirement: still on the board, no longer forwarded.
// eval/submit/fs.*/script.*/session.* have their own request types and
// are NOT reachable through op; every other diag.* stays internal.
var opAllowlist = map[string]bool{
	"budget.get": true, "budget.set": true,
	"wifi.status": true, "wifi.setup": true, "wifi.off": true,
	"log.read":  true,
	"caps":      true,
	"lua.check": true,
	"diag.pins": true, "diag.heapinfo": true, "diag.stats": true,
	"diag.i2cslave": true,
	// The 0x02 synthetic-stream test seam (ch=254) — the
	// module-free producer for the subscription face (the ring/gap
	// account's HIL and an agent's own end-to-end check ride it;
	// non-ro on the board, lease-gated here like every op).
	"diag.streamtest": true,
	// The logic-analyzer listen face (passive UART capture):
	// arm/stop/read/disarm drive the listener lifecycle, info
	// observes it. Forwarded for the LA board HIL (the bench
	// wiring) and for agent-side protocol analysis.
	"la.listen_arm": true,
	// The edge capture face (RMT group-pinned edge engine) —
	// same lifecycle family as listen_arm (the op
	// seat is required by board HIL; the object/MCP face is the
	// analysis layer's).
	"la.edge_arm": true,
	// The sample capture face (LCD_CAM 8-channel sampler) —
	// same seat seam (board HIL rides the op face; the object/MCP
	// face is the samples analysis layer's).
	"la.sample_arm": true,
	"la.stop":       true,
	"la.read":       true,
	"la.info":       true,
	"la.disarm":     true,
	// The ota control family (protocol v10):
	// begin/abort drive the uplink cargo's ota lane, status is the ro
	// observation, activate/confirm the boot-state machine (the 45s
	// rollback milestone's accelerator). The orchestrated fleet push
	// keeps its own request type (ota.push: preflight occupants,
	// identity triple match, per-board rows); these five are the
	// agent's direct controls, lease-gated like every op here.
	"ota.begin":    true,
	"ota.abort":    true,
	"ota.status":   true,
	"ota.activate": true,
	"ota.confirm":  true,
	// protocol v10: the device-PSK sec family —
	// psk_write is the write-only store (controller-only board-side),
	// psk_status the ro existence read. Daemon-internal face: the
	// provisioner pushes the PSK, HIL/diagnostics read existence.
	// AGENT-HIDDEN by design (2026-11-16: the PSK lifecycle is the
	// daemon's alone): the MCP seat refuses the family and lists only
	// AgentOps — these two never enter an agent-visible listing.
	"sec.psk_write":  true,
	"sec.psk_status": true,
}

// AllowlistedOps renders the ops face's allowlisted op names, sorted —
// the single-source view every allowlist listing (the hOp refusal's op
// list below, the MCP xuansi_board_op descriptions) quotes, so the
// table stays the only truth and no copy can drift silently.
func AllowlistedOps() []string {
	ops := make([]string, 0, len(opAllowlist))
	for op := range opAllowlist {
		ops = append(ops, op)
	}
	sort.Strings(ops)
	return ops
}

// agentHiddenOps is the opAllowlist subset the AGENT channels never
// see (the rule: the sec.* PSK family's lifecycle is the
// daemon's alone — the MCP seat refuses these ops and its listings
// quote AgentOps, never the full table). Internal/HIL/diagnostic faces
// keep them; the daemon's own provisioner dials its own lane anyway.
var agentHiddenOps = map[string]bool{
	"sec.psk_write":  true,
	"sec.psk_status": true,
}

// AgentOps renders the agent-visible allowlist (the full table minus
// the hidden family) — the listing the MCP xuansi_board_op face quotes.
func AgentOps() []string {
	ops := make([]string, 0, len(opAllowlist))
	for op := range opAllowlist {
		if agentHiddenOps[op] {
			continue
		}
		ops = append(ops, op)
	}
	sort.Strings(ops)
	return ops
}

// hOp serves the ops face: an allowlisted board op forwarded over the
// warm controller under eval's lease gate — uniformly for ALL
// allowlisted ops (even read-only diag/caps; the gate is the ops
// face's shape, not each op's). args cross through the same numeric
// walk as eval/submit (controller rule: JSON integers must msgpack
// as ints — budget.set's counters would otherwise reach the fw as
// floats and be refused), refusing non-integral / ±2^53 numbers
// daemon-side under the "op args:" prefix; every other value shape
// crosses verbatim (the board is the authority), and board error
// class/msg pass through like eval's. An off-allowlist op is a
// daemon-side "server" refusal naming the op.
func (s *Server) hOp(ctx context.Context, cc *clientConn, req *Request) (any, error) {
	if !opAllowlist[req.Op] {
		return nil, &RPCError{Class: "server",
			Msg: fmt.Sprintf("op %q is outside the ops-face allowlist (%s) — eval/submit/fs/script/session keep their own request types",
				req.Op, strings.Join(AllowlistedOps(), ", "))}
	}
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	if err := s.ensureLiveLease(cc, req, b.MAC6); err != nil {
		return nil, err
	}
	var args map[string]any
	if req.Args != nil {
		m, ok := req.Args.(map[string]any)
		if !ok {
			return nil, &RPCError{Class: "server",
				Msg: fmt.Sprintf("op %s: args must be a JSON object of the op's parameters", req.Op)}
		}
		v, verr := validateArgs("op args", m)
		if verr != nil {
			return nil, verr
		}
		args = v.(map[string]any)
	}
	// budget.get has no wire op of its own: the frozen op table has only
	// budget.set — and it REFUSES its no-keys form ("missing
	// eval_ms/event_ms"), so there is no getter to forward. The frozen
	// read path for the runtime budgets is caps' limits block ("limits
	// reflect the runtime's current values" per the bench API page), so budget.get reads
	// caps and projects the {eval_ms, event_ms} pair the ops face
	// promises. Found by the full MCP board HIL — the unit fake used to accept
	// the raw name the daemon sent.
	//
	// nil-limits guard: a caps reply WITHOUT a
	// limits block is off-contract (every fw caps carries one) — refuse
	// api-class rather than project silent JSON nulls that read as
	// "budgets are null". A limits block missing an INDIVIDUAL key
	// projects that key as ABSENT (the board did not report it; a null
	// would claim it reported nothing).
	if req.Op == "budget.get" {
		res, err := s.boardOp(ctx, b, "caps", nil)
		if err != nil {
			return nil, err
		}
		lim, ok := res["limits"].(map[string]any)
		if !ok {
			return nil, &RPCError{Class: "api",
				Msg: fmt.Sprintf("budget.get: board %s caps reply carries no limits block — cannot read the runtime budgets (fw off-contract?); re-run op caps directly to inspect the reply", b.MAC6)}
		}
		out := map[string]any{}
		if v, ok := lim["eval_budget_ms"]; ok {
			out["eval_ms"] = v
		}
		if v, ok := lim["event_budget_ms"]; ok {
			out["event_ms"] = v
		}
		return out, nil
	}
	res, err := s.boardOp(ctx, b, req.Op, args)
	if err != nil {
		return nil, err
	}
	// Endpoint self-report: wifi.setup/wifi.status replies self-report the
	// board's ip/port — write them back onto the registry entry (the one
	// address source guaranteed current; discovery may have resolved
	// nothing, or a stale address from before a re-association).
	if req.Op == "wifi.setup" || req.Op == "wifi.status" {
		ip, _ := res["ip"].(string)
		port, _ := resU64(res, "port")
		if ip != "" || port > 0 {
			s.reg.EnrichEndpoint(b.MAC6, ip, int(port))
			if ip != "" && ip != b.IP {
				s.logf("server: board %s self-reported endpoint %s:%d (wifi op reply) — registry updated", b.MAC6, ip, port)
			}
		}
	}
	return res, nil
}

func (s *Server) hScriptStart(ctx context.Context, cc *clientConn, req *Request) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	if err := s.ensureLiveLease(cc, req, b.MAC6); err != nil {
		return nil, err
	}
	sess, ok := s.leases.Session(b.MAC6)
	if !ok {
		return nil, &RPCError{Class: "not_held", Msg: "lease vanished before script_start"}
	}
	args := map[string]any{"name": req.Name, "code": req.Code, "session": sess}
	return s.boardOp(ctx, b, "script.start", args)
}

func (s *Server) hScriptStop(ctx context.Context, cc *clientConn, req *Request) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	if err := s.ensureLiveLease(cc, req, b.MAC6); err != nil {
		return nil, err
	}
	return s.boardOp(ctx, b, "script.stop", map[string]any{"name": req.Name})
}

// hFsWrite writes a whole file to the board under the lease. At or
// below the chunk cap (65472B) with no sha256 key it is verbatim
// fs.write — the pre-lane wire, zero change. Everything else rides the
// chunked transport: fs.write_part per 65472B chunk + one fs.write_commit
// carrying the payload's sha256 (the board hashes chunk-by-chunk as it
// writes and verifies at commit; the rename that lands the file is
// atomic). A PRESENT sha256 key (the push path's
// verification — the post-push byte read-back is retired) switches the
// write to the verified path for ANY size: even a small payload rides
// write_part + commit, and the commit verdict IS the verification. A
// malformed sha (not 64 hex) is refused with ZERO board contact — the
// fw would refuse it at commit, after the whole flash write had already
// crossed; refusing here saves the cycle. A dead link under the stream
// redials ONCE and restarts at off=0 — the .part reopen truncates and
// the board-side hash ledger restarts, so a restart is always
// idempotent (redial ≠ reboot). The reply is the commit's {size} —
// the same shape fs.write returns, so internal-API clients see no
// difference.
func (s *Server) hFsWrite(ctx context.Context, cc *clientConn, req *Request) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	if err := s.ensureLiveLease(cc, req, b.MAC6); err != nil {
		return nil, err
	}
	if req.Sha256 != "" && !sha256HexRe.MatchString(req.Sha256) {
		return nil, &RPCError{Class: "api",
			Msg: fmt.Sprintf("fs_write %s: sha256 must be 64 hex chars (got %q) — refused with zero board contact; the fw's fs.write_commit would refuse it only AFTER the flash write crossed", req.Path, req.Sha256)}
	}
	if req.Sha256 == "" && len(req.Data) <= fsFileMax {
		return s.boardOp(ctx, b, "fs.write", map[string]any{"path": req.Path, "data": req.Data})
	}
	// The EMPTY verified write (a present sha256 key + zero-length
	// data) is unreachable from every shipped face — the MCP fs_write
	// carries no sha field, and driver_push gates non-empty content
	// before any write (the --@api parse / module magic refuse empty
	// payloads first) — and the fw refuses it anyway (fs.write_commit
	// answers "no .part": zero write_parts ever opened the staging
	// file). Noted at review rather than guarded: a
	// daemon-side refusal for a shape only test harnesses can produce
	// would be dead code guarding the fw's own refusal.
	shaHex := req.Sha256
	if shaHex == "" {
		sum := sha256.Sum256(req.Data)
		shaHex = hex.EncodeToString(sum[:])
	}
	// The v8 upload lane. A board sighted at protocol_ver>=8
	// takes fs.stream_write + the ack-paced 0x02 pump for the
	// large/verified writes; pre-v8 boards (and never-sighted ones —
	// conservative like the read window) keep the write_part trio
	// unchanged. The unverified small path (plain fs.write above) is
	// era-independent by design.
	if s.streamLaneCapable(b.MAC6) {
		err := s.withController(ctx, b, func(ctl board.Controller) error {
			return ctl.FsStreamWrite(ctx, req.Path, req.Data, shaHex)
		})
		if err != nil {
			return nil, err
		}
		// The lane's commit IS the fs.write_commit verdict (the fw's
		// frozen stream lane face) — the reply shape the trio returned: {size}.
		return map[string]any{"size": int64(len(req.Data))}, nil
	}
	var res map[string]any
	err := s.withController(ctx, b, func(ctl board.Controller) error {
		for off := 0; off < len(req.Data); off += fsFileMax {
			end := off + fsFileMax
			if end > len(req.Data) {
				end = len(req.Data)
			}
			if _, err := s.opSameLink(ctx, b, ctl, "fs.write_part", map[string]any{
				"path": req.Path, "off": off, "data": req.Data[off:end],
			}, true, nil); err != nil {
				// Off-mismatch presentation (a review
				// minor): mid-stream the daemon always writes the
				// next sequential offset over ITS OWN link, so a board
				// off-mismatch here means the .part was reset or
				// replaced underneath — a concurrent fs_write racing
				// the same path on another call (each off=0 truncates),
				// or a board reboot whose link survived (the reboot
				// path normally kills the link and restarts at off=0 —
				// withController's redial leg). Name the causes on the
				// SAME api class; the board's verbatim text rides at
				// the tail.
				var oe *replclient.OpError
				if errors.As(err, &oe) && strings.Contains(oe.Msg, "off mismatch") {
					return &replclient.OpError{Op: oe.Op, Class: oe.Class,
						Msg: fmt.Sprintf("fs_write %s: the board's .part staging changed mid-stream (a concurrent fs_write on the same path, or the board rebooted) — board said: %s", req.Path, oe.Msg)}
				}
				return err
			}
		}
		r, err := s.opSameLink(ctx, b, ctl, "fs.write_commit", map[string]any{
			"path": req.Path, "expected_len": len(req.Data), "sha256": shaHex,
		}, true, nil)
		if err != nil {
			return err
		}
		res = r
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// sha256HexRe gates the fs_write verified path's caller-supplied digest
// (exactly what the fw's own commit gate demands — xs_fs.c: "sha256
// must be 64 hex chars").
var sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// fsReadWindow picks the fs_read walk's window for the board's
// protocol era: a hello sighting of protocol_ver>=7 answers fsReadMax
// (32640, the v7 reply-frame cap); anything else — a pre-v7 sighting,
// or a board never sighted — answers the 16384 pre-v7 cap,
// conservative in the safe direction (a smaller window is merely more
// round trips on a v7 board, never a refusal). The era source is the
// registry's cached hello sighting (Enrich'd by every controller tap —
// the same last-sighting cache list_boards' protocol_ver column and
// the MCP seat's v7 feature gates ride), so an era change (board
// reflashed) surfaces on the next reconnect's re-tap.
//
// Deliberately READ-ONLY: fs_write's 65472 chunk is NOT clamped. The
// write-trio rule keeps the write trio moving together by design — an
// old-fw board honestly refuses an over-cap write with its own clear
// chunk-too-large error, and that refusal IS the era signal (the trio
// teaches; the caller learns and re-chunks or upgrades). Reads must
// not break at all: a field board on fw 0.4.0 still has to serve
// fs_read (diagnostics, pull-back), so only the read window bends per
// era. Pinned from both sides in fs_chunked_test.go
// (TestFsReadWindowClampsByProtocolVer / TestFsWriteChunkEraAgnostic).
// streamLaneCapable reports whether fs_write's large/verified path
// rides the v8 upload lane for this board: a hello sighting of
// protocol_ver>=8 (the same registry cache fsReadWindow rides — an
// era change surfaces on the next reconnect's re-tap). Absent or
// pre-v8 sightings keep the write_part trio: fs.stream_write on an
// old fw is an unknown op, and a field fw on 0.4.0 must still take
// verified writes (the trio era-agnostic rule).
func (s *Server) streamLaneCapable(mac6 string) bool {
	if b, ok := s.lookupExact(mac6); ok && b.Hello != nil && b.Hello.ProtocolVer >= 8 {
		return true
	}
	return false
}

func (s *Server) fsReadWindow(mac6 string) int {
	if b, ok := s.lookupExact(mac6); ok && b.Hello != nil && b.Hello.ProtocolVer >= 7 {
		return fsReadMax
	}
	return fsReadMaxPreV7
}

// hFsRead reads a whole board file back through the chunked read
// face: fs.read_part windows (fsReadWindow — 32640B on v7-era boards,
// the fw's reply-frame cap; 16384B on pre-v7 boards, their len gate)
// assembled until eof (a file at or below the window completes in one
// call; bigger files loop — the frozen fs.read op still refuses
// them). The reply shape is unchanged ({data: base64}); a missing
// file surfaces as the board's own api error. The stream redials once
// on a dead link and restarts at off=0 (reads are stateless on the
// board, so a restart is trivially safe; the window resolves per
// attempt, so a redial picks up a re-sighted era).
func (s *Server) hFsRead(ctx context.Context, req *Request) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	var out []byte
	err := s.withController(ctx, b, func(ctl board.Controller) error {
		out = out[:0] // a redial attempt restarts at off=0 — drop any partial
		// prefix the dead attempt appended (without this the
		// retry would duplicate the whole file onto the partial prefix and
		// return the corruption as success)
		window := s.fsReadWindow(b.MAC6) // the era the (re)connect's tap sighted
		var off uint32
		for {
			res, err := s.opSameLink(ctx, b, ctl, "fs.read_part", map[string]any{
				"path": req.Path, "off": int(off), "len": window,
			}, true, nil)
			if err != nil {
				return err
			}
			data, _ := res["data"].([]byte)
			total, _ := resU64(res, "total")
			eof, _ := res["eof"].(bool)
			out = append(out, data...)
			off += uint32(len(data))
			if eof || len(data) == 0 || (total > 0 && uint64(off) >= total) {
				return nil
			}
		}
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"data": out}, nil
}

// resU64 reads an integral result field across the fake (int/int64) and
// the msgpack-decoded (int64) shapes.
func resU64(res map[string]any, key string) (uint64, bool) {
	switch v := res[key].(type) {
	case int64:
		return uint64(v), v >= 0
	case int:
		if v < 0 {
			return 0, false
		}
		return uint64(v), true
	}
	return 0, false
}

// hFsRm removes one board file (op fs.rm) under fs_write's lease gate
// — the removal path the fs face once lacked (the early full HIL had
// to clean /drv over an out-of-pipeline direct REPL, honestly labeled).
// The board's error class/msg cross verbatim: a missing file is the
// board's own api not-found, never reworded daemon-side.
func (s *Server) hFsRm(ctx context.Context, cc *clientConn, req *Request) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	if err := s.ensureLiveLease(cc, req, b.MAC6); err != nil {
		return nil, err
	}
	return s.boardOp(ctx, b, "fs.rm", map[string]any{"path": req.Path})
}

// hSessionReset releases one board session's scripts and pins (op
// session.reset) under eval's lease gate — the dedicated path that the
// release-lease → re-lease detour worked around: bare evals
// claim pins in namespace 0 (owner _eval, shared across evals), which
// no ops-face entry could reach because session.* is deliberately
// keep-out of the op allowlist (this request type is
// the alternative, not an allowlist exception). Session omitted = 0;
// the board's {stopped:n} reply and error class/msg cross verbatim.
// The lease itself is untouched (its teardown keeps its own sweep).
// Negative sessions are refused daemon-side (a critical
// whole-branch review finding): -1 is the board's INTERNAL op-face pin sentinel
// (XS_PIN_SESSION_OPFACE — the on-board device face's 14 slots), never
// a user namespace; crossing it would sweep those slots while the
// device stays logically active, reopening dual-drive. The fw refuses
// it too (belt on both sides); refusing here keeps the daemon from
// ever putting the request on the wire.
func (s *Server) hSessionReset(ctx context.Context, cc *clientConn, req *Request) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	if err := s.ensureLiveLease(cc, req, b.MAC6); err != nil {
		return nil, err
	}
	if req.Session < 0 {
		return nil, &RPCError{Class: "api",
			Msg: fmt.Sprintf("session_reset: session %d refused — -1 is the board's internal op-face pin sentinel (never a user namespace); session must be 0 or positive", req.Session)}
	}
	return s.boardOp(ctx, b, "session.reset", map[string]any{"session": req.Session})
}

func (s *Server) hWatchEvents(ctx context.Context, cc *clientConn, req *Request) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	// the supervision loop's busy marker (busy ≠ dead): the subscribe
	// crossing rides warmController.
	db := s.supervisor(b)
	db.opEnter()
	defer db.opLeave()
	ctl, err := s.warmController(ctx, b)
	if err != nil {
		return nil, err
	}
	if req.Source != "" {
		if _, err := ctl.Op(ctx, "events.subscribe", map[string]any{"source": req.Source}); err != nil {
			return nil, err
		}
		s.noteBoardContact(b.MAC6) // the subscribe's reply is a protocol crossing (last_seen)
	}
	s.mu.Lock()
	set := s.watchers[b.MAC6]
	if set == nil {
		set = map[*clientConn]struct{}{}
		s.watchers[b.MAC6] = set
	}
	set[cc] = struct{}{}
	s.mu.Unlock()
	return map[string]any{"board": b.MAC6}, nil
}

// ---------------------------------------------------------------------------
// board plumbing: supervisors, warm controller, taps, board ops
// ---------------------------------------------------------------------------

// lookupExact finds a registry entry by full mac6.
func (s *Server) lookupExact(mac6 string) (discover.Board, bool) {
	for _, b := range s.reg.Snapshot() {
		if b.MAC6 == mac6 {
			return b, true
		}
	}
	return discover.Board{}, false
}

// supervisor returns (creating on demand) the board's supervisor
// wrapper. Each acquisition compares the
// CURRENT registry snapshot's endpoint fields against the ref the
// supervisor's dial seams were pinned to — any drift (Host/IP/Port/
// USBPath) transparently rebuilds the seams and closes the stale
// controller corpse. Callers are unchanged; the daemonBoard (frames
// hub, boot baseline, last_seen) survives the rebuild, and a warm
// connection on an UNCHANGED ref is reused as before. The swap runs
// under connectMu so an in-flight Connect on the old seams finishes
// first and the corpse Close is exact (no orphaned live link).
//
// Lock contract (a review minor made explicit; sentence
// scope tightened by a later minor round): the NESTED order
// connectMu→s.mu — a holder of db.connectMu MAY take s.mu inside, and
// the rebuild here plus warmController's inner route reads use exactly
// that nesting; NEVER the reverse (never take connectMu while holding
// s.mu — a swap deadlocks against every s.mu-holder that reaches for
// connectMu). Callers reached ONLY in sequence (no nesting) — tap
// after warmController returns, hBoardStatus's routePin update before
// its connectMu window, hLease's pin write before ConnectUSB — are
// outside this contract's scope: they take each lock alone. The old
// supervisor's own mutex is taken only via its methods and never
// nested inside s.mu.
func (s *Server) supervisor(b discover.Board) *daemonBoard {
	ref := board.BoardRef{
		MAC6:    b.MAC6,
		Host:    b.Host,
		IP:      b.IP, // browse-resolved address — TCPAddr dials it first (CGO=0 cannot resolve .local)
		Port:    b.Port,
		USBPath: b.USBPath,
	}
	s.mu.Lock()
	if db, ok := s.sups[b.MAC6]; ok {
		if db.ref == ref {
			s.mu.Unlock()
			return db
		}
		s.mu.Unlock()
		// Endpoint drift: rebuild under connectMu (serializes with the
		// in-flight connects every other board path holds it for), then
		// re-verify under s.mu — a racing rebuild may have landed while
		// this goroutine waited. connectMu→s.mu matches the existing
		// warmController→tap ordering, so no lock-cycle opens here.
		db.connectMu.Lock()
		var old *board.Supervisor
		var oldRef board.BoardRef
		s.mu.Lock()
		if db.ref != ref {
			old = db.sup
			oldRef = db.ref
			db.ref = ref
			db.sup = s.opts.NewSupervisor(ref)
			// The seam rebuild is a deliberate close, not a death: reset
			// the loop's up-memory atomically with the swap (inside the
			// same s.mu hold) so the loop's next nil read re-baselines
			// silently — no false board.link down for the rebuild.
			db.supLinkUp = false
			s.logf("server: board %s endpoint drift (host=%q ip=%q port=%d usb=%q) — supervisor dial seams rebuilt",
				b.MAC6, ref.Host, ref.IP, ref.Port, ref.USBPath)
		}
		pin := db.routePin
		s.mu.Unlock()
		// oldRoute is read OUTSIDE s.mu (still under connectMu, which
		// serializes every controller-touching path on this board) —
		// the supervisor's own short-lived mutex must not nest inside
		// the server lock. Before the Close below nils the controller.
		oldRoute := ""
		var carry board.Controller
		if old != nil {
			oldRoute = old.Transport()
			// Drift-seam carry-over: a rebuild that
			// would close a LIVE USB route while the fresh resolution
			// still decides USB and the USBPath is unchanged is NOT a
			// route event — it is the same route on the same device.
			// Re-closing and re-dialing would REDIAL a dead TCP seam
			// ("no TCP endpoint to dial", the earlier board run's failure) and a
			// re-open drops and renegotiates an active CDC controller
			// for nothing (the open itself is no-reset; the churn
			// alone is the waste). Carry the live
			// link across the seam instead: no close, no dial, no
			// event — the warm lease never even blinks.
			if oldRoute == "usb" && oldRef.USBPath == ref.USBPath && decideRoute(b, pin) == "usb" {
				carry = old.TakeUSBController()
			}
		}
		if carry != nil {
			db.sup.AdoptUSBController(carry)
			s.logf("server: board %s: drift rebuild carried the live USB controller across the seam (usb path unchanged, route intact — no close, no reopen)", b.MAC6)
		}
		db.connectMu.Unlock()
		if old != nil && carry == nil {
			old.Close() // drop the corpse: TCP close releases the board's controller slot
			// A rebuild that closes a live USB
			// route while the fresh resolution is TCP-capable IS the
			// USB→TCP upgrade — the route switch completing OUTSIDE any
			// lease (TCP revived WITH an endpoint change; the no-drift
			// revive upgrades at the next default lease instead). The
			// next lease cannot report it (the fresh supervisor reads
			// Transport()==""), so this is the event's only emission site.
			if oldRoute == "usb" && tcpDialable(b) {
				s.logf("server: board %s: drift rebuild closed the USB route with TCP live — route upgraded to TCP", b.MAC6)
				s.noteTransport(b.MAC6, "usb", "tcp", false)
			}
		}
		if oldRoute != "" {
			// remember the last route actually ridden — the "from" of
			// the next switch event (a close does not reset it)
			s.mu.Lock()
			if db.route == "" {
				db.route = oldRoute
			}
			s.mu.Unlock()
		}
		return db
	}
	db := &daemonBoard{ref: ref}
	db.sup = s.opts.NewSupervisor(ref)
	// The frames face: the hub's own sink is what gets
	// asserted on a controller (boardOpStream); the pending-job buffer
	// is its one long-lived consumer, gated by jobsPending — chunks
	// outside a submitted-job window pass uncollected and uncounted
	// (they are not ours to report). Board-side every ch=2 emitter
	// runs in the one serial VM task, so a pending window's chunks are
	// exactly that job's.
	db.frames = board.NewFrameHub()
	db.jobBuf = board.NewFrameCollector()
	db.frames.Add(db.jobSink)
	s.sups[b.MAC6] = db
	s.mu.Unlock()
	return db
}

// jobSink is the pending-job buffer's hub consumer: chunks count only
// while a submitted job is outstanding. Runs on the router goroutine
// (quick, no client callbacks — the collector is mutex-only).
func (db *daemonBoard) jobSink(ch byte, seq uint32, idx, total uint16, payload []byte) {
	if !db.jobActive() {
		return
	}
	db.jobBuf.Sink(ch, seq, idx, total, payload)
}

// jobActive reports whether any submitted job is outstanding.
func (db *daemonBoard) jobActive() bool {
	db.jobsMu.Lock()
	defer db.jobsMu.Unlock()
	return db.jobsPending > 0
}

// jobSubmit opens the pending-job frame window BEFORE the submit op is
// issued (the board may start the job — and streaming — the moment the
// ack is written; opening after the ack would race the first chunks).
// It returns the window's generation: a controller identity change
// (jobReset, below) retires every window of an older generation.
func (db *daemonBoard) jobSubmit() uint64 {
	db.jobsMu.Lock()
	defer db.jobsMu.Unlock()
	db.jobsPending++
	return db.jobGen
}

// jobEnsure re-arms a window a controller reset may have retired: a
// no-op while the generation has not moved, a reopen (pending++) when
// it has. boardOpStream calls it immediately before EVERY submit
// attempt's op, so the window is provably open across the op whichever
// way the redial landed — the reset that orphans the old link's jobs
// must not swallow THIS submit's window: its retry is acked on the new
// link, its job's frames and drops are ours to report (honest drops).
func (db *daemonBoard) jobEnsure(gen uint64) uint64 {
	db.jobsMu.Lock()
	defer db.jobsMu.Unlock()
	if db.jobGen == gen {
		return gen
	}
	db.jobsPending++ // reopen on the current generation
	return db.jobGen
}

// jobRollback closes a window whose submit never queued (op error).
func (db *daemonBoard) jobRollback() {
	db.jobsMu.Lock()
	if db.jobsPending > 0 {
		db.jobsPending--
	}
	db.jobsMu.Unlock()
}

// jobReset drops every pending window and the buffer (a controller
// identity change: the board direct-delivers job events to the
// SUBMITTING connection — xs_repl.c — so a redial orphans the old
// connection's pending jobs board-side; their events never arrive).
// The generation bump is what a retrying submit's jobEnsure looks for:
// the retry rides the NEW controller, so its window re-opens while the
// old link's other windows stay retired. The job_wait ledger
// drops its PENDING entries the same way — the daemon can never hear
// from those jobs again, so a wait on one refuses as unknown-tag
// honestly (a retrying submit re-records its tag through the ensure
// closure before its op re-crosses).
func (db *daemonBoard) jobReset() {
	db.jobsMu.Lock()
	db.jobsPending = 0
	db.jobGen++
	if db.jobs != nil {
		kept := make([]string, 0, len(db.jobFIFO))
		for _, tag := range db.jobFIFO {
			if e, ok := db.jobs[tag]; ok && !e.done {
				delete(db.jobs, tag)
				continue
			}
			kept = append(kept, tag)
		}
		db.jobFIFO = kept
	}
	db.wakeJobsLocked()
	db.jobsMu.Unlock()
	db.jobBuf.Reset()
}

// jobEntry is one tag's job_wait ledger record.
type jobEntry struct {
	done bool
	data map[string]any // the job event's data (tag/ok/out/value | class/msg)
}

// jobLedgerMax bounds the ledger's DONE entries (FIFO eviction
// oldest-first). Pending entries are never evicted — only jobReset
// retires them, and they are bounded by real outstanding submits.
const jobLedgerMax = 256

// wakeJobsLocked closes the current wake channel (every parked waiter
// wakes and re-checks its tag) and arms a fresh one. Caller holds jobsMu.
func (db *daemonBoard) wakeJobsLocked() {
	if db.jobWake != nil {
		close(db.jobWake)
	}
	db.jobWake = make(chan struct{})
}

// jobTagSubmit records a tag pending at the submit chokepoint (hEval;
// the ensure closure re-records it after a redial's jobReset). An
// existing PENDING entry is a no-op (the re-record); an existing DONE
// entry resets to pending — a caller REUSING a tag for a new submit
// invalidates the old answer by their own hand (the wait must not
// answer job #2 with job #1's result).
func (db *daemonBoard) jobTagSubmit(tag string) {
	if tag == "" {
		return
	}
	db.jobsMu.Lock()
	defer db.jobsMu.Unlock()
	if db.jobs == nil {
		db.jobs = map[string]*jobEntry{}
	}
	if e, ok := db.jobs[tag]; ok {
		if !e.done {
			return // already pending (the ensure re-record)
		}
		e.done, e.data = false, nil // tag reuse: a fresh submit retires the old answer
		return
	}
	db.jobs[tag] = &jobEntry{}
	db.jobFIFO = append(db.jobFIFO, tag)
}

// jobTagRollback removes a tag whose submit never queued (op error).
func (db *daemonBoard) jobTagRollback(tag string) {
	db.jobsMu.Lock()
	defer db.jobsMu.Unlock()
	if e, ok := db.jobs[tag]; ok && !e.done {
		delete(db.jobs, tag)
		for i, t := range db.jobFIFO {
			if t == tag {
				db.jobFIFO = append(db.jobFIFO[:i], db.jobFIFO[i+1:]...)
				break
			}
		}
	}
}

// jobDeliver records one job completion event off the tap (called AFTER
// drainJobFrames enriched the data with the job's buffered frames —
// value/out/class/msg are the keys the wait surfaces). A tag with no
// pending record (a redial-orphaned submit that actually queued, a job
// from an earlier daemon generation) is recorded done anyway: the event
// is the truth, and a wait on it deserves the answer.
func (db *daemonBoard) jobDeliver(ev *replclient.Event) {
	tag, _ := ev.Data["tag"].(string)
	if tag == "" {
		return // a tagless job event is off-contract; nothing to key on
	}
	db.jobsMu.Lock()
	defer db.jobsMu.Unlock()
	if db.jobs == nil {
		db.jobs = map[string]*jobEntry{}
	}
	e, ok := db.jobs[tag]
	if !ok {
		e = &jobEntry{}
		db.jobs[tag] = e
		db.jobFIFO = append(db.jobFIFO, tag)
	}
	e.done, e.data = true, ev.Data
	// FIFO-bound the done entries (oldest-first; a pending head blocks
	// eviction — pending is bounded by real outstanding submits)
	for len(db.jobFIFO) > jobLedgerMax {
		head := db.jobFIFO[0]
		if he, hk := db.jobs[head]; !hk || !he.done {
			break
		}
		delete(db.jobs, head)
		db.jobFIFO = db.jobFIFO[1:]
	}
	db.wakeJobsLocked()
}

// jobWait parks on the ledger for one tag's completion: known-and-done
// answers immediately (the agent that waited after the fact); pending
// parks on the wake channel until the tap delivers, the timeout burns,
// or the request ctx dies; unknown tag is an api refusal (jobs are
// tracked from their submit through THIS daemon — the board
// direct-delivers job events to the submitting connection, so a foreign
// connection's jobs are invisible, honestly). The timeout answers
// (nil, false, nil) — a RESULT, never an error.
//
// The not-done observation and the wake-channel capture share ONE
// critical section (a fixed review minor): a delivery that lands
// between a peek and a separately-locked channel read would swap the
// wake channel under the waiter (wakeJobsLocked closes the old and
// arms a fresh one) — the waiter would then park on the FRESH channel
// and sleep past the delivery it just missed. Under one lock-scope
// every interleaving is safe: the delivery either happened before the
// observation (done answers) or closes the channel we captured.
func (db *daemonBoard) jobWait(ctx context.Context, tag string, timeout time.Duration) (map[string]any, bool, error) {
	unknown := &RPCError{Class: "api",
		Msg: fmt.Sprintf("job_wait: no job tagged %q is known to this daemon — jobs are tracked from their submit through this daemon (a job submitted on another connection delivers its event there, not here)", tag)}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		db.jobsMu.Lock()
		e, ok := db.jobs[tag]
		if !ok { // never seen, or jobReset orphaned it mid-wait
			db.jobsMu.Unlock()
			return nil, false, unknown
		}
		if e.done {
			data := e.data // handed out under the same lock: a racing
			// tag-reuse delivery swaps e.data under jobsMu and must
			// never be observed half-way
			db.jobsMu.Unlock()
			return data, true, nil
		}
		wake := db.jobWake // captured WITH the not-done observation: no missed-wake window
		db.jobsMu.Unlock()
		select {
		case <-wake:
		case <-timer.C:
			return nil, false, nil
		case <-ctx.Done():
			return nil, false, nil // the request ctx died; the reply goes nowhere anyway
		}
	}
}

// jobCleanupHint is the coaching every dead-job answer carries: the cleanup ritual in kill order — loaded instances stay
// loaded, claimed pins stay claimed, and session_reset releases CLAIMS
// but never instances.
const jobCleanupHint = "job died mid-run — clean up before retrying: " +
	"(1) wasm instances it loaded STAY loaded (memory stays admitted): unload each with eval bench.wasm.unload(name); " +
	"(2) pins it claimed stay claimed (ns-0 pins survive the job): release them with xuansi_session_reset; " +
	"(3) xuansi_session_reset releases CLAIMS (pins/scripts/streams) but does NOT unload wasm instances — unload and reset are separate steps"

// hJobWait serves job_wait: park on the daemon's own event
// tap for the job's completion event. Read-only, lease-free, and it
// never dials the board — the ledger only ever holds jobs this daemon
// submitted, so there is always a tapped controller behind a waitable
// tag. timeout_ms is re-gated here (1..55000, under the 60s request
// ceiling) because the internal API is public beyond the MCP face.
func (s *Server) hJobWait(ctx context.Context, req *Request) (any, error) {
	b, rerr := s.resolve(req.Board)
	if rerr != nil {
		return nil, rerr
	}
	if req.TimeoutMS < 1 || req.TimeoutMS > 55000 {
		return nil, &RPCError{Class: "api",
			Msg: fmt.Sprintf("job_wait: timeout_ms %d out of domain 1..55000 (the wait must answer inside the daemon's 60s per-request ceiling)", req.TimeoutMS)}
	}
	start := time.Now()
	db := s.supervisor(b)
	data, done, err := db.jobWait(ctx, req.Tag, time.Duration(req.TimeoutMS)*time.Millisecond)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return nil, err
	}
	if !done {
		return map[string]any{"done": false, "elapsed_ms": elapsed}, nil
	}
	out := map[string]any{"done": true, "elapsed_ms": elapsed}
	if ok, _ := data["ok"].(bool); ok {
		if v, present := data["value"]; present && v != nil {
			out["value"] = v
		}
	} else {
		class, _ := data["class"].(string)
		msg, _ := data["msg"].(string)
		out["error"] = map[string]any{"class": class, "msg": msg, "hint": jobCleanupHint}
	}
	return out, nil
}

// drainJobFrames ends one pending window at a job event: the buffered
// frames ride the event's data (frames/frames_dropped, the same shape
// the eval reply carries — absent when nothing was buffered). Called
// from the tap on the router goroutine.
func (db *daemonBoard) drainJobFrames(ev *replclient.Event) {
	db.jobsMu.Lock()
	if db.jobsPending > 0 {
		db.jobsPending--
	}
	db.jobsMu.Unlock()
	snap := db.jobBuf.Drain()
	if len(snap.Frames) == 0 && snap.Dropped == 0 {
		return
	}
	if ev.Data == nil {
		ev.Data = map[string]any{}
	}
	frames, wireCut := wireFrames(snap)
	if len(frames) > 0 {
		ev.Data["frames"] = frames
	}
	snap.Dropped += wireCut
	if snap.Dropped > 0 {
		ev.Data["frames_dropped"] = int64(snap.Dropped)
	}
}

// framesWireMax bounds the frames array's base64 rendering inside ONE
// outbound message: the collector may legitimately
// hold up to 1 MiB of RAW payload (the swallow path is proven to 2MB),
// but base64 inflates ×4/3 and the wire refuses any message above
// MaxMsgBytes — unbounded, a full window rendered ~1.37 MiB: a reply
// the writer must refuse (the stall the board round caught). 960 KiB
// of base64 leaves room for the value (≤~32KB bridged), the out text,
// and the envelope under the cap; whatever does not fit is cut with
// the count riding the same frames_dropped honesty the collection
// bounds already carry.
const framesWireMax = MaxMsgBytes - 64<<10

// wireFrames renders one snapshot as the wire shape both the eval
// reply and the job event carry: [{ch, name, data_b64}],
// first-come-first-kept, at most framesWireMax base64 bytes — the
// second return counts the frames the wire bound cut (0 when all
// fit), for the caller's frames_dropped account.
func wireFrames(snap board.FrameSnapshot) (out []any, wireCut int) {
	out = make([]any, 0, len(snap.Frames))
	size := 0
	for i, f := range snap.Frames {
		b64 := base64.StdEncoding.EncodeToString(f.Data)
		if size+len(b64) > framesWireMax {
			wireCut = len(snap.Frames) - i
			break
		}
		size += len(b64)
		out = append(out, map[string]any{
			"ch":       int64(f.Ch),
			"name":     f.Name,
			"data_b64": b64,
		})
	}
	return out, wireCut
}

// warmController connects (or reuses) the board's warm TCP controller
// and installs the event tap + hello enrichment on it. When
// a dial would be needed (no live controller), the reachability
// precheck runs FIRST — a board with no live discovery source is
// refused with ZERO dial (cause "source gone"), ending the 60–120s
// pathological spin an unplugged board used to cost every op. The seat
// window adds the connect-mutex re-check (defense in depth): a request
// that passed the process() gate in the last instant before
// window_open persisted is queued HERE behind connectMu — the gate
// armed while it waited — so the seam re-checks: a windowed board
// is refused busy with zero dials and zero warm-controller use, the
// yield's no-redial promise holding at the dial seams. This is one of
// FOUR connectMu dial seams that re-check the same way — hLease's USB
// open, otaLane, and provisionLane all refuse a windowed board under
// the mutex too — so no queued crossing can dial or ride a windowed
// board.
func (s *Server) warmController(ctx context.Context, b discover.Board) (board.Controller, error) {
	db := s.supervisor(b)
	db.connectMu.Lock()
	defer db.connectMu.Unlock()
	if w, blocked := s.seatWindowBlocked(b.MAC6); blocked {
		return nil, seatWindowBusyRPC(b.MAC6, w)
	}
	if db.sup.Client() == nil {
		if err := s.preflightSource(b.MAC6); err != nil {
			return nil, s.boardFailVerbatim(b.MAC6, err)
		}
		// The cold-redial seam's route rule: the same route
		// truth the lease applied decides the redial too. A board
		// whose lease is alive but whose route died (wifi transition,
		// drift close, a dead CDC link) re-dials per the live sources
		// — only-USB-live means the USB fallback, so the op heals
		// WITHOUT the release→re-lease ritual the earlier board run needed. Gated on
		// the lease's consent: an explicit-tcp pin keeps the honest
		// TCP failure ("never a silent USB open", proto.go's
		// contract), and an UNLEASED crossing keeps the TCP-only
		// redial — no CDC reboot without a holder's route acceptance.
		s.mu.Lock()
		pin, from := db.routePin, db.route
		s.mu.Unlock()
		route := decideRoute(b, pin)
		if route == "usb" && pin == "" {
			if _, leased := s.leases.Session(b.MAC6); !leased {
				route = "tcp"
			}
		}
		if route == "usb" {
			ctl, rebooted, cerr := db.sup.ConnectUSB(ctx)
			if cerr != nil {
				if usbDialAuthored(cerr) {
					return nil, s.boardFailVerbatim(b.MAC6, fmt.Errorf("%w: usb redial: %v", errUnreachable, cerr))
				}
				// the machine chain: the composed face, UNSTAMPED — the
				// outermost op path (boardOpStream and its lane
				// siblings) stamps the requested op's name, exactly
				// like the TCP Connect failure below.
				return nil, s.boardFail(b.MAC6, fmt.Errorf("%w: usb redial: %v", errUnreachable, cerr))
			}
			s.tap(b.MAC6, db, ctl)
			s.mu.Lock()
			db.route = "usb"
			s.mu.Unlock()
			if rebooted {
				s.logf("server: board %s: route fell back to USB at redial (only USB live; the board was unresponsive, the one-shot reset fallback REBOOTED it — disclosed below) — the lease rides on without a release", b.MAC6)
			} else {
				s.logf("server: board %s: route fell back to USB at redial (only USB live; no reset — board state preserved) — the lease rides on without a release", b.MAC6)
			}
			s.noteTransport(b.MAC6, from, "usb", rebooted)
			return ctl, nil
		}
	}
	ctl, err := db.sup.Connect(ctx)
	if err != nil {
		if errors.Is(err, board.ErrControllerSlotHeld) {
			return nil, s.boardFail(b.MAC6, err)
		}
		// The sec-dial verdicts cross as themselves: a PSK mismatch or
		// a legacy-plaintext refusal must reach the seat as its own
		// class with its hint (toRPC's legs), the cause staying a dial
		// fact through the errUnreachable wrap. The generic leg below
		// stringifies the chain (%v) and would reclassify both as bare
		// unreachable — burying the branch an agent is supposed to
		// make on the class.
		if errors.Is(err, replclient.ErrPSKMismatch) || errors.Is(err, ErrLegacyRefused) {
			return nil, s.boardFailVerbatim(b.MAC6, fmt.Errorf("%w: %w", errUnreachable, err))
		}
		return nil, s.boardFail(b.MAC6, fmt.Errorf("%w: %v", errUnreachable, err))
	}
	s.tap(b.MAC6, db, ctl)
	return ctl, nil
}

// preflightSource is the board-touching ops' reachability precheck: the
// registry's CURRENT snapshot must show at least one live source for
// the board (usb and/or mdns). A warm controller short-circuits the
// caller's need for this — an established link is its own evidence the
// board is reachable. This is the fast half of fast-fail: the refusal
// carries class unreachable + cause "source gone" and dials nothing;
// the slow half (a live source whose endpoint does not answer) is the
// bounded dialLoop.
func (s *Server) preflightSource(mac6 string) error {
	if cur, ok := s.lookupExact(mac6); ok && len(cur.Sources) > 0 {
		return nil
	}
	return fmt.Errorf("%w: board %s: %w", errUnreachable, mac6, errSourceGone)
}

// tap installs the all-sources event tap on a NEW controller (identity
// check under the server lock) and enriches the registry with its hello
// identity (the fw column of list/status). A redial swaps controllers:
// the next server-side touch re-taps — events inside the redial window
// are not forwarded (honest limitation, fw pushes them only to the dead
// connection anyway).
// bootRecords is the receipt book accessor (never nil after New).
func (s *Server) bootRecords() *BootRecordStore { return s.bootRec }

func (s *Server) tap(mac6 string, db *daemonBoard, ctl board.Controller) {
	s.mu.Lock()
	already := db.tapped == ctl
	if !already {
		db.tapped = ctl
	}
	s.mu.Unlock()
	if already {
		return
	}
	// A controller identity change orphans the old link's pending jobs
	// board-side (job events are direct-delivered to the SUBMITTING
	// connection — xs_repl.c): drop their windows and the buffer. Same
	// for the stream arms: the board cleared them on the old
	// link's detach — the bookkeeping resets honestly.
	db.jobReset()
	db.streamReset()
	ctl.OnEvent("", func(ev replclient.Event) {
		if ev.Source == "job" {
			db.drainJobFrames(&ev) // the pending window's frames ride the event
			db.jobDeliver(&ev)     // the job_wait ledger records the completion
		}
		s.broadcast(mac6, ev)
	})
	if h, err := ctl.Hello(false, "xuansi-daemon"); err == nil {
		s.reg.Enrich(mac6, h)
		// the locked read (a carried fix): noteBootSighting writes
		// db.bootSeen under s.mu — the bare read here raced it.
		prev := s.bootSeenSnapshot(db)
		s.noteBootSighting(mac6, db, h)
		s.resolvePendingBanner(mac6, db, prev, h)
		// A fresh hello means new log lines may exist: wake the
		// background sync loop (boardlog.go). Non-blocking on a
		// buffered channel — an overflow drop just rides the next
		// tick; the send happens only when the loop exists (the
		// interval gate reads the same Opts copy both sides).
		if s.opts.BoardLogSyncInterval > 0 {
			select {
			case s.logSyncWake <- mac6:
			default:
			}
		}
	}
}

// bootSeenSnapshot is the locked read of the board's last boot
// sighting (tap's pre-open baseline). All db.bootSeen access rides
// s.mu — noteBootSighting's write, protocolVer's read, this read.
func (s *Server) bootSeenSnapshot(db *daemonBoard) *bootSight {
	s.mu.Lock()
	defer s.mu.Unlock()
	return db.bootSeen
}

// noteBootSighting: every tapped hello is a boot sighting.
// A previously-seen board whose boot_epoch CHANGED rebooted while we
// were away — panic auto-reboot included, cause-agnostic by design
// (the fw's epoch is the arbiter) — so one synthetic "board" event
// (kind board.reboot) rides the same broadcast the board's own events
// take, reaching every watcher (MCP events ring included). Rules:
//   - first-ever sighting = baseline only, never an event (no past to
//     compare against);
//   - same epoch on a redial = a mere reconnect (redial ≠ reboot)
//     — no event, but the sighting time refreshes (last-seen moves);
//   - epoch 0 (older fw without boot_epoch) is "unknown": 0→0 never
//     fires; 0→N (fw upgrade flash, which reboots) does — honest, the
//     fw build pair in the payload says why;
//   - a changed fw build adds fw_build_prev/fw_build to the payload
//     (and a changed fw version the fw_version_prev/fw_version pair,
//     both follow the same on-change-only pattern);
//   - baseline is in-memory only (v1): daemon restart = silent
//     re-baseline (the board registry refresh gives continuity; no new
//     durable state by design).
func (s *Server) noteBootSighting(mac6 string, db *daemonBoard, h *replclient.HelloInfo) {
	now := time.Now()
	s.mu.Lock()
	prev := db.bootSeen
	db.bootSeen = &bootSight{epoch: h.BootEpoch, fwBuild: h.FwBuild, fwVersion: h.FwVersion,
		chip: h.Chip, protoVer: h.ProtocolVer, resetReason: h.ResetReason, at: now}
	db.lastSeen = now
	s.mu.Unlock()
	if prev == nil || prev.epoch == h.BootEpoch {
		return
	}
	data := map[string]any{
		"kind":         "board.reboot",
		"board":        mac6,
		"prev_epoch":   int64(prev.epoch),
		"new_epoch":    int64(h.BootEpoch),
		"reset_reason": h.ResetReason,
		"gap_ms":       now.Sub(prev.at).Milliseconds(),
	}
	if h.FwBuild != prev.fwBuild {
		data["fw_build_prev"] = prev.fwBuild
		data["fw_build"] = h.FwBuild
	}
	if h.FwVersion != prev.fwVersion { // same pattern — pair only on change (reflash across a version bump)
		data["fw_version_prev"] = prev.fwVersion
		data["fw_version"] = h.FwVersion
	}
	// The last-panic summary rides the reboot event when the
	// fresh hello carries one (a panic-driven reboot is the case the
	// event exists for; the summary's boot_epoch says which boot it
	// was). Verbatim map — the fw's own parser is the ground truth.
	if h.PanicLast != nil {
		data["panic_last"] = h.PanicLast
	}
	// reasons: an epoch delta > 1 means boots whose causes
	// the single reset_reason cannot carry — the v6 fw's NVS last-8
	// ring (hello reset_history, oldest→newest, its final entry this
	// boot's reason) fills them in: the history's TAIL delta entries,
	// oldest→newest, so reasons[last] == reset_reason always. Capped
	// at 8 (the ring's depth; a shorter-than-delta ring means the same
	// thing) with reasons_partial flagging the cut. delta ≤ 1 or an
	// empty ring (pre-v6 fw): the key stays absent, honestly.
	if delta := int64(h.BootEpoch) - int64(prev.epoch); delta > 1 && len(h.ResetHistory) > 0 {
		n := delta
		if n > int64(len(h.ResetHistory)) {
			n = int64(len(h.ResetHistory))
		}
		if n > 8 {
			n = 8
		}
		reasons := make([]string, n)
		copy(reasons, h.ResetHistory[int64(len(h.ResetHistory))-n:])
		data["reasons"] = reasons
		if n < delta {
			data["reasons_partial"] = true
		}
	}
	s.logf("server: board %s rebooted (boot_epoch %d → %d, reset=%s, gap=%dms) — board.reboot event",
		mac6, prev.epoch, h.BootEpoch, h.ResetReason, now.Sub(prev.at).Milliseconds())
	s.broadcast(mac6, replclient.Event{Source: "board", Data: data})
}

// noteBoardContact records the daemon's most recent protocol crossing
// (a successful op reply) on the board's daemon-side state — the
// last_seen field's op leg. ONE helper, every direct-crossing call
// site: boardOpStream (eval/submit/op/budget.get...), withController
// (fs_write/fs_read chunked), hBoardStatus's ScriptList,
// hWatchEvents's and hCaptureStart's events.subscribe, and
// leaseTeardown's session sweeps — alongside noteBootSighting, which
// carries the hello leg (the tap hello). Read-only lookup: a board
// with no supervisor entry has never been crossed, so there is
// nothing to record.
func (s *Server) noteBoardContact(mac6 string) {
	s.mu.Lock()
	if db, ok := s.sups[mac6]; ok {
		db.lastSeen = time.Now()
	}
	s.mu.Unlock()
}

// broadcast fans one board event out to the board's watchers.
// Fire-and-forget: a watcher whose queue is full misses the event
// (logged), mirroring the fw's own tap semantics — a slow agent
// must not stall the board's read loop.
func (s *Server) broadcast(mac6 string, ev replclient.Event) {
	msg := EventPush{Type: "event", Board: mac6, Event: WireEvent{Source: ev.Source, Data: ev.Data}}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.feedCapturesLocked(mac6, ev) // the capture face rides the same tap
	for cc := range s.watchers[mac6] {
		if !cc.sendLocked(msg) {
			s.logf("server: event to holder %s dropped (connection gone)", cc.holder_())
		}
	}
}

// boardOp runs one op over the warm controller connection, redialing
// once when the link died under it (redial ≠ reboot). The op-family
// replies are the board's verbatim maps: the reboot disclosure a
// successful op carries when the boot epoch moved under it (see
// boardOpStream) is stripped here — those faces' disclosure rides the
// board.reboot event instead.
func (s *Server) boardOp(ctx context.Context, b discover.Board, op string, args map[string]any) (map[string]any, error) {
	res, err := s.boardOpStream(ctx, b, op, args, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	delete(res, "rebooted_during_op")
	delete(res, "reset_reason")
	return res, nil
}

// boardOpStream is boardOp with an optional stream-frames window
// (the frame hub face): a non-nil db gets the board's frame hub asserted on the
// connection for the op — the connection's sink slot is single
// (router swap semantics, set-only), and the hub is what that slot
// should carry while an eval/submit window is open, so overlapping
// windows share one fan-out instead of clobbering each other — and a
// non-nil collector rides the hub for exactly the call, RESET between
// attempts: the redial retry re-executes the op board-side, and the
// dead attempt's partial sequences must not graft onto the retry's
// frames (a nondeterministic payload would reassemble corrupt
// otherwise). A non-nil ensure runs immediately before EVERY attempt's
// op (after warmController, so any identity-change jobReset the redial
// triggered has already landed): the submit path re-arms its pending
// window there — a redial's reset must retire the old link's windows
// without swallowing THIS submit's (a review finding). A
// successful reply is a protocol crossing — the board's last_seen
// advances. A reply timeout on a live link
// resends the SAME op once on the SAME connection for the idempotent
// faces (eval/fs/op-family — never submit/script.start, which must not
// run twice board-side); only a link-DEAD verdict tears down and
// redials, and transport failures carry the pathology fields
// (cause + last_seen_age_ms).
//
// The supervision seat (spec §6.2): the call captures the board's boot
// identity at entry (the baseline) and, when the failure crossed a
// dead link — the loop exhausted with the op dead after the redial, or
// the redial itself failed unreachable — it opens the re-sight window
// (resight) before answering: a re-sighted CHANGED epoch reclassifies
// the failure as a reboot (agentFail's note). The op itself is NEVER
// re-run after the window: a reboot-causing script re-executed would
// kill the fresh boot the same way. On the success side, a reply that
// landed on a CHANGED epoch stamps the reboot disclosure on the result
// map (discloseRebootDuringOp) — the sync eval face (hEval) surfaces
// it, every other face strips it (their disclosure rides the
// board.reboot event).
func (s *Server) boardOpStream(ctx context.Context, b discover.Board, op string, args map[string]any, db *daemonBoard, col *board.FrameCollector, ensure func()) (map[string]any, error) {
	// The per-board state the seat rides: db when handed one, the
	// supervisor's own entry otherwise (boardOp's nil-db face — the
	// same object warmController's first line resolves).
	st := db
	if st == nil {
		st = s.supervisor(b)
	}
	// the supervision loop's busy marker (busy ≠ dead): this whole
	// crossing — dial, op, redial retry, re-sight window — is one
	// in-flight op; the loop skips its ticks while it runs.
	st.opEnter()
	defer st.opLeave()
	base := s.bootSeenSnapshot(st) // the op's entry baseline (nil = never sighted)
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 && col != nil {
			col.Reset()
		}
		ctl, err := s.warmController(ctx, b)
		if err != nil {
			if attempt > 0 && errors.Is(err, errUnreachable) {
				// The redial could not re-establish the link the dead
				// op lost: the failure crossed a dead link — the
				// re-sight window classifies reboot vs unreachable
				// before the reply.
				return nil, s.resight(ctx, b, st, op, err, base)
			}
			// already boardFail-annotated (preflight/dial/arbitration) —
			// the op stamp rides the composed sentence (spec §6.2)
			return nil, s.boardFailOp(b.MAC6, op, err)
		}
		if db != nil {
			ctl.OnStream(db.frames.Sink) // assert the hub for this window
		}
		if ensure != nil {
			ensure() // re-arm a pending-job window a redial's jobReset retired
		}
		res, err := s.opSameLink(ctx, b, ctl, op, args, idempotentOpFace(op), func() {
			if col != nil {
				col.Reset() // the resend re-executes board-side: partial frames must not graft
			}
		})
		if err == nil {
			s.noteBoardContact(b.MAC6)
			s.discloseRebootDuringOp(st, base, res)
			return res, nil
		}
		lastErr = err
		var oe *replclient.OpError
		if errors.As(err, &oe) {
			return nil, err // the board ANSWERED with an error — verbatim, no annotation
		}
		if !errors.Is(err, replclient.ErrDead) {
			// a timeout or ctx crossing the link — pathology fields, no
			// redial; the op stamp rides the composed sentence (spec §6.2)
			return nil, s.boardFailOp(b.MAC6, op, err)
		}
		s.logf("server: board %s: op %s hit a dead link (%v) — redialing once", b.MAC6, op, err)
		dead := s.supervisor(b) // same per-board state as db when db != nil
		dead.connectMu.Lock()
		dead.sup.Close() // drop the corpse so the next Connect redials
		dead.connectMu.Unlock()
	}
	return nil, s.resight(ctx, b, st, op, fmt.Errorf("board %s: %s after redial: %w", b.MAC6, op, lastErr), base)
}

// resightBound caps the failure path's re-sight window: how long a
// failed op waits for the board to answer one more hello before the
// verdict settles on the plain cause/lease shape. Bounded further by
// the request ctx's own remaining budget.
const resightBound = 15 * time.Second

// resightRetryWait spaces the window's re-dial attempts: polite to a
// board mid-reboot (its RPC comes up seconds in), fast enough that a
// healthy board classifies within a couple of rounds.
const resightRetryWait = 250 * time.Millisecond

// resight is the failed op's supervision window: the op died across a
// dead link (fail), and before answering the agent the daemon looks at
// the board ONE more time, bounded by min(resightBound, the ctx's
// remaining budget). Each round dials route-aware under db.connectMu —
// warmController's own rule (a TCP route dials Connect, a USB route the
// ConnectUSBNoReset seam: supervision NEVER reboots a board it is
// trying to classify) — and a successful dial taps the controller, so
// the tap hello's sighting lands through the ordinary path (its
// board.reboot event fires automatically when the epoch moved). After a
// dial-through the verdict compares the fresh sighting against the op's
// entry baseline: a CHANGED epoch classifies the failure as a reboot
// (agentFail's note — scripts killed, reset reason, epoch move, the
// watchdog coaching); anything else — the board answers with the same
// epoch (a link flap, not a reboot; the op itself is never re-run), or
// the window expires without one dial-through — keeps the plain
// cause/lease shape (note nil). A nil baseline (never-sighted board)
// cannot classify a reboot: no identity to compare against.
func (s *Server) resight(ctx context.Context, b discover.Board, db *daemonBoard, op string, fail error, base *bootSight) error {
	deadline := time.Now().Add(resightBound)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	s.logf("server: board %s: op %s failed across a dead link — re-sight window (≤%s) before the reply", b.MAC6, op, time.Until(deadline).Round(time.Millisecond))
	for {
		// the shared route-aware no-reset dial (dialNoReset,
		// supervision.go — the same seam the lease-period supervisor
		// redials on): the route truth the lease applied decides the
		// dial, the tap hello sights, and a failure retries below.
		if _, err := s.dialNoReset(ctx, b, db); err == nil {
			if cur := s.bootSeenSnapshot(db); base != nil && cur != nil && cur.epoch != base.epoch {
				return s.agentFail(b.MAC6, op, fail, &rebootNote{
					Rebooted:    true,
					ResetReason: cur.resetReason,
					PrevEpoch:   int64(base.epoch),
					NewEpoch:    int64(cur.epoch),
				})
			}
			// dial-through with the same epoch (or no baseline): a link
			// flap healed under the failure — not a reboot; the op stays
			// failed, its cause/lease shape speaks.
			return s.agentFail(b.MAC6, op, fail, nil)
		} else if seatWindowBusyOf(err) {
			// the window owns the board: no retry treadmill against it —
			// the busy refusal crosses verbatim (the agent learns whose
			// window it is and when it lifts).
			s.logf("server: board %s: re-sight window blocked by the seat window — standing down: %v", b.MAC6, err)
			return err
		}
		// the dial failed: a rebooting board takes seconds to answer —
		// retry within the window, expire honestly.
		if !time.Now().Before(deadline) {
			break
		}
		d := resightRetryWait
		if t := time.Until(deadline); t < d {
			d = t
		}
		timer := time.NewTimer(d)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return s.agentFail(b.MAC6, op, fail, nil)
		}
	}
	return s.agentFail(b.MAC6, op, fail, nil)
}

// discloseRebootDuringOp stamps the success reply's reboot disclosure
// (spec §6.2): a successful op whose result landed on a CHANGED boot
// epoch ran on a rebooted board — the retry after the redial, say,
// acked on the fresh boot — and the result map says so
// (rebooted_during_op + reset_reason). The sync eval face (hEval)
// copies the keys into its reply; every other face strips them (their
// disclosure rides the board.reboot event).
func (s *Server) discloseRebootDuringOp(db *daemonBoard, base *bootSight, res map[string]any) {
	if res == nil {
		return
	}
	cur := s.bootSeenSnapshot(db)
	if base == nil || cur == nil || cur.epoch == base.epoch {
		return
	}
	res["rebooted_during_op"] = true
	if cur.resetReason != "" {
		res["reset_reason"] = cur.resetReason
	}
}

// nonResendFaces is the EXPLICIT no-resend set behind the
// same-link-retry gate (a review minor made concrete):
// everything NOT listed resends once after a reply timeout on a live
// link, because the resend re-executes the op board-side and only
// these two faces are not idempotent — a resent submit could queue the
// job twice; a resent script.start races the name registration. The
// op-family passthrough (board_op with module-defined op names) rides
// the resend side BY DESIGN (the same-link-retry rule blessed
// eval/fs/op-family as a
// class): module ops answer deterministically or time out honestly,
// and a lost frame must not turn a slow module op into a failure. If
// a future op is genuinely non-idempotent, it joins THIS set — the
// rule reads here, not at the call site.
var nonResendFaces = map[string]bool{
	"submit":       true, // the job would queue twice
	"script.start": true, // races the name registration
}

// idempotentOpFace reports whether op is safe to RE-SEND after a
// reply timeout on a live link — see nonResendFaces for the
// rule and its basis.
func idempotentOpFace(op string) bool {
	return !nonResendFaces[op]
}

// opSameLink runs one ctl.Op with the same-link retry: a reply
// timeout with the controller still live (the frame lost in transit —
// the link itself is fine) resends the SAME op once on the SAME
// connection. between (optional) runs between the attempts so callers
// can reset state the resend re-executes (the eval frame collector).
func (s *Server) opSameLink(ctx context.Context, b discover.Board, ctl board.Controller, op string, args map[string]any, retryable bool, between func()) (map[string]any, error) {
	res, err := ctl.Op(ctx, op, args)
	if err == nil || !retryable || !board.SameLinkRetry(err, ctl) {
		return res, err
	}
	s.logf("server: board %s: op %s reply timed out with the link alive — resending once on the same link (idempotent face; a reply timeout is not a link-death verdict)", b.MAC6, op)
	if between != nil {
		between()
	}
	return ctl.Op(ctx, op, args)
}

// withController runs fn over the board's warm controller, redialing
// ONCE when the link died under it (redial ≠ reboot — boardOp's
// multi-op sibling for the v5 chunked streams). fn must restart
// its own board-side stream on the retry: the chunked writers restart
// at off=0 (the .part reopen truncates and the board-side hash ledger
// restarts — idempotent), reads restart at off=0 trivially.
func (s *Server) withController(ctx context.Context, b discover.Board, fn func(ctl board.Controller) error) error {
	// the supervision loop's busy marker (busy ≠ dead): the chunked
	// stream's whole two-attempt window is one in-flight op.
	db := s.supervisor(b)
	db.opEnter()
	defer db.opLeave()
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		ctl, err := s.warmController(ctx, b)
		if err != nil {
			return err
		}
		err = fn(ctl)
		if err == nil {
			s.noteBoardContact(b.MAC6)
			return nil
		}
		lastErr = err
		var oe *replclient.OpError
		if errors.As(err, &oe) {
			return err // the board ANSWERED with an error — verbatim
		}
		if !errors.Is(err, replclient.ErrDead) {
			// a timeout or ctx crossing the link — pathology fields, no retry
			return s.boardFail(b.MAC6, err)
		}
		s.logf("server: board %s: chunked stream hit a dead link (%v) — redialing once, stream restarts at off=0", b.MAC6, err)
		db := s.supervisor(b)
		db.connectMu.Lock()
		db.sup.Close() // drop the corpse so the next Connect redials
		db.connectMu.Unlock()
	}
	return s.boardFail(b.MAC6, fmt.Errorf("board %s: chunked stream after redial: %w", b.MAC6, lastErr))
}

// leaseTeardown is the lease manager's board-side action, bounded so a
// vanished board cannot pin the releasing API call forever (the error
// is recorded honestly in the lease trace; the lease still ends). The
// supervisor touch is connect-serialized with every other board path —
// a teardown racing a warm connect must not double-dial the board into
// two controller connections (the controller-slot arbitration).
func (s *Server) leaseTeardown(ctx context.Context, mac6, holder string, sessions []int) error {
	// the seat window's lifecycle guard: a lease ending while the
	// window holds the board (the expiry reaper's shape) ends host-side
	// only — no route-pin sweep, no disarm ops, no session.reset, no
	// dial. The external tool driving the board owns every crossing
	// until the window lifts; the lease itself still ends (the caller
	// records only the board-side error, and nil here is the clean
	// skip).
	if w, blocked := s.seatWindowBlocked(mac6); blocked {
		// the host-side residue still dies with the lease (the same
		// route-pin clear the full path below runs — zero board
		// contact, zero supervisor creation, just the bookkeeping): a
		// windowed grace expiry must not leave a stale pin forcing
		// the NEXT lease onto a dead route once the window lifts.
		if db, ok := s.lookupSupervisorBoard(mac6); ok {
			s.mu.Lock()
			db.routePin = ""
			s.mu.Unlock()
		}
		s.logf("server: lease teardown board %s: seat window active (scope %s, expires_at %s) — teardown skipped, zero contact (the lease still ends)",
			mac6, w.Scope, w.ExpiresAt.UTC().Format(time.RFC3339))
		return nil
	}
	b, ok := s.lookupExact(mac6)
	if !ok {
		return fmt.Errorf("board %s no longer in the registry", mac6)
	}
	tctx, cancel := context.WithTimeout(ctx, s.opts.TeardownTimeout)
	defer cancel()
	db := s.supervisor(b)
	// The expiry sweep is a release by another name (a fixed minor: the
	// route pin died with the lease at hRelease but the reaper path
	// never cleared it — a stale pin could keep forcing a dead route
	// for the NEXT lease). Same clear, same reason.
	s.mu.Lock()
	db.routePin = ""
	s.mu.Unlock()
	// Teardown ends the holder's stream intent with the lease
	// (expiry/forced sweep) — disarm BEFORE the connectMu window below
	// (streamDisarmAll→warmController takes the same mutex; the disarm's
	// board ops are bounded and connect-serialized on their own).
	s.streamDisarmAll(tctx, mac6, "lease teardown")
	// The la sweep rides the same seam, same shape
	// (laDisarmAll→warmController takes the same mutex — keep it above
	// the connectMu window too).
	s.laDisarmAll(tctx, mac6, "lease teardown")
	db.connectMu.Lock()
	defer db.connectMu.Unlock()
	err := db.sup.LeaseTeardown(tctx, mac6, holder, sessions)
	if err == nil {
		s.noteBoardContact(mac6) // the teardown sweeps' replies are protocol crossings (last_seen)
	}
	return err
}

// ---------------------------------------------------------------------------
// daemon lifecycle helpers: startup audit + refresh loop
// ---------------------------------------------------------------------------

// startupAudit runs the initial discovery sweep and the
// orphan audit: every TCP-dialable board is connected, script.list +
// diag.pins + wifi.status'd against an empty baseline, and REPORTED —
// never killed (single-operator discipline — the operator decides). USB is never dialed
// here: the startup audit is read-only bookkeeping and keeps off the
// CDC lane entirely (no USB traffic — and no reset-fallback surprises
// for an unresponsive board — as a startup side effect).
func (s *Server) startupAudit(ctx context.Context) {
	defer s.wg.Done()
	if s.opts.DisableDiscovery {
		// The hermetic switch: no sweep, no USB scan, no mDNS browse.
		// The registry holds only what pins seed (boards.conf pins
		// materialized at construction; the runtime boards_pin RPC
		// still works) — and the audit's dial loop below finds nothing
		// to dial: a pin entry carries no mdns source, so the
		// mdns-only gate below skips it.
		s.logf("server: discovery disabled — no USB scan, no mDNS browse; registry holds pins/boards.conf entries only")
	} else if err := s.reg.Refresh(ctx); err != nil {
		s.logf("server: initial discovery sweep failed: %v", err)
	} else {
		s.logf("server: initial discovery sweep: %d board(s)", len(s.reg.Snapshot()))
	}
	for _, b := range s.reg.Snapshot() {
		if !hasSource(b, discover.SourceMDNS) || b.Host == "" {
			continue // no TCP face to audit without rebooting
		}
		// the seat window's background guard: a windowed board belongs
		// to an external tool — its audit leg is skipped whole (no
		// Resync, no tap, no dial), the persisted-window case honored
		// from the first millisecond the daemon starts.
		if w, blocked := s.seatWindowBlocked(b.MAC6); blocked {
			s.logf("server: startup audit board %s: seat window active (scope %s, expires_at %s) — audit leg skipped, zero contact",
				b.MAC6, w.Scope, w.ExpiresAt.UTC().Format(time.RFC3339))
			continue
		}
		select {
		case <-s.closed:
			return
		case <-ctx.Done():
			return
		default:
		}
		actx, cancel := context.WithTimeout(ctx, s.opts.AuditTimeout)
		db := s.supervisor(b)
		db.connectMu.Lock()
		rep, err := db.sup.Resync(actx)
		db.connectMu.Unlock()
		cancel()
		if err != nil {
			s.logf("server: startup audit board %s: %v", b.MAC6, err)
			continue
		}
		s.logf("server: startup audit board %s: cold=%v scripts=%v pins=%d wifi_state=%v (orphans listed, not killed)",
			b.MAC6, rep.ColdStart, rep.Scripts, len(rep.Pins), rep.Wifi["state"])
		if ctl := db.sup.Client(); ctl != nil {
			s.tap(b.MAC6, db, ctl)
		}
	}
	// With the audit's sightings landed, the zero-ritual
	// sweep considers the CDC-sighted boards (cred-less + armed vault
	// → provisioned; known-credful → zero contact).
	s.provisionSweep(ctx)
}

// refreshLoop keeps the registry fresh.
func (s *Server) refreshLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(s.opts.RefreshInterval)
	defer t.Stop()
	for {
		select {
		case <-s.closed:
			return
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.reg.Refresh(ctx); err != nil {
				s.logf("server: discovery refresh failed: %v", err)
			}
			// Each fresh sighting re-considers the CDC-sighted
			// boards (a just-wiped board re-arms; a leased one is skipped).
			s.provisionSweep(ctx)
		}
	}
}

// keepaliveLoop services warm board controllers on a path independent
// of client ops. The earlier board run's blind spot: with the agent idle
// (a ~46s wifi scan window), NOTHING crossed the board — last_seen
// measured agent activity, went 113s stale, and on USB CDC (where the
// board's own keepalive probes cannot fail a detached link) a silently
// dead controller sat warm indefinitely. Each tick, every board whose
// warm controller has seen no crossing within the interval gets ONE
// bounded ping (an immediate query: 2s table + margin):
//
//   - answered (result or OpError — an error reply still proves the
//     board alive): a protocol crossing, last_seen advances;
//   - timeout / ctx bound expired: NOT a verdict (a reply timeout is
//     not a link-death verdict — the board is
//     merely wedged behind a long op, a scan included); the link is
//     left alone and the next tick retries;
//   - ErrDead: the corpse is closed (under connectMu, only when the
//     pinged controller is still the supervisor's — a racing redial
//     already healed it) so the next op redials per the route rule — no
//     release→re-lease ritual.
//
// The loop never dials: cold boards stay cold (route choice belongs
// to the lease/drift/redial seams), and busy boards cost nothing
// beyond the skipped tick.
func (s *Server) keepaliveLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(s.opts.KeepaliveInterval)
	defer t.Stop()
	for {
		select {
		case <-s.closed:
			return
		case <-ctx.Done():
			return
		case <-t.C:
			s.keepaliveSweep(ctx)
		}
	}
}

// keepaliveSweep is one keepalive pass (see keepaliveLoop): snapshot
// the idle warm controllers under s.mu, then ping each OUTSIDE every
// server lock (a wedged board must never hold the registry or the
// per-board seams hostage).
func (s *Server) keepaliveSweep(ctx context.Context) {
	type target struct {
		mac6 string
		db   *daemonBoard
		ctl  board.Controller
	}
	now := time.Now()
	var targets []target
	s.mu.Lock()
	for mac6, db := range s.sups {
		if now.Sub(db.lastSeen) < s.opts.KeepaliveInterval {
			continue // crossed within the window — nothing to service
		}
		if ctl := db.sup.Client(); ctl != nil {
			targets = append(targets, target{mac6: mac6, db: db, ctl: ctl})
		}
	}
	s.mu.Unlock()
	for _, tg := range targets {
		if err := ctx.Err(); err != nil {
			return
		}
		// the seat window's background guard: even a warm controller
		// re-established behind the gate (the audit-race shape) is never
		// pinged — the windowed board costs nothing, sees nothing.
		if _, blocked := s.seatWindowBlocked(tg.mac6); blocked {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, pingBound)
		_, err := tg.ctl.Op(pctx, "ping", nil)
		cancel()
		var oe *replclient.OpError
		switch {
		case err == nil || errors.As(err, &oe):
			// answered (an error reply is still the board talking)
			s.noteBoardContact(tg.mac6)
		case errors.Is(err, replclient.ErrDead):
			s.logf("server: board %s: warm controller died under the keepalive ping — closing the corpse (the next op redials per the route rule)", tg.mac6)
			tg.db.connectMu.Lock()
			if cur := tg.db.sup.Client(); cur == tg.ctl {
				tg.db.sup.Close()
			}
			tg.db.connectMu.Unlock()
		default:
			// timeout / ctx bound: not a verdict (a reply timeout is not a
			// link-death verdict) — skip the tick
		}
	}
}

// pingBound is the keepalive ping's wait: the table's 2s hello/
// ping ceiling plus transit margin. A board that cannot answer inside
// it is busy, not dead — the sweep's classification does the rest.
const pingBound = 2500 * time.Millisecond

// hasSource reports whether a board's live sources include src.
func hasSource(b discover.Board, src string) bool {
	for _, x := range b.Sources {
		if x == src {
			return true
		}
	}
	return false
}
