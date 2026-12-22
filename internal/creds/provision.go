package creds

// provision.go — the zero-ritual provisioner (plug in and it completes). When the
// daemon sights a CDC-attached board whose credentials are absent (or
// unknown), and the host vault is armed, the daemon completes the
// board's setup with NO ritual: gentle no-reset CDC open (the open
// keeps the board's live session — only an unresponsive board trips
// the supervisor's one-shot reset fallback, whose reboot the lane
// discloses rather than hides) → hello → wifi.status → for a
// cred-less board:
// wifi.setup (the vault's WiFi pair) → sec.psk_write (the daemon's own
// PSK) → wait for association → board.provisioned event + one log line
// with zero secret fields.
//
// The USB-sighting reconcile: whenever a board that already carries
// its WiFi credentials appears on USB, the daemon ensures THIS host's
// own per-board key sits in one of the board's PSK slots — exactly
// once per sighting (a per-board memo; the contact discipline), over
// an observer lane that never disturbs a live session: the warm CDC
// controller is reused as-is (never re-hello'd — an observer hello
// would demote a controller connection), otherwise an independent
// temporary CDC connection (never the supervisor's connectUSB route)
// hellos observer once and closes at the crossing's end. A board
// whose firmware predates multi-slot PSK shows no slot fingerprint to
// compare — the reconcile writes nothing there and says so.
//
// THE GUARD (frozen, as amended by the USB no-reset default and the
// USB-authority reconcile):
// boards the daemon KNOWS carry WiFi credentials receive ZERO
// PROVISIONING contact — no cred-less crossing, no wifi.setup, ever:
// the guard's reason is the contact discipline (a provisioned board's
// session is not the daemon's to disturb), never only the
// reboot price an open used to cost. The reconcile above is the one
// licensed exception: read-only status first, one PSK write only when
// this host's key is missing, WiFi credentials never touched.
// Knowledge without
// touching = a hello sighting whose net section shows an SSID, or a
// live mDNS source (a board answering mDNS is ON the WiFi right now).
// The dial-counter tests pin both to zero dials.
//
// The reboot-loop guard: one failed attempt per (board, vault
// fingerprint) per daemon lifetime — a vault change (the owner fixed
// the credentials) re-arms the attempt, an unchanged vault never
// re-attempts on every sweep (a retry would only repeat the same
// failure, and a still-unresponsive board would meet the one-shot
// reset fallback's reboot again). The reconcile carries the same
// ledger keyed on the board's OWN key: a failed reconcile never
// retries against the same key, a key change re-arms it.
//
// Host-side no-log discipline (inherited from the fw's xscreds tool): the provisioner logs
// op NAMES and outcomes only — never args, never replies. wifi.setup
// carries the WiFi PSK, sec.psk_write the device PSK, and the
// reconcile's replies carry psk_id fingerprints; none of them may
// reach a log line (the provisioner tests assert the whole log buffer
// against the dummy material).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sync"
	"time"

	"xuansi/internal/replclient"
)

// State is the board face's provision_state: state and
// coaching only, zero secret fields, zero new tools.
type State string

const (
	// StateOK: the board carries WiFi credentials (sighting shows an
	// SSID, or the board is WiFi-live right now).
	StateOK State = "ok"
	// StateCredless: the sighting shows NO credentials and the vault
	// could provision — the transient between sighting and provisioning
	// (or an honest provisioning failure).
	StateCredless State = "credless"
	// StateVaultEmpty: the board is cred-less AND the vault is empty —
	// the daemon wanted to provision but couldn't; the coach line
	// points the user at the host-side CLI.
	StateVaultEmpty State = "vault-empty"
	// StateVaultError: the board is cred-less and the vault read BROKEN
	// (a malformed or unreadable creds.json — Load's only error since
	// the pairwise vault: the per-board keys under psk/ never fail the
	// vault read, a corrupt one is named in the log at its first USE) —
	// the daemon can neither provision nor honestly call the vault
	// empty (review triage: Load errors were conflated
	// into vault-empty, whose coach sends the owner to `creds set` — a
	// NO-OP for real corruption; the WiFi pair's lifecycle is the
	// owner's CLI's). The remedy is file-level and the daemon log's
	// vault-unreadable line names the file: a malformed creds.json is
	// rewritten by `xuansi creds set` (or import); a corrupt per-board
	// key file under psk/ is named in the log — delete it to re-arm
	// generation.
	StateVaultError State = "vault-error"
)

// Sight is everything the daemon knows about one board WITHOUT
// touching it — the guard's whole evidence. Sighted/SSID come from the
// registry's last hello sighting (hello's net section, wifi.status's
// same-source snapshot); WifiLive from a live mDNS discovery source.
// Sec is the hello sighting's channel-security word ("noise1" |
// "none" | "" never sighted) — a CURRENT "none" sighting invalidates a
// reconcile memo completed under a different word (memoHolds is
// edge-triggered: the word cannot refresh on the warm lane, whose
// hello is forbidden, so a stale "none" after our own write must not
// re-cross every sweep). Leased says a lease holder owns the board's
// session right now: the cred-less SETUP path skips leased boards; the
// non-disturbing reconcile does not.
type Sight struct {
	Sighted  bool
	SSID     string
	WifiLive bool
	Sec      string
	Leased   bool
}

// StateOf derives the board face's provision_state. A never-sighted
// board answers "" (honest absence — the key stays out of the view;
// the daemon cannot know without a crossing it has no license to make).
// The vault only weighs once the sighting is cred-less, and a BROKEN
// vault read is vault-error there — never vault-empty (the coach would
// name the wrong remedy).
func StateOf(s Sight, vh VaultHealth) State {
	if s.WifiLive {
		return StateOK
	}
	if !s.Sighted {
		return ""
	}
	if s.SSID != "" {
		return StateOK
	}
	if vh.Err != nil {
		return StateVaultError
	}
	if vh.WiFi {
		return StateCredless
	}
	return StateVaultEmpty
}

// VaultHealth is the vault input to the state derivation: the WiFi
// pair's presence on a healthy read, or the error a broken read
// returned. The error distinguishes vault-error from vault-empty; it
// never crosses to the agent face (the state string is the whole
// verdict).
type VaultHealth struct {
	WiFi bool
	Err  error
}

// Outcome labels one Consider run (logs and tests; not a wire shape).
type Outcome string

const (
	OutcomeSkip        Outcome = "skip"        // nothing to do (known-ok, unknown+empty vault, kill-switch) — zero contact
	OutcomeBlocked     Outcome = "blocked"     // cred-less + vault empty — zero contact, coach log
	OutcomeCredful     Outcome = "credful"     // the crossing found credentials after all — zero provisioning ops
	OutcomeProvisioned Outcome = "provisioned" // wifi + PSK landed, board associated, event fired
	OutcomeFailed      Outcome = "failed"      // dial/hello/op/association failure — honest log, no event
	// The USB-sighting reconcile's verdicts:
	OutcomePSKPresent Outcome = "psk-present" // own key already in a slot — zero write
	OutcomePSKStored  Outcome = "psk-stored"  // sec.psk_write landed on the board
	OutcomePSKBlind   Outcome = "psk-blind"   // firmware predates multi-slot PSK — no write
)

// Board is the provisioner's per-board lane seam (the ota
// pusher's shape). Production is the daemon's board.Controller over the CDC
// route; tests script a mock with a dial counter.
type Board interface {
	Op(ctx context.Context, op string, args map[string]any) (map[string]any, error)
	Hello(observer bool, clientName string) (*replclient.HelloInfo, error)
}

// Releaser is implemented by lanes that own their connection (the
// reconcile path's temporary CDC lane): the provisioner hellos such a
// lane exactly once (observer) and calls Release exactly once when the
// crossing ends. A lane that does NOT implement Releaser (the reused
// warm CDC controller) is never hello'd — an observer hello on a
// controller connection would release the controller slot and demote
// it, exactly the session disturbance the reconcile must not cause.
type Releaser interface{ Release() }

// ObserverLane is a reconcile lane with the hello rule already
// applied (EnterObserverLane): Op carries the crossing's ops, Done
// releases the lane's owned connection — idempotent, and a no-op for
// the reused warm controller (its connection is the supervisor's,
// never the crossing's to release).
type ObserverLane interface {
	Op(ctx context.Context, op string, args map[string]any) (map[string]any, error)
	Done()
}

// EnterObserverLane is the ONE home of the observer lane's hello
// rule (it lived inline in the reconcile crossing before the
// psk-clear handler needed it too): a lane that owns its
// connection (it implements Releaser — the temporary CDC lane) is
// hello'd exactly once, as observer — a fresh connection needs the
// hello before any op, and an observer hello never disturbs a
// controller slot — and is released exactly once on every path,
// INCLUDING the hello's own failure (release first, then return the
// error). A reused warm CDC controller is never hello'd (the
// connection is already identified, and an observer hello would
// release the controller slot and demote the holder's session) and
// never released. Hello takes no context — the crossing's own ctx
// surfaces at the first op.
func EnterObserverLane(lane Board) (ObserverLane, error) {
	rel, ok := lane.(Releaser)
	if !ok {
		return passthroughLane{lane: lane}, nil
	}
	if _, herr := lane.Hello(true, "xuansi-provision"); herr != nil {
		rel.Release()
		return nil, herr
	}
	return &ownedLane{lane: lane, rel: rel}, nil
}

// passthroughLane is the reused warm-controller shape: no hello, no
// release — Done is a no-op by construction.
type passthroughLane struct {
	lane Board
}

func (l passthroughLane) Op(ctx context.Context, op string, args map[string]any) (map[string]any, error) {
	return l.lane.Op(ctx, op, args)
}

func (l passthroughLane) Done() {}

// ownedLane is a lane that owns its connection: Done releases it
// exactly once, idempotently — a caller may Done early (the
// psk-clear handler releases its clear lane before the reconcile
// lane dials) and the crossing's deferred Done then no-ops.
type ownedLane struct {
	lane Board
	rel  Releaser
	once sync.Once
}

func (l *ownedLane) Op(ctx context.Context, op string, args map[string]any) (map[string]any, error) {
	return l.lane.Op(ctx, op, args)
}

func (l *ownedLane) Done() { l.once.Do(l.rel.Release) }

// Source answers a board's USB lanes. USB is the cred-less path's
// lane (the gentle no-reset CDC open the supervisor adopts —
// unchanged); USBObserver is the reconcile path's lane: the warm CDC
// controller when there is one (no hello, no release — the connection
// is the supervisor's), else an independent temporary CDC connection
// (never adopted, released at the crossing's end — see Releaser).
type Source interface {
	USB(ctx context.Context, mac6 string) (Board, error)
	USBObserver(ctx context.Context, mac6 string) (Board, error)
}

// Deps are the daemon seams Consider runs on.
type Deps struct {
	Source Source
	// Vault reads the live vault (empty = blocked).
	Vault func() (Vault, error)
	// BoardPSK answers the per-board device PSK (hex) for one board —
	// the first-need generation seam (EnsureBoardPSK at the vault's
	// dir); called ONLY on the provisioning path, after the cred-less
	// verdict — a stop at credful generates nothing. The reconcile
	// path also reads it: this host's own key for the board.
	BoardPSK func(mac6 string) (string, error)
	// PSKVerdict carries the reconcile's key verdict back to the
	// daemon (mac6, ok): a successful reconcile (present or stored)
	// records the board's psk column "ok" without waiting for a TCP
	// dial. ok=false is reserved for future use — a failed reconcile
	// is not a key verdict (the dial memory keeps its last completed
	// one).
	PSKVerdict func(mac6 string, ok bool)
	// Logf is the daemon log seam (nil = silent). Op names and outcomes
	// only — never args (the no-log discipline, file comment).
	Logf func(format string, args ...any)
	// Emit fires the board.provisioned event (source "board", the
	// board.reboot family; zero secret fields — ssid is not classified
	// secret, ip is the association's address).
	Emit func(mac6, ssid, ip string)
	// AssocWait bounds the post-setup association wait (0 = 30s).
	// Poll paces it (0 = 500ms).
	AssocWait time.Duration
	Poll      time.Duration
	// Disabled is the kill-switch (Opts.DisableProvision; default ON =
	// provisioning enabled, per the frozen rule).
	Disabled bool
}

// Provisioner serializes the per-board provisioning attempts and holds
// the reboot-loop ledger.
type Provisioner struct {
	deps Deps

	mu sync.Mutex
	// busy: one in-flight attempt per board (the sweep may re-fire
	// while an association wait runs).
	busy map[string]bool
	// lastFail fingerprints the vault each FAILED attempt ran against
	// (sha256 of the material); the same fingerprint never retries.
	// Cleared by success — a later wipe (sighting flips credless)
	// re-arms provisioning honestly.
	lastFail map[string]string
	// reconciled memoizes the last COMPLETED reconcile per board as a
	// reconcileMemo: the own psk_id the crossing verified or wrote,
	// plus the sighting's Sec word it completed under (the
	// edge-triggered "none" invalidation's other half — memoHolds).
	// The same USB sighting never crosses twice. Dropped by ObserveUSB
	// (the board left USB), a Sec=="none" sighting arriving over a memo
	// completed under a different word, a key change (the id
	// comparison fails), and ForgetPSK. Daemon restart loses it by
	// construction.
	reconciled map[string]reconcileMemo
	// reconFail fingerprints the board's own key each FAILED reconcile
	// ran against — the reboot-loop guard's rule keyed on the board
	// key: the same key never retries this daemon lifetime; a key
	// change re-arms. Cleared by a completed reconcile.
	reconFail map[string]string
	// mismatchArmed records, per board, the own psk_id the ONE spent
	// mismatch re-arm ran under (mac6 → ownID): a second mismatch
	// under the same key drops nothing — the failed-dial retry loop
	// must not become a crossing loop. A crossing that lands
	// OutcomePSKStored clears it (a real write is a new epoch), a key
	// change resets it by construction (the stored id no longer names
	// the new key). A window exit, a USB vanish, and any crossing that
	// fails or answers present/blind never clear it.
	mismatchArmed map[string]string
}

// NewProvisioner builds one with defaults filled.
func NewProvisioner(d Deps) *Provisioner {
	if d.AssocWait <= 0 {
		d.AssocWait = 30 * time.Second
	}
	if d.Poll <= 0 {
		d.Poll = 500 * time.Millisecond
	}
	return &Provisioner{deps: d, busy: map[string]bool{}, lastFail: map[string]string{},
		reconciled: map[string]reconcileMemo{}, reconFail: map[string]string{},
		mismatchArmed: map[string]string{}}
}

func (p *Provisioner) logf(format string, args ...any) {
	if p.deps.Logf != nil {
		p.deps.Logf(format, args...)
	}
}

// Consider runs the zero-ritual flow for one sighted board. It never
// panics the sweep loop: every failure is one log line + one Outcome.
func (p *Provisioner) Consider(ctx context.Context, mac6 string, s Sight) Outcome {
	if p.deps.Disabled {
		return OutcomeSkip
	}
	// GUARD HARD — knowledge without contact: WiFi-live or a
	// cred-showing sighting means provisioned; a provisioning crossing
	// (any CDC open, reboot or not) is forbidden. Zero dials, proven
	// by the counters. The USB-authority reconcile is the one licensed
	// exception — it runs here, once per USB sighting, over a lane
	// that touches nothing but the board's PSK state.
	if s.WifiLive || (s.Sighted && s.SSID != "") {
		return p.reconcileSighting(ctx, mac6, s)
	}
	// A leased board is the holder's: the SETUP flow (wifi.setup and
	// everything after it) is session-shaping contact, never the
	// daemon's under a lease. The reconcile above is deliberately
	// exempt — it disturbs nothing.
	if s.Leased {
		return OutcomeSkip
	}
	if !p.lock(mac6) {
		return OutcomeSkip // an attempt is already in flight
	}
	defer p.unlock(mac6)

	v, err := p.deps.Vault()
	if err != nil {
		p.logf("creds: provisioner board %s: vault unreadable (%v) — no contact", mac6, err)
		return OutcomeFailed
	}
	if !v.WiFiPresent() {
		if s.Sighted {
			// the daemon wanted to provision but couldn't: cred-less
			// board, empty vault. The coach line (no secrets, ever).
			p.logf("creds: board %s has no wifi credentials and the host vault is empty — zero-ritual blocked (provision_state=vault-empty); run `xuansi creds set` (or `xuansi creds import <file>`) on this host; credentials never cross the agent channel", mac6)
			return OutcomeBlocked
		}
		return OutcomeSkip // unknown board, nothing to give — no pointless contact
	}
	if fp := vaultFP(v); fp == p.failedAgainst(mac6) {
		// the reboot-loop guard: this exact vault already failed for
		// this board — a retry would only repeat the same failure (and
		// a still-unresponsive board would meet the one-shot reset
		// fallback's reboot again). A vault change re-arms (checked
		// below via failedAgainst).
		p.logf("creds: board %s: a previous attempt against this exact vault failed — not retrying (fix the vault or the AP, then it re-arms)", mac6)
		return OutcomeSkip
	}

	// The gentle CDC open: no-reset, it preserves whatever live session
	// the board holds — the crossing is licensed ONLY by this setup
	// state (the frozen setup-state rule); an unresponsive board trips
	// the supervisor's one-shot reset fallback, whose reboot the lane
	// discloses rather than hides.
	lane, err := p.deps.Source.USB(ctx, mac6)
	if err != nil {
		p.logf("creds: provisioner board %s: usb lane failed (%v)", mac6, err)
		p.markFailed(mac6, v)
		return OutcomeFailed
	}
	if _, err := lane.Hello(false, "xuansi-provision"); err != nil {
		p.logf("creds: provisioner board %s: hello failed (%v)", mac6, err)
		p.markFailed(mac6, v)
		return OutcomeFailed
	}
	st, err := lane.Op(ctx, "wifi.status", nil)
	if err != nil {
		p.logf("creds: provisioner board %s: wifi.status failed (%v)", mac6, err)
		p.markFailed(mac6, v)
		return OutcomeFailed
	}
	if ssid, _ := st["ssid"].(string); ssid != "" {
		// credentials landed meanwhile (a stale sighting licensed this
		// crossing): stop — ZERO provisioning ops on a credful board.
		p.logf("creds: board %s already carries wifi credentials — zero-touch (no provisioning ops sent)", mac6)
		p.clearFailed(mac6)
		return OutcomeCredful
	}

	// cred-less + armed vault: provision. The board's own PSK generates
	// at its first NEED — here, after the cred-less verdict, never
	// before.
	psk, err := p.deps.BoardPSK(mac6)
	if err != nil {
		p.logf("creds: provisioner board %s: psk generation failed (%v)", mac6, err)
		p.markFailed(mac6, v)
		return OutcomeFailed
	}
	// The id the write's psk_id reply must name when it carries one
	// (never logged — a fingerprint, but the no-log discipline keeps
	// even fingerprints out of log lines).
	ownID, err := pskIDOf(psk)
	if err != nil {
		p.logf("creds: provisioner board %s: psk unreadable (%v)", mac6, err)
		p.markFailed(mac6, v)
		return OutcomeFailed
	}
	if _, err := lane.Op(ctx, "wifi.setup", map[string]any{"ssid": v.WiFiSSID, "pass": v.WiFiPSK}); err != nil {
		p.logf("creds: provisioner board %s: wifi.setup refused (%v) — check the vault's ssid/psk", mac6, err)
		p.markFailed(mac6, v)
		return OutcomeFailed
	}
	// The write is UNCONDITIONAL (the frozen behavior — a cred-less
	// board has no key worth protecting); multi-slot firmware answers
	// with the write's psk_id, and when it does the id must name this
	// host's own key back (the pre-multi-slot {stored, bytes} shape
	// carries no id and stays accepted). Status words only in the log.
	wr, err := lane.Op(ctx, "sec.psk_write", map[string]any{"psk_hex": psk})
	if err != nil {
		p.logf("creds: provisioner board %s: sec.psk_write refused (%v)", mac6, err)
		p.markFailed(mac6, v)
		return OutcomeFailed
	}
	if id, ok := wr["psk_id"].(string); ok && id != ownID {
		p.logf("creds: provisioner board %s: sec.psk_write stored a different key fingerprint than this host's own — provisioning failed", mac6)
		p.markFailed(mac6, v)
		return OutcomeFailed
	}
	ip := p.waitAssociated(ctx, lane)
	if ip == "" {
		p.logf("creds: board %s: credentials stored but no association within %s — honest failure, no board.provisioned event (the board's own retries may still land; the next sighting tells)", mac6, p.deps.AssocWait)
		p.markFailed(mac6, v)
		return OutcomeFailed
	}
	// A fresh hello refreshes the sighting (net now shows the ssid) so
	// provision_state flips to ok without waiting for the next tap.
	p.logf("creds: board %s provisioned over CDC (wifi up, ssid on file, psk stored 32B — value never logged) — board.provisioned", mac6)
	if p.deps.Emit != nil {
		p.deps.Emit(mac6, v.WiFiSSID, ip)
	}
	if _, err := lane.Hello(false, "xuansi-provision"); err != nil {
		p.logf("creds: provisioner board %s: post-association refresh hello failed (%v) — the sighting stays credless until the next crossing", mac6, err)
	}
	p.clearFailed(mac6)
	return OutcomeProvisioned
}

// waitAssociated polls wifi.status for state "up" (bounded, ctx-aware)
// and answers the association's ip ("" = never landed).
func (p *Provisioner) waitAssociated(ctx context.Context, lane Board) string {
	deadline := time.Now().Add(p.deps.AssocWait)
	for {
		st, err := lane.Op(ctx, "wifi.status", nil)
		if err == nil {
			if state, _ := st["state"].(string); state == "up" {
				ip, _ := st["ip"].(string)
				return ip
			}
		}
		if time.Now().After(deadline) {
			return ""
		}
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(p.deps.Poll):
		}
	}
}

func (p *Provisioner) lock(mac6 string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.busy[mac6] {
		return false
	}
	p.busy[mac6] = true
	return true
}

func (p *Provisioner) unlock(mac6 string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.busy, mac6)
}

func (p *Provisioner) failedAgainst(mac6 string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastFail[mac6]
}

func (p *Provisioner) markFailed(mac6 string, v Vault) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastFail[mac6] = vaultFP(v)
}

func (p *Provisioner) clearFailed(mac6 string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.lastFail, mac6)
}

// vaultFP fingerprints the vault the attempt ran against — the WiFi
// pair digested to an opaque id that never leaves this struct
// (comparison-only; not exposed, not logged). The per-board keys are
// not part of it: they answer from their own files, so the WiFi pair
// is what "the same vault" means here.
func vaultFP(v Vault) string {
	h := sha256.Sum256([]byte(v.WiFiSSID + "\x00" + v.WiFiPSK))
	return hex.EncodeToString(h[:])
}

// ---------------------------------------------------------------------------
// the USB-sighting reconcile
// ---------------------------------------------------------------------------

// ownKey resolves this host's own key for one board (the master hex
// from the vault's per-board file) and its psk_id — 8 lowercase hex
// characters, the slot-comparison fingerprint (a slice of a hash of
// the derived subkey; not key material, but kept out of log lines all
// the same).
func (p *Provisioner) ownKey(mac6 string) (string, string, error) {
	master, err := p.deps.BoardPSK(mac6)
	if err != nil {
		return "", "", err
	}
	id, err := pskIDOf(master)
	if err != nil {
		return "", "", err
	}
	return master, id, nil
}

// pskIDOf renders one master hex's psk_id: the derived channel
// subkey's SHA-256, first 4 bytes, lowercase hex. Errors are status
// words only — never the key.
func pskIDOf(masterHex string) (string, error) {
	raw, err := hex.DecodeString(masterHex)
	if err != nil {
		return "", fmt.Errorf("psk hex decode: %w", err)
	}
	sub, err := replclient.DerivePSK(raw)
	if err != nil {
		return "", err
	}
	id := replclient.PSKID(sub)
	return hex.EncodeToString(id[:]), nil
}

// boardKeyFP fingerprints the board's own key a reconcile ran against
// — vaultFP's rule, keyed on the board key instead of the WiFi pair:
// comparison-only, never exposed, never logged.
func boardKeyFP(keyHex string) string {
	h := sha256.Sum256([]byte(keyHex))
	return hex.EncodeToString(h[:])
}

// slotIDs extracts the psk_id strings of a sec.psk_status slots array
// (the reply's [{slot, psk_id}…] list). Non-map entries and missing
// ids are skipped — the comparison only needs the ids the board
// actually named.
func slotIDs(slots any) []string {
	arr, ok := slots.([]any)
	if !ok {
		return nil
	}
	var ids []string
	for _, e := range arr {
		if m, ok := e.(map[string]any); ok {
			if id, ok := m["psk_id"].(string); ok {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// slotOf reads the sec.psk_write reply's slot number across the
// numeric shapes the wire and the test fakes produce
// (int/int64/uint32/uint64/float64 — boardLogNext's rule), integral
// and non-negative; anything else answers -1. 0 is a valid slot, so
// -1 is the only "none" — a write reply with no usable slot number
// (off-contract) yields no guess.
func slotOf(v any) int {
	var f float64
	switch n := v.(type) {
	case int:
		f = float64(n)
	case int64:
		f = float64(n)
	case uint32:
		f = float64(n)
	case uint64:
		f = float64(n)
	case float64:
		f = n
	default:
		return -1
	}
	if f < 0 || f != math.Trunc(f) || f > math.MaxInt32 {
		return -1
	}
	return int(f)
}

// reconcileMemo is the reconcile memo's entry: the own psk_id the
// crossing verified or wrote, plus the sighting's Sec word under which
// the crossing completed. The Sec half makes the "none" invalidation
// edge-triggered — see memoHolds.
type reconcileMemo struct {
	ownID string
	sec   string
}

// memoHolds answers whether the memo blocks a crossing for this own
// id under this sighting — dropping the memo first when the sighting
// invalidates it. The "none" invalidation is EDGE-TRIGGERED: only a
// CURRENT Sec=="none" sighting against a memo completed under a
// different Sec word re-crosses (the board's own hello says its slots
// were cleared since that memo landed). A memo completed under "none"
// itself HOLDS: the warm lane's sighting can never refresh (its hello
// is forbidden — an observer hello would demote the controller), so a
// stale "none" word after our own write would otherwise re-cross
// every sweep — exactly the repeat contact the memo exists to prevent.
// No other Sec change re-crosses (""→"noise1" among them): only the
// key, the sighting's USB presence, and ForgetPSK do.
func (p *Provisioner) memoHolds(mac6, ownID, sec string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, ok := p.reconciled[mac6]
	if !ok {
		return false
	}
	if sec == "none" && m.sec != "none" {
		delete(p.reconciled, mac6)
		return false
	}
	return m.ownID == ownID
}

func (p *Provisioner) setMemo(mac6, ownID, sec string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reconciled[mac6] = reconcileMemo{ownID: ownID, sec: sec}
}

func (p *Provisioner) forgetMemo(mac6 string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.reconciled, mac6)
}

func (p *Provisioner) reconFailedAgainst(mac6, keyHex string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reconFail[mac6] == boardKeyFP(keyHex)
}

func (p *Provisioner) markReconFailed(mac6, keyHex string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reconFail[mac6] = boardKeyFP(keyHex)
}

func (p *Provisioner) clearReconFailed(mac6 string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.reconFail, mac6)
}

// ObserveUSB records the sweep's CURRENT USB-sighted set. A board that
// vanished from it (unplugged, or re-enumerated by a firmware upgrade)
// drops BOTH its reconcile memo AND its failure-ledger entry: the
// vanish-and-reappear path re-arms the crossing whole. The ledger half
// matters for the absence family specifically — a lane-open failure
// (the board unplugged mid-crossing, or an external tool holding the
// tty without a seat window) must not block the replugged board for
// the daemon's lifetime; the ledger's no-re-dial-while-held protection
// only needs to span the sighting the failure was seen in, and the
// user's remedy for a held tty is exactly unplug-and-replug. Boards
// that stay in the set keep both entries; boards never seen are
// untouched. Called once per sweep, with every USB-sighted board.
func (p *Provisioner) ObserveUSB(mac6s ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	seen := make(map[string]bool, len(mac6s))
	for _, m := range mac6s {
		seen[m] = true
	}
	for m := range p.reconciled {
		if !seen[m] {
			delete(p.reconciled, m)
		}
	}
	for m := range p.reconFail {
		if !seen[m] {
			delete(p.reconFail, m)
		}
	}
}

// ForgetPSK drops the board's reconcile memo — the psk-clear handler's
// follow-up start: the crossing that re-stores the key runs NOW
// (ReconcileNow), not at the next sighting, and the stale memo must
// not mute it.
func (p *Provisioner) ForgetPSK(mac6 string) {
	p.forgetMemo(mac6)
}

// NoteWindowExit: a seat window over this board just ended — an
// external tool held the seat, so the daemon's knowledge of the
// board's PSK slots may be past evidence. The memo and the failure
// ledger drop (an old failure is stale evidence too); the next sweep
// crosses again — the window is closed, so the lane's guard admits
// it. Idempotent, never touches the mismatch guard, never contacts
// the board. The one log line fires only when something was actually
// dropped (a window ending over a board with no bookkeeping is
// silent).
func (p *Provisioner) NoteWindowExit(mac6 string) {
	p.mu.Lock()
	_, hadMemo := p.reconciled[mac6]
	_, hadFail := p.reconFail[mac6]
	delete(p.reconciled, mac6)
	delete(p.reconFail, mac6)
	p.mu.Unlock()
	if hadMemo || hadFail {
		p.logf("creds: board %s: seat window ended — reconcile memo re-armed", mac6)
	}
}

// NoteMismatchDial: a COMPLETED Noise dial's verdict was mismatch —
// the board answered a key check with a key that is not this host's,
// evidence that the memo's "already reconciled" is stale (a USB
// upgrade left another host's key; an external tool cleared ours).
// The memo and the failure ledger drop ONCE per key:
// mismatchArmed[mac6] carries this key's id, and the same key's next
// mismatch touches nothing — the dial retry loop must not become a
// crossing loop. The budget is spent only when something actually
// drops: a mismatch with NO memo and NO ledger to drop (the
// cold-start shape — the first dial's mismatch lands before any sweep
// has memoized a crossing) is a silent no-op that leaves the budget
// unspent, so the first mismatch that HAS stale bookkeeping to drop
// still heals it. A crossing that lands OutcomePSKStored clears the
// guard (a real write is a new epoch); a key change resets it by
// construction. The own key is resolved BEFORE the mutex (the
// codebase's no-file-I/O-under-the-lock rule); an unreadable key
// touches nothing. The one log line fires only when something was
// actually dropped.
func (p *Provisioner) NoteMismatchDial(mac6 string) {
	_, ownID, err := p.ownKey(mac6)
	if err != nil {
		return // no key to arm the guard with — nothing to touch
	}
	p.mu.Lock()
	if p.mismatchArmed[mac6] == ownID {
		p.mu.Unlock()
		return // this key already spent its re-arm
	}
	_, hadMemo := p.reconciled[mac6]
	_, hadFail := p.reconFail[mac6]
	if !hadMemo && !hadFail {
		// Nothing to drop: arming here would spend the once-per-key
		// budget on a no-op and leave a LATER mismatch — one with a
		// memo to drop — un-healable until a key change, a window
		// exit, or a re-sighting. No drop, no quota, no log.
		p.mu.Unlock()
		return
	}
	p.mismatchArmed[mac6] = ownID
	delete(p.reconciled, mac6)
	delete(p.reconFail, mac6)
	p.mu.Unlock()
	p.logf("creds: board %s: noise dial verdict mismatch — reconcile memo re-armed (once per key)", mac6)
}

func (p *Provisioner) clearMismatchArmed(mac6 string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.mismatchArmed, mac6)
}

// reconcileSighting is the sweep's reconcile entry: the memo check (a
// sighting already reconciled against this key crosses nothing —
// memoHolds, with its edge-triggered "none" invalidation) runs first,
// then the crossing under the per-board busy lock. The failure ledger
// sits inside the lock, the memo re-read too (a concurrent winner may
// have completed between the check above and the lock).
func (p *Provisioner) reconcileSighting(ctx context.Context, mac6 string, s Sight) Outcome {
	own, ownID, err := p.ownKey(mac6)
	if err != nil {
		// a vault problem (a corrupt per-board key file is named here —
		// the file-level remedy the coach line carries): never a
		// crossing, and nothing to fingerprint the ledger with.
		p.logf("creds: provisioner board %s: own psk unavailable (%v) — reconcile skipped", mac6, err)
		return OutcomeFailed
	}
	if p.memoHolds(mac6, ownID, s.Sec) {
		return OutcomeSkip // this USB sighting already reconciled against this key
	}
	if !p.lock(mac6) {
		return OutcomeSkip // an attempt is already in flight
	}
	defer p.unlock(mac6)
	out, _ := p.reconcileCrossing(ctx, mac6, own, ownID, s.Sec, false)
	return out
}

// ReconcileNow runs ONE reconcile crossing immediately, bypassing the
// memo — the psk-clear handler's follow-up (ForgetPSK already dropped
// the memo; the crossing re-stores this host's key now instead of at
// the next sighting). The failure ledger is bypassed too: it exists to
// stop the SWEEP from grinding a broken board every 30s, never to veto
// the owner's explicit command. Same lane, same outcomes, same
// bookkeeping as the sweep's reconcile (the memo the crossing lands
// records the explicit run's sighting); the kill-switch stands this
// path down as well (the design's rule: DisableProvision covers both
// routes). The second return is the slot the board stored the own key
// in — meaningful only when the outcome is OutcomePSKStored, -1
// otherwise (0 is a valid slot, so -1 is the only "none").
func (p *Provisioner) ReconcileNow(ctx context.Context, mac6 string, s Sight) (Outcome, int) {
	if p.deps.Disabled {
		return OutcomeSkip, -1
	}
	own, ownID, err := p.ownKey(mac6)
	if err != nil {
		p.logf("creds: provisioner board %s: own psk unavailable (%v) — reconcile skipped", mac6, err)
		return OutcomeFailed, -1
	}
	if !p.lock(mac6) {
		return OutcomeSkip, -1 // an attempt is already in flight
	}
	defer p.unlock(mac6)
	return p.reconcileCrossing(ctx, mac6, own, ownID, s.Sec, true)
}

// reconcileCrossing is the reconcile's crossing half, under the busy
// lock: the observer lane, sec.psk_status, and the write verdicts.
// sec is the sighting's Sec word the crossing runs under — recorded
// into the memo at completion (the edge-triggered "none"
// invalidation's comparison half). bypass skips the memo re-read and
// the failure ledger — ReconcileNow's explicit shape: the owner's
// command crosses regardless (ForgetPSK already dropped the memo; the
// ledger stops the SWEEP from grinding, never a command), while the
// bookkeeping still lands on the outcome. The second return is the
// slot the board stored the own key in — meaningful only when the
// outcome is OutcomePSKStored, -1 otherwise (slotOf). Logs carry op
// names, slot numbers, and outcomes only — never the key, never a
// psk_id value.
func (p *Provisioner) reconcileCrossing(ctx context.Context, mac6, own, ownID, sec string, bypass bool) (Outcome, int) {
	if !bypass {
		// the memo re-read under the busy lock: a concurrent winner may
		// have completed the crossing between reconcileSighting's
		// unlocked check and this lock — the memo it set must hold
		// (same edge-triggered rule, including the "none" forget).
		if p.memoHolds(mac6, ownID, sec) {
			return OutcomeSkip, -1
		}
		if p.reconFailedAgainst(mac6, own) {
			p.logf("creds: board %s: a previous reconcile against this exact key failed — not retrying (a key change re-arms it)", mac6)
			return OutcomeSkip, -1
		}
	}
	lane, err := p.deps.Source.USBObserver(ctx, mac6)
	if err != nil {
		p.logf("creds: provisioner board %s: usb observer lane failed (%v)", mac6, err)
		p.markReconFailed(mac6, own)
		return OutcomeFailed, -1
	}
	// The hello rule's one home (EnterObserverLane): a lane that owns
	// its connection (the temporary CDC lane) is hello'd exactly once
	// as observer and released exactly once at the crossing's end —
	// every exit path, including the hello's own failure (release
	// first, then the error). A lane that does not implement Releaser
	// (the reused warm CDC controller) is never hello'd: its
	// connection is already identified, and an observer hello on a
	// controller connection would release the slot and demote it.
	ol, err := EnterObserverLane(lane)
	if ol != nil {
		defer ol.Done()
	}
	if err != nil {
		p.logf("creds: provisioner board %s: observer hello failed (%v)", mac6, err)
		p.markReconFailed(mac6, own)
		return OutcomeFailed, -1
	}
	st, err := ol.Op(ctx, "sec.psk_status", nil)
	if err != nil {
		p.logf("creds: provisioner board %s: sec.psk_status failed (%v)", mac6, err)
		p.markReconFailed(mac6, own)
		return OutcomeFailed, -1
	}
	slots, has := st["slots"]
	if !has {
		// Multi-slot firmware ALWAYS carries the slots key (empty
		// array at zero slots) — its absence means firmware that
		// predates multi-slot PSK: no fingerprint to compare, and a
		// blind write could stomp another host's only key. Not
		// writing; the memo still lands (the crossing happened — the
		// contact discipline forbids repeating it every sweep), the
		// next USB sighting re-arms it.
		p.logf("creds: board %s: firmware predates multi-slot PSK (no fingerprint to compare) — not writing; upgrade the firmware over USB", mac6)
		p.setMemo(mac6, ownID, sec)
		p.clearReconFailed(mac6)
		return OutcomePSKBlind, -1
	}
	for _, id := range slotIDs(slots) {
		if id == ownID {
			p.logf("creds: board %s: psk already on board — reconciled, no write", mac6)
			p.setMemo(mac6, ownID, sec)
			p.clearReconFailed(mac6)
			p.noteVerdict(mac6, true)
			return OutcomePSKPresent, -1
		}
	}
	// not present: write this host's key. The USB transport is the
	// authority for PSK ops — no controller role needed — and the
	// board assigns the slot (never the daemon).
	wr, err := ol.Op(ctx, "sec.psk_write", map[string]any{"psk_hex": own})
	if err != nil {
		p.logf("creds: provisioner board %s: sec.psk_write refused (%v)", mac6, err)
		p.markReconFailed(mac6, own)
		return OutcomeFailed, -1
	}
	if id, ok := wr["psk_id"].(string); ok && id != ownID {
		// multi-slot firmware answers with the write's fingerprint: a
		// different id means the key now on the board is not this
		// host's — honest failure, no memo. Status words only; the id
		// value never reaches the log.
		p.logf("creds: board %s: sec.psk_write stored a different key fingerprint than this host's own — reconcile failed", mac6)
		p.markReconFailed(mac6, own)
		return OutcomeFailed, -1
	}
	p.logf("creds: board %s: psk stored (slot %v) — reconciled over USB", mac6, wr["slot"])
	p.setMemo(mac6, ownID, sec)
	p.clearReconFailed(mac6)
	p.clearMismatchArmed(mac6) // a real write is a new epoch — a future mismatch is a new event
	p.noteVerdict(mac6, true)
	return OutcomePSKStored, slotOf(wr["slot"])
}

// noteVerdict fires the Deps.PSKVerdict seam when present (nil = the
// boardless test shape).
func (p *Provisioner) noteVerdict(mac6 string, ok bool) {
	if p.deps.PSKVerdict != nil {
		p.deps.PSKVerdict(mac6, ok)
	}
}
