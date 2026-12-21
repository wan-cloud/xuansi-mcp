// Package creds is the daemon's credential vault and the zero-ritual
// provisioner. The vault holds the owner-provided
// WiFi credentials (entered once through the owner CLI — `xuansi creds
// set|import` — never through any agent-visible channel) and the
// DAEMON-OWNED 256-bit device PSKs — one per board (generated with
// crypto/rand on first need, never exposed: not on the MCP face, not
// in replies, not in logs — the redaction rule; the firmware's
// sec.psk_write op is write-only, so even the board never reads it
// back).
//
// Landing spot: paths.StateDir() (Linux ~/.local/state/xuansi/ — the
// frozen rule: NOT DataDir, whose captures FIFO could sweep it),
// directory 0700, files 0600:
//
//	creds.json      {"wifi_ssid": ..., "wifi_psk": ...}   owner-provided once
//	psk/<mac6>.hex  64 hex chars per board                daemon-generated
//
// A legacy host-wide psk.hex (the pre-pairwise vault's single key) is
// no longer read — dialing and provisioning answer each board's own
// psk/<mac6>.hex; the daemon never deletes the legacy file (the owner
// may).
//
// The provisioner (provision.go) consumes both: a CDC-sighted board
// with no WiFi credentials gets the vault's WiFi pair + its own PSK
// pushed automatically — the plug-in-and-it-works flow; boards the
// daemon KNOWS to carry credentials receive zero contact (the CDC open
// is no-reset now, but the discipline stands unchanged: a provisioned
// board is never the daemon's to touch).
package creds

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// pskBytes is the PSK length the frozen firmware face pins
// (sec.psk_write refuses anything but 64 hex chars = 32B).
const pskBytes = 32

// pskHexRe pins a key file's shape: exactly 64 hex chars.
var pskHexRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// mac6Re pins a board id's shape: exactly 6 hex chars, case accepted
// on input. The lowercased value is the only thing that ever reaches a
// path — anything else is refused BEFORE any filesystem touch (the
// path-traversal rule).
var mac6Re = regexp.MustCompile(`^[0-9a-fA-F]{6}$`)

// pskCreateTries bounds EnsureBoardPSK's lost-race retry loop: the
// winner's write is a single short syscall's window, so a handful of
// rounds is generous; exhausting it means the file never held usable
// material and the honest answer is an error, not a spin.
const pskCreateTries = 100

// Vault is the daemon's credential holdings at one landing spot. The
// zero value is an honest empty vault (nothing provided); the strings
// may be SECRET MATERIAL and must never cross a log line, a reply, or
// the agent channel (Mask/StatusText render the non-secret views; the
// per-board keys live only in their files, never in this struct).
type Vault struct {
	WiFiSSID string // owner-provided; SSID is not classified secret (the frozen discipline)
	WiFiPSK  string // owner-provided — SECRET
}

// WiFiPresent reports the owner's WiFi pair is complete. The per-board
// keys are NOT vault state here — they generate on first need, so a
// board's provisionability rests on the WiFi pair alone.
func (v Vault) WiFiPresent() bool { return v.WiFiSSID != "" && v.WiFiPSK != "" }

// vaultJSON is creds.json's on-disk shape.
type vaultJSON struct {
	WiFiSSID string `json:"wifi_ssid"`
	WiFiPSK  string `json:"wifi_psk"`
}

// Load reads the vault at dir — ONLY creds.json: the per-board key
// files under psk/ are EnsureBoardPSK's province (generated on first
// need, so their absence is not vault state), and a legacy host-wide
// psk.hex is unused. A missing creds.json is an honest zero field (an
// absent vault is the pre-setup state, not an error); a present but
// malformed one IS an error — silently re-deriving or ignoring secret
// material would hide corruption the owner must see.
func Load(dir string) (Vault, error) {
	var v Vault
	b, err := os.ReadFile(filepath.Join(dir, "creds.json"))
	switch {
	case err == nil:
		var j vaultJSON
		if jerr := json.Unmarshal(b, &j); jerr != nil {
			return v, fmt.Errorf("creds: %s: malformed creds.json: %w", dir, jerr)
		}
		v.WiFiSSID, v.WiFiPSK = j.WiFiSSID, j.WiFiPSK
	case errors.Is(err, os.ErrNotExist):
		// absent = zero (pre-setup)
	default:
		return v, fmt.Errorf("creds: read %s: %w", filepath.Join(dir, "creds.json"), err)
	}
	return v, nil
}

// SaveWiFi writes the owner's WiFi pair to dir/creds.json (atomic
// tmp+rename, 0600, dir 0700). It never touches the psk/ tree — the
// per-board keys' lifecycle is the daemon's alone (2026-11-16).
func SaveWiFi(dir, ssid, psk string) error {
	if err := ensureDir(dir); err != nil {
		return err
	}
	b, err := json.MarshalIndent(vaultJSON{WiFiSSID: ssid, WiFiPSK: psk}, "", "  ")
	if err != nil {
		return err
	}
	return writeFile0600(filepath.Join(dir, "creds.json"), append(b, '\n'))
}

// EnsureBoardPSK returns the device PSK this host keeps for ONE board
// (64 lowercase hex chars), generating it with crypto/rand on first
// need. File: <dir>/psk/<mac6>.hex (0600; dir 0700). mac6 must be 6
// hex chars (case-insensitive; stored lowercased). A present-but-
// malformed file is an error naming the file — never silently
// regenerated (a regeneration would orphan the board this host already
// paired with; the remedy is deleting the file, which re-arms
// generation).
func EnsureBoardPSK(dir, mac6 string) (string, error) {
	board := strings.ToLower(mac6)
	if !mac6Re.MatchString(board) {
		return "", fmt.Errorf("creds: %q is not a 6-hex-char board id", mac6)
	}
	p := filepath.Join(dir, "psk", board+".hex")
	// A present, well-formed file is the answer — IDEMPOTENT BY
	// OWNERSHIP: the key is never regenerated while the file stands
	// (the board may already be paired with it).
	if s, ok, err := readBoardPSK(p); err != nil {
		return "", err
	} else if ok {
		return s, nil
	}
	raw := make([]byte, pskBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("creds: psk generation: %w", err)
	}
	s := hex.EncodeToString(raw)
	if err := ensureDir(filepath.Join(dir, "psk")); err != nil {
		return "", err
	}
	// Exclusive create: two racing first-needs must not each write a
	// different PSK — the loser's material would orphan its board. A
	// lost race re-reads the winner's file (idempotent by then); while
	// the winner's write is still in flight the file reads empty — a
	// retry, not a verdict (bounded, then an honest error).
	for try := 0; try < pskCreateTries; try++ {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			if _, err := f.Write([]byte(s + "\n")); err != nil {
				f.Close()
				return "", fmt.Errorf("creds: write %s: %w", p, err)
			}
			if err := f.Close(); err != nil {
				return "", fmt.Errorf("creds: close %s: %w", p, err)
			}
			return s, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("creds: create %s: %w", p, err)
		}
		if w, ok, rerr := readBoardPSK(p); rerr != nil {
			return "", rerr
		} else if ok {
			return w, nil // a concurrent first-need won; adopt its material
		}
	}
	return "", fmt.Errorf("creds: %s: the file holds no usable key after %d create attempts (delete it to re-arm generation)", p, pskCreateTries)
}

// readBoardPSK reads one per-board key file. ok answers the trimmed
// lowercase hex; ok=false with a nil error means there is no usable
// material at that path yet — an absent file (first need), or an empty
// one (a racing winner's write still in flight; the caller's bounded
// retry decides). A present-but-malformed NON-empty file is an error
// naming the file — corruption the owner must see, never silently
// regenerated or used.
func readBoardPSK(p string) (s string, ok bool, err error) {
	b, err := os.ReadFile(p)
	switch {
	case err == nil:
		s = strings.ToLower(strings.TrimSpace(string(b)))
		if !pskHexRe.MatchString(s) {
			if s == "" {
				return "", false, nil // empty: no material yet (mid-race window)
			}
			return "", false, fmt.Errorf("creds: %s: not 64 hex chars — refusing to use or regenerate corrupted material (delete the file to re-arm generation)", p)
		}
		return s, true, nil
	case errors.Is(err, os.ErrNotExist):
		return "", false, nil
	default:
		return "", false, fmt.Errorf("creds: read %s: %w", p, err)
	}
}

// BoardPSKs lists the mac6s this host holds a per-board device PSK
// for, sorted. An absent psk/ directory is an empty list, not an error
// (no board key has been needed yet). Presence only — never material;
// only the vault's own file shape (6 lowercase hex chars + .hex, the
// only thing EnsureBoardPSK writes) lists.
func BoardPSKs(dir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(dir, "psk"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("creds: read %s: %w", filepath.Join(dir, "psk"), err)
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".hex") {
			continue
		}
		mac := strings.TrimSuffix(name, ".hex")
		if mac6Re.MatchString(mac) && mac == strings.ToLower(mac) {
			out = append(out, mac)
		}
	}
	sort.Strings(out)
	return out, nil
}

// ensureDir creates dir (and parents) with the vault's 0700 — and
// enforces 0700 on a pre-existing dir too (the vault may share the
// daemon's state dir, whose earlier creation ran under a different
// umask; the enforcement is idempotent).
func ensureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creds: mkdir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("creds: chmod %s: %w", dir, err)
	}
	return nil
}

// writeFile0600 lands contents atomically (tmp + rename) with 0600.
func writeFile0600(path string, contents []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, contents, 0o600); err != nil {
		return fmt.Errorf("creds: write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("creds: rename %s: %w", path, err)
	}
	return nil
}
