package creds

// vault_test.go — the credential vault's boardless face: Load/Save
// round-trip, the landing-spot permissions (0700/0600 — the vault is
// the host's secret holdings), and EnsureBoardPSK's per-board
// idempotent 256-bit generation (ONE key per board under
// psk/<mac6>.hex — the pairwise vault; a key, once generated, is
// owned for the board's whole pairing with this host, and a
// regeneration would orphan the board). ALL material here is dummy.

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

const (
	dummySSID = "bench-ap-dummy"
	dummyPSK  = "dummy-wifi-pass-29-bytes-1234" // 29B dummy, never real
)

func TestVaultSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if err := SaveWiFi(dir, dummySSID, dummyPSK); err != nil {
		t.Fatalf("SaveWiFi: %v", err)
	}
	v, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if v.WiFiSSID != dummySSID || v.WiFiPSK != dummyPSK {
		t.Fatalf("round-trip = %q/%q, want the saved pair", v.WiFiSSID, v.WiFiPSK)
	}
	if !v.WiFiPresent() {
		t.Fatal("WiFiPresent = false after a full save")
	}
}

func TestVaultEmptyDirLoadsZero(t *testing.T) {
	v, err := Load(t.TempDir())
	if err != nil {
		t.Fatalf("Load on an empty dir must be a zero Vault, not an error: %v", err)
	}
	if v.WiFiPresent() {
		t.Fatalf("empty dir loaded non-zero vault: %+v", v)
	}
}

func TestVaultPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not enforce POSIX chmod permission bits")
	}
	dir := t.TempDir()
	if err := SaveWiFi(dir, dummySSID, dummyPSK); err != nil {
		t.Fatalf("SaveWiFi: %v", err)
	}
	di, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := di.Mode().Perm(); perm != 0o700 {
		t.Fatalf("vault dir mode = %o, want 0700", perm)
	}
	fi, err := os.Stat(filepath.Join(dir, "creds.json"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("creds.json mode = %o, want 0600", perm)
	}
}

// TestEnsureBoardPSKPerBoardDistinctAndStable is the pairwise vault's
// core vector: two boards hold two DISTINCT keys, and each board's key
// is stable across calls (idempotent by ownership — the file on disk
// is the answer, never regenerated).
func TestEnsureBoardPSKPerBoardDistinctAndStable(t *testing.T) {
	dir := t.TempDir()
	a1, err := EnsureBoardPSK(dir, "aa0001")
	if err != nil {
		t.Fatalf("EnsureBoardPSK(aa0001): %v", err)
	}
	a2, err := EnsureBoardPSK(dir, "aa0002")
	if err != nil {
		t.Fatalf("EnsureBoardPSK(aa0002): %v", err)
	}
	if a1 == a2 {
		t.Fatal("two boards answered the same key — the pairwise vault must hold one key PER board")
	}
	b1, err := EnsureBoardPSK(dir, "aa0001")
	if err != nil {
		t.Fatalf("second EnsureBoardPSK(aa0001): %v", err)
	}
	b2, err := EnsureBoardPSK(dir, "aa0002")
	if err != nil {
		t.Fatalf("second EnsureBoardPSK(aa0002): %v", err)
	}
	if b1 != a1 || b2 != a2 {
		t.Fatal("EnsureBoardPSK regenerated: a board's key must be generated once and stay stable (daemon-owned lifecycle)")
	}
	for _, k := range []string{a1, a2} {
		if len(k) != 64 {
			t.Fatalf("psk hex len = %d, want 64 (256-bit)", len(k))
		}
		if _, err := hex.DecodeString(k); err != nil {
			t.Fatalf("psk hex not decodable: %v", err)
		}
		if k != strings.ToLower(k) {
			t.Fatalf("psk hex must be lowercase, got %q", k)
		}
	}
	// the answered value IS the file's (the file is the vault; a fresh
	// read agrees — no in-memory drift)
	raw, err := os.ReadFile(filepath.Join(dir, "psk", "aa0001.hex"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(raw)) != a1 {
		t.Fatal("psk/aa0001.hex on disk drifted from the answered value")
	}
}

// TestEnsureBoardPSKShape pins the key file's shape and its landing
// spot: psk/<mac6>.hex with 0600 on the file and 0700 on the dir, and
// the mac6 spelled in ANY case landing in the same lowercase-named
// file (case is spelling, not board identity).
func TestEnsureBoardPSKShape(t *testing.T) {
	dir := t.TempDir()
	a, err := EnsureBoardPSK(dir, "AA0001") // uppercase input
	if err != nil {
		t.Fatalf("EnsureBoardPSK: %v", err)
	}
	if len(a) != 64 {
		t.Fatalf("psk hex len = %d, want 64 (256-bit)", len(a))
	}
	if _, err := hex.DecodeString(a); err != nil {
		t.Fatalf("psk hex not decodable: %v", err)
	}
	// the uppercase spelling lands in the lowercase-named file
	p := filepath.Join(dir, "psk", "aa0001.hex")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	if strings.TrimSpace(string(raw)) != a {
		t.Fatal("the per-board key file drifted from the answered value")
	}
	// the lowercase spelling of the SAME board answers the same
	// material from that same file
	b, err := EnsureBoardPSK(dir, "aa0001")
	if err != nil {
		t.Fatalf("EnsureBoardPSK (lowercase): %v", err)
	}
	if b != a {
		t.Fatal("AA0001 and aa0001 must be one board: one key file, one key")
	}
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not enforce POSIX chmod permission bits")
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file mode = %o, want 0600", perm)
	}
	di, err := os.Stat(filepath.Join(dir, "psk"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := di.Mode().Perm(); perm != 0o700 {
		t.Fatalf("psk dir mode = %o, want 0700", perm)
	}
}

// TestEnsureBoardPSKConcurrentFirstNeed races 16 first-needs for one
// board: the O_EXCL create elects ONE winner and every loser adopts
// the winner's file — all 16 answer the same key, and the file holds
// exactly that key.
func TestEnsureBoardPSKConcurrentFirstNeed(t *testing.T) {
	dir := t.TempDir()
	const n = 16
	results := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{}) // a barrier: all 16 arrive together
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i], errs[i] = EnsureBoardPSK(dir, "aa0001")
		}(i)
	}
	close(start)
	wg.Wait()
	for i := range errs {
		if errs[i] != nil {
			t.Fatalf("EnsureBoardPSK racer %d: %v", i, errs[i])
		}
	}
	for i := 1; i < n; i++ {
		if results[i] != results[0] {
			t.Fatal("racing first-needs produced different keys — the loser must adopt the winner's file, never keep its own material")
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "psk", "aa0001.hex"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(raw)) != results[0] {
		t.Fatal("the winning file drifted from the answered value")
	}
}

// TestEnsureBoardPSKKeepsExistingFile: a valid key file already on
// disk is answered verbatim — never regenerated (the board may already
// be paired with it).
func TestEnsureBoardPSKKeepsExistingFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "psk"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "psk", "aa0001.hex"), []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := EnsureBoardPSK(dir, "aa0001")
	if err != nil {
		t.Fatalf("EnsureBoardPSK: %v", err)
	}
	if a != strings.Repeat("ab", 32) {
		t.Fatalf("EnsureBoardPSK overwrote an existing per-board key file (%q) — it must keep what is there", a)
	}
}

// TestEnsureBoardPSKCorruptFileIsError: a present-but-malformed key
// file is an error naming the file — never silently regenerated (the
// corruption the owner must see), and the file itself is untouched.
func TestEnsureBoardPSKCorruptFileIsError(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "psk"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "psk", "aa0001.hex")
	if err := os.WriteFile(p, []byte("abcde"), 0o600); err != nil { // 5 chars: not 64 hex
		t.Fatal(err)
	}
	_, err := EnsureBoardPSK(dir, "aa0001")
	if err == nil {
		t.Fatal("a corrupt per-board key file must be an error, not a silent regeneration")
	}
	if !strings.Contains(err.Error(), filepath.Join("psk", "aa0001.hex")) {
		t.Fatalf("the error must name the corrupt file: %v", err)
	}
	raw, rerr := os.ReadFile(p)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if string(raw) != "abcde" {
		t.Fatalf("a corrupt key file must not be regenerated or rewritten, file now = %q", raw)
	}
}

// TestEnsureBoardPSKBadMAC6: anything that is not 6 hex chars is
// refused BEFORE the filesystem is touched (the path-traversal rule —
// the path is built from the validated value only).
func TestEnsureBoardPSKBadMAC6(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{"zz", "../x", "", "aa00011", "AA000", "aa 001"} {
		if _, err := EnsureBoardPSK(dir, bad); err == nil {
			t.Fatalf("EnsureBoardPSK(dir, %q) must refuse a non-6-hex-char mac6", bad)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "psk")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a rejected mac6 must not touch the filesystem: psk/ stat = %v", err)
	}
}

// TestBoardPSKsSorted: an absent psk/ dir is an empty list, not an
// error; written keys list as a sorted mac6 list.
func TestBoardPSKsSorted(t *testing.T) {
	dir := t.TempDir()
	boards, err := BoardPSKs(dir)
	if err != nil {
		t.Fatalf("BoardPSKs on an absent psk/ dir must be an empty list, not an error: %v", err)
	}
	if len(boards) != 0 {
		t.Fatalf("BoardPSKs on an absent psk/ dir = %v, want empty", boards)
	}
	if _, err := EnsureBoardPSK(dir, "aa0002"); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureBoardPSK(dir, "aa0001"); err != nil {
		t.Fatal(err)
	}
	boards, err = BoardPSKs(dir)
	if err != nil {
		t.Fatalf("BoardPSKs: %v", err)
	}
	want := []string{"aa0001", "aa0002"}
	if len(boards) != len(want) {
		t.Fatalf("BoardPSKs = %v, want %v", boards, want)
	}
	for i := range want {
		if boards[i] != want[i] {
			t.Fatalf("BoardPSKs = %v, want sorted %v", boards, want)
		}
	}
}

// TestLoadIgnoresLegacyPSKHex: the legacy host-wide psk.hex is UNUSED
// state since the pairwise vault — even a corrupt one beside a healthy
// (or absent) creds.json is not a vault error. Load reads ONLY
// creds.json.
func TestLoadIgnoresLegacyPSKHex(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "psk.hex"), []byte("zz"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := Load(dir)
	if err != nil {
		t.Fatalf("a legacy psk.hex must not be read at all — a corrupt one is unused state, not a vault error: %v", err)
	}
	if v.WiFiPresent() {
		t.Fatalf("Load invented credentials from a legacy psk.hex: %+v", v)
	}
}

func TestLoadMalformedCredsJSON(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "creds.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("malformed creds.json must be an error, not a silent zero vault")
	}
}
