package main

// creds_test.go — the owner CLI's credential face:
// `xuansi creds set|import|status` against a temp vault dir, with the
// redaction vector (the dummy PSK never crosses stdout/stderr) and
// the xscreds-format import; `xuansi creds psk-clear` against an
// in-process fake daemon (the usage, the reply's lines and streams,
// the exit codes, the daemon-error face). All material is dummy.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xuansi/internal/creds"
	"xuansi/internal/server"
)

// runCredsArgs is the argv shape every test uses: the subcommand first,
// --dir right after it (Go's flag parsing stops at the first positional,
// so the vault pin must precede import's file argument).
func runCredsArgs(t *testing.T, dir string, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut strings.Builder
	argv := append([]string{"creds", args[0], "--dir", dir}, args[1:]...)
	code := run(nil, &out, &errOut, argv)
	return out.String(), errOut.String(), code
}

func writeDummyCredsFile(t *testing.T, dir, text string) string {
	t.Helper()
	p := filepath.Join(dir, "dummy-creds.txt")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCredsImportParsesAndStores(t *testing.T) {
	dir := t.TempDir()
	f := writeDummyCredsFile(t, t.TempDir(), "SSID: bench-ap-dummy\n密碼: dummy-wifi-pass-29-bytes-1234\n")
	out, errOut, code := runCredsArgs(t, dir, "import", f)
	if code != exitOK {
		t.Fatalf("exit = %d, out=%q err=%q", code, out, errOut)
	}
	v, err := creds.Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if v.WiFiSSID != "bench-ap-dummy" || v.WiFiPSK != "dummy-wifi-pass-29-bytes-1234" {
		t.Fatalf("vault = %q/%q, want the imported pair", v.WiFiSSID, v.WiFiPSK)
	}
	if !strings.Contains(out, "bench-ap-dummy") {
		t.Fatalf("import must echo the ssid: %q", out)
	}
	if !strings.Contains(out, "**** (29B)") {
		t.Fatalf("import must render the masked psk: %q", out)
	}
	if strings.Contains(out+errOut, "dummy-wifi-pass-29-bytes-1234") {
		t.Fatalf("import output leaked the psk material: %q %q", out, errOut)
	}
}

func TestCredsImportBadFile(t *testing.T) {
	dir := t.TempDir()
	f := writeDummyCredsFile(t, t.TempDir(), "nothing usable here\n")
	_, errOut, code := runCredsArgs(t, dir, "import", f)
	if code == exitOK {
		t.Fatal("an unparseable file must fail")
	}
	if !strings.Contains(errOut, "SSID") {
		t.Fatalf("the error must name what the file lacked: %q", errOut)
	}
	if _, errOut2, code2 := runCredsArgs(t, dir, "import", "/nonexistent/creds.txt"); code2 == exitOK {
		_ = errOut2
		t.Fatal("a missing file must fail")
	}
}

func TestCredsStatusNeverPrintsMaterial(t *testing.T) {
	dir := t.TempDir()
	if err := creds.SaveWiFi(dir, "bench-ap-dummy", "dummy-wifi-pass-29-bytes-1234"); err != nil {
		t.Fatal(err)
	}
	psk1, err := creds.EnsureBoardPSK(dir, "aa0001")
	if err != nil {
		t.Fatal(err)
	}
	psk2, err := creds.EnsureBoardPSK(dir, "aa0002")
	if err != nil {
		t.Fatal(err)
	}
	out, errOut, code := runCredsArgs(t, dir, "status")
	if code != exitOK {
		t.Fatalf("exit = %d (out=%q err=%q)", code, out, errOut)
	}
	if !strings.Contains(out, "bench-ap-dummy") || !strings.Contains(out, "**** (29B)") {
		t.Fatalf("status must name the ssid and the masked psk: %q", out)
	}
	// the per-board listing shows mac6 presence only — NO board key's
	// hex may cross the output
	for _, secret := range []string{"dummy-wifi-pass-29-bytes-1234", psk1, psk2} {
		if strings.Contains(out+errOut, secret) {
			t.Fatalf("status leaked material: %q %q", out, errOut)
		}
	}
}

// TestCredsStatusListsBoardPSKs: the status face lists the per-board
// keys' count and mac6s (presence only), sorted.
func TestCredsStatusListsBoardPSKs(t *testing.T) {
	dir := t.TempDir()
	for _, mac := range []string{"aa0002", "aa0001"} { // written out of order on purpose
		if _, err := creds.EnsureBoardPSK(dir, mac); err != nil {
			t.Fatal(err)
		}
	}
	out, errOut, code := runCredsArgs(t, dir, "status")
	if code != exitOK {
		t.Fatalf("exit = %d (out=%q err=%q)", code, out, errOut)
	}
	if !strings.Contains(out, "device psks: 2 board(s)") {
		t.Fatalf("status must count the per-board keys: %q", out)
	}
	if !strings.Contains(out, "aa0001") || !strings.Contains(out, "aa0002") {
		t.Fatalf("status must list the boards' mac6s (presence only): %q", out)
	}
	if i1, i2 := strings.Index(out, "aa0001"), strings.Index(out, "aa0002"); i1 > i2 {
		t.Fatalf("the mac6 listing must be sorted: %q", out)
	}
}

// TestCredsStatusLegacyPSKHexNamed: a leftover legacy host-wide
// psk.hex is named as present-but-unused (the daemon never reads or
// deletes it — deleting is the owner's call).
func TestCredsStatusLegacyPSKHexNamed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "psk.hex"), []byte("leftover-legacy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := runCredsArgs(t, dir, "status")
	if code != exitOK {
		t.Fatalf("exit = %d (out=%q err=%q)", code, out, errOut)
	}
	if !strings.Contains(out, "legacy host-wide psk.hex: present (unused since per-board keys; safe to delete)") {
		t.Fatalf("status must name a leftover legacy psk.hex as present-but-unused: %q", out)
	}
}

func TestCredsSetPiped(t *testing.T) {
	dir := t.TempDir()
	// piped (non-tty) stdin: the reads fall back to plain lines — the
	// echo concern is moot off a terminal, and this is the test seam.
	var out, errOut strings.Builder
	code := run(strings.NewReader("bench-ap-dummy\ndummy-wifi-pass-29-bytes-1234\n"), &out, &errOut,
		[]string{"creds", "set", "--dir", dir})
	if code != exitOK {
		t.Fatalf("exit = %d (out=%q err=%q)", code, out.String(), errOut.String())
	}
	v, err := creds.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if v.WiFiSSID != "bench-ap-dummy" || v.WiFiPSK != "dummy-wifi-pass-29-bytes-1234" {
		t.Fatalf("vault = %q/%q, want the entered pair", v.WiFiSSID, v.WiFiPSK)
	}
	if strings.Contains(out.String()+errOut.String(), "dummy-wifi-pass-29-bytes-1234") {
		t.Fatalf("set output leaked the psk: out=%q err=%q", out.String(), errOut.String())
	}
}

func TestCredsUsageAndUnknown(t *testing.T) {
	var out, errOut strings.Builder
	if code := run(nil, &out, &errOut, []string{"creds"}); code != exitUsage {
		t.Fatalf("bare creds exit = %d, want usage", code)
	}
	if !strings.Contains(errOut.String(), "set") || !strings.Contains(errOut.String(), "import") || !strings.Contains(errOut.String(), "status") {
		t.Fatalf("usage must name the three subcommands: %q", errOut.String())
	}
	// the psk-clear round: the usage names it too — it is
	// the one creds subcommand that talks to the daemon.
	if !strings.Contains(errOut.String(), "psk-clear") {
		t.Fatalf("usage must name psk-clear: %q", errOut.String())
	}
	if code := run(nil, &out, &errOut, []string{"creds", "frobnicate"}); code != exitUsage {
		t.Fatalf("unknown subcommand exit = %d, want usage", code)
	}
	if !strings.Contains(errOut.String(), "psk-clear") {
		t.Fatalf("unknown-subcommand help must name psk-clear: %q", errOut.String())
	}
}

// ---------------------------------------------------------------------------
// `xuansi creds psk-clear` — the daemon-talking round
// ---------------------------------------------------------------------------

func TestCredsPSKClearUsage(t *testing.T) {
	var out, errOut strings.Builder
	if code := run(nil, &out, &errOut, []string{"creds", "psk-clear"}); code != exitUsage {
		t.Fatalf("psk-clear without a board: exit = %d, want usage", code)
	}
	if !strings.Contains(errOut.String(), "psk-clear BOARD") {
		t.Fatalf("usage must carry the psk-clear BOARD form: %q", errOut.String())
	}
}

// TestCredsPSKClearPrintsResult walks the reply table: the cleared
// line always lands on stdout; the reconcile line's stream and the
// exit code follow the reconciled verdict (stored — with and without
// a slot — present, disabled on stdout with exitOK; failed on stderr
// with exitError).
func TestCredsPSKClearPrintsResult(t *testing.T) {
	cases := []struct {
		name    string
		reply   map[string]any
		wantOut string
		wantErr string
		wantRet int
	}{
		{"stored with slot",
			map[string]any{"board": "aa0001", "cleared": 2, "reconciled": "stored", "slot": 1},
			"board aa0001: cleared 2 slot(s)\nboard aa0001: reconciled — this host's key stored (slot 1)\n", "", exitOK},
		{"stored without a slot",
			map[string]any{"board": "aa0001", "cleared": 2, "reconciled": "stored"},
			"board aa0001: cleared 2 slot(s)\nboard aa0001: reconciled — this host's key stored\n", "", exitOK},
		{"present",
			map[string]any{"board": "aa0001", "cleared": 0, "reconciled": "present"},
			"board aa0001: cleared 0 slot(s)\nboard aa0001: reconciled — this host's key already present\n", "", exitOK},
		{"disabled",
			map[string]any{"board": "aa0001", "cleared": 3, "reconciled": "disabled"},
			"board aa0001: cleared 3 slot(s)\nboard aa0001: not reconciled (provisioning is disabled on this daemon)\n", "", exitOK},
		{"failed",
			map[string]any{"board": "aa0001", "cleared": 1, "reconciled": "failed"},
			"board aa0001: cleared 1 slot(s)\n", "board aa0001: not reconciled (see the daemon log)\n", exitError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seen, sock := startConnectFake(t, func(req *server.Request) *server.Reply {
				return &server.Reply{Type: "reply", ID: req.ID, Result: tc.reply}
			})
			noSpawn(t)
			var out, errOut strings.Builder
			code := run(nil, &out, &errOut, []string{"creds", "psk-clear", "--sock", sock, "aa0001"})
			if code != tc.wantRet {
				t.Fatalf("exit = %d, want %d (out=%q err=%q)", code, tc.wantRet, out.String(), errOut.String())
			}
			if out.String() != tc.wantOut {
				t.Fatalf("stdout = %q, want %q", out.String(), tc.wantOut)
			}
			if errOut.String() != tc.wantErr {
				t.Fatalf("stderr = %q, want %q", errOut.String(), tc.wantErr)
			}
			if seen.Type != "creds.psk_clear" || seen.Board != "aa0001" {
				t.Fatalf("request = %s %q, want creds.psk_clear aa0001", seen.Type, seen.Board)
			}
		})
	}
}

func TestCredsPSKClearDaemonError(t *testing.T) {
	seen, sock := startConnectFake(t, func(req *server.Request) *server.Reply {
		return &server.Reply{Type: "reply", ID: req.ID,
			Error: &server.RPCError{Class: "server",
				Msg: "board aa0001 is not on USB — plug it in (psk-clear is USB-only)"}}
	})
	noSpawn(t)
	var out, errOut strings.Builder
	code := run(nil, &out, &errOut, []string{"creds", "psk-clear", "--sock", sock, "aa0001"})
	if code != exitError {
		t.Fatalf("exit = %d, want exitError (out=%q err=%q)", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "is not on USB") {
		t.Fatalf("stderr must carry the daemon's message: %q", errOut.String())
	}
	if seen.Type != "creds.psk_clear" {
		t.Fatalf("request = %s, want creds.psk_clear", seen.Type)
	}
}
