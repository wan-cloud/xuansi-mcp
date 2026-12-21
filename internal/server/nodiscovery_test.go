package server

// nodiscovery_test.go — the hermetic switch's server-side pins:
// DisableDiscovery stands the startup audit's initial sweep and the
// background refresh loop down whole (zero calls to the registry's
// discover faces), and boards.conf pin entries still materialize
// (New pins them at construction — Refresh, their usual materializer,
// never runs).

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"xuansi/internal/discover"
	"xuansi/internal/testutil"
)

// discLog is the capturing log seam: the audit's "discovery disabled"
// line is the observable that the audit ran (the sweep's absence
// cannot be awaited any other way).
type discLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *discLog) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

// count reports how many captured lines contain want.
func (l *discLog) count(want string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.lines {
		if strings.Contains(s, want) {
			n++
		}
	}
	return n
}

// await polls until a log line containing want appears.
func (l *discLog) await(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for l.count(want) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("log line containing %q never appeared (have %d lines)", want, len(l.lines))
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// countingSeams builds a registry whose discover faces count their
// calls and answer empty — the hermetic stand-in for the real USB and
// mDNS browses (the only places discovery could reach the world).
func countingSeams(usb, mdns *atomic.Int32) *discover.Registry {
	return discover.NewRegistry(nil, nil,
		discover.WithUSB(func(context.Context) ([]discover.Board, error) {
			usb.Add(1)
			return nil, nil
		}),
		discover.WithMDNS(func(context.Context) ([]discover.Board, error) {
			mdns.Add(1)
			return nil, nil
		}),
	)
}

// TestDisableDiscoveryStandsDownSweep: with DisableDiscovery, the
// startup audit's initial sweep never calls the registry's discover
// faces, the audit says exactly ONE disabled line, and the background
// refresh loop is not started — a window sized for several refresh
// ticks stays at zero calls. The contrast leg (the default) shows the
// audit's initial sweep DOES call both faces: default-off is pinned
// here, at the server level.
func TestDisableDiscoveryStandsDownSweep(t *testing.T) {
	t.Run("discovery off", func(t *testing.T) {
		var usb, mdns atomic.Int32
		reg := countingSeams(&usb, &mdns)
		log := &discLog{}
		srv, err := New(Opts{
			SockPath:         filepath.Join(testutil.ShortSockDir(t), "d.sock"),
			Registry:         reg,
			RefreshInterval:  40 * time.Millisecond, // the loop would tick ~8x in the window if it ran
			DisableDiscovery: true,
			DisableProvision: true,
			Log:              log.logf,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		t.Cleanup(func() { srv.Close() })
		// the audit ran and said the line — the observable that the
		// disabled branch was actually reached (not a fast exit)
		log.await(t, "discovery disabled")
		if n := log.count("discovery disabled"); n != 1 {
			t.Errorf("discovery-disabled log lines = %d, want exactly 1", n)
		}
		// a window that would hold many refresh ticks: still zero
		time.Sleep(300 * time.Millisecond)
		if got := usb.Load(); got != 0 {
			t.Errorf("USB face calls = %d, want 0 (no sweep, no loop)", got)
		}
		if got := mdns.Load(); got != 0 {
			t.Errorf("mDNS face calls = %d, want 0 (no sweep, no loop)", got)
		}
	})

	t.Run("default on", func(t *testing.T) {
		var usb, mdns atomic.Int32
		reg := countingSeams(&usb, &mdns)
		log := &discLog{}
		srv, err := New(Opts{
			SockPath:         filepath.Join(testutil.ShortSockDir(t), "d.sock"),
			Registry:         reg,
			RefreshInterval:  -1, // the background loop stays off; the INITIAL sweep is the pinned behavior
			DisableProvision: true,
			Log:              log.logf,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		t.Cleanup(func() { srv.Close() })
		// the initial sweep calls BOTH faces (Refresh runs the USB
		// face, then the mDNS face)
		deadline := time.Now().Add(10 * time.Second)
		for (usb.Load() < 1 || mdns.Load() < 1) && time.Now().Before(deadline) {
			time.Sleep(2 * time.Millisecond)
		}
		if got := usb.Load(); got < 1 {
			t.Fatalf("USB face calls = %d, want the initial sweep's call (the default must sweep)", got)
		}
		if got := mdns.Load(); got < 1 {
			t.Fatalf("mDNS face calls = %d, want the initial sweep's call (the default must sweep)", got)
		}
		log.await(t, "initial discovery sweep")
	})
}

// TestDisableDiscoveryBoardsConfPinsMaterialize: boards.conf pin
// entries survive the stand-down — Refresh is their usual materializer
// and it never runs, so New pins the file's entries directly (Pin
// touches no discover face). Construction-only: no Start, so no
// goroutine exists at all — the entry is there the moment New
// returns, with the pin source, endpoint and alias applied.
func TestDisableDiscoveryBoardsConfPinsMaterialize(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state")) // hermetic default state dir (New resolves it for the vault path)
	conf := filepath.Join(root, "boards.conf")
	// documentation-range endpoint, synthetic board id
	if err := os.WriteFile(conf, []byte("bench2=aabbcc@192.0.2.10:7777\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Opts{
		SockPath:         filepath.Join(testutil.ShortSockDir(t), "d.sock"),
		BoardsFile:       conf,
		DisableDiscovery: true,
		DisableProvision: true,
		Log:              func(string, ...any) {},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	got := srv.reg.Snapshot()
	if len(got) != 1 {
		t.Fatalf("registry = %#v, want exactly the boards.conf pin (pins must not be silently dropped by the stand-down)", got)
	}
	b := got[0]
	if b.MAC6 != "aabbcc" || b.IP != "192.0.2.10" || b.Port != 7777 {
		t.Errorf("pinned entry = mac6 %s ip %s port %d, want aabbcc/192.0.2.10/7777", b.MAC6, b.IP, b.Port)
	}
	if len(b.Sources) != 1 || b.Sources[0] != discover.SourcePin {
		t.Errorf("pinned entry sources = %#v, want [pin]", b.Sources)
	}
	if b.Alias != "bench2" {
		t.Errorf("pinned entry alias = %q, want bench2 (the file's name field)", b.Alias)
	}
}
