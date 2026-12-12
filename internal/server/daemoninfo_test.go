package server

// daemoninfo_test.go — the daemon-self face (v0.8.1): daemon_info /
// ping identity, and shutdown_if_idle's three verdicts — busy census
// (never killed), the idle handoff (reply flush → the idle channel
// closes → serve's own graceful shutdown), and the idempotent-shaped
// re-ask. The handoff timer rides the afterFunc seam (installIdleSeam)
// so every firing is the test's cue, never the scheduler's.

import (
	"os"
	"testing"
	"time"
)

// asBool pulls a JSON bool out of a reply value.
func asBool(v any) bool {
	b, _ := v.(bool)
	return b
}

// setDaemonVersion retargets the identity face's version string under
// s.mu (the captureRoot mutation precedent: post-start retargeting is
// legal under the lock, and daemonInfoMap reads the pair under it).
func setDaemonVersion(t *testing.T, srv *Server, v string) {
	t.Helper()
	srv.mu.Lock()
	srv.daemonVersion = v
	srv.mu.Unlock()
}

// TestDaemonInfoIdentity: the reply carries the four identity fields
// verbatim — version (Opts.Version), pid (this process), sock (the
// bound socket), started_at (an RFC3339 UTC instant inside the
// server's lifetime window).
func TestDaemonInfoIdentity(t *testing.T) {
	e := newEnv(t, nil, mkBoard("d75884", "xuansi-d75884.local"))
	setDaemonVersion(t, e.srv, "v0.8.1-test")
	c := dialSock(t, e.sock)

	rep, _ := c.call(1, map[string]any{"type": "daemon_info"})
	if asMap(rep["error"]) != nil {
		t.Fatalf("daemon_info: %#v", rep)
	}
	res := asMap(rep["result"])
	if got := asStr(res["version"]); got != "v0.8.1-test" {
		t.Fatalf("version = %q, want the Opts.Version string verbatim", got)
	}
	if got, want := asInt(res["pid"]), os.Getpid(); int(got) != want {
		t.Fatalf("pid = %v, want %d", got, want)
	}
	if got := asStr(res["sock"]); got != e.sock {
		t.Fatalf("sock = %q, want %q", got, e.sock)
	}
	born, err := time.Parse(time.RFC3339, asStr(res["started_at"]))
	if err != nil {
		t.Fatalf("started_at %q is not RFC3339: %v", asStr(res["started_at"]), err)
	}
	// the birth instant lies inside [now-10min, now+10s]: the env was
	// built moments ago (wide bounds — no 0ms clock-tick dependence,
	// Windows CI's coarse clock included).
	if d := time.Since(born); d < -10*time.Second || d > 10*time.Minute {
		t.Fatalf("started_at %v is %s from now — not this server's birth", born, d)
	}
}

// TestPingIsDaemonInfoPlusOK: ping answers the identity quartet plus
// ok:true — the backwards-compatible liveness probe shape.
func TestPingIsDaemonInfoPlusOK(t *testing.T) {
	e := newEnv(t, nil, mkBoard("d75884", "xuansi-d75884.local"))
	setDaemonVersion(t, e.srv, "0.8.1")
	c := dialSock(t, e.sock)

	rep, _ := c.call(1, map[string]any{"type": "ping"})
	if asMap(rep["error"]) != nil {
		t.Fatalf("ping: %#v", rep)
	}
	res := asMap(rep["result"])
	if !asBool(res["ok"]) {
		t.Fatalf("ping ok = %v, want true", res["ok"])
	}
	for _, k := range []string{"version", "pid", "sock", "started_at"} {
		if _, present := res[k]; !present {
			t.Fatalf("ping result lacks %q: %#v", k, res)
		}
	}
	if got := asStr(res["version"]); got != "0.8.1" {
		t.Fatalf("ping version = %q, want 0.8.1", got)
	}
}

// TestShutdownIfIdleBusyByOtherConnection: another live connection
// makes the daemon busy — the census reply names the client count, the
// daemon keeps serving, and the idle channel never closes.
func TestShutdownIfIdleBusyByOtherConnection(t *testing.T) {
	seam := installIdleSeam(t)
	e := newEnvIdle(t, 50*time.Millisecond, nil, mkBoard("d75884", "xuansi-d75884.local"))
	asker := dialSock(t, e.sock)
	other := dialSock(t, e.sock)
	waitConns(t, e.srv, 2)

	rep, _ := asker.call(1, map[string]any{"type": "shutdown_if_idle"})
	if asMap(rep["error"]) != nil {
		t.Fatalf("shutdown_if_idle: %#v", rep)
	}
	res := asMap(rep["result"])
	if asBool(res["shutdown"]) {
		t.Fatal("shutdown = true with another client live — a working daemon must never promise to stand down")
	}
	if !asBool(res["busy"]) {
		t.Fatalf("busy = %v, want true", res["busy"])
	}
	if got := asInt(res["clients"]); got != 1 {
		t.Fatalf("clients = %v, want 1 (the caller's own connection is not counted)", got)
	}
	if got := asInt(res["leases"]); got != 0 {
		t.Fatalf("leases = %v, want 0", got)
	}
	if got := asInt(res["captures"]); got != 0 {
		t.Fatalf("captures = %v, want 0", got)
	}
	if fn, _, n := seam.armed(); fn != nil || n != 0 {
		t.Fatal("a busy refusal armed the handoff timer")
	}
	// the survivor is still served — no shutdown happened
	srep, _ := other.call(9, map[string]any{"type": "list_boards"})
	if asMap(srep["error"]) != nil {
		t.Fatalf("survivor's request refused: %#v", srep)
	}
	assertNoIdleExit(t, e.srv, 150*time.Millisecond)
}

// TestShutdownIfIdleBusyByLease: a held lease outlives the asking
// connection — the census reports it, the daemon stays. Releasing the
// lease lets a follow-up ask stand the daemon down (the flow a
// version-mismatched spawner actually rides).
func TestShutdownIfIdleBusyByLease(t *testing.T) {
	seam := installIdleSeam(t)
	e := newEnvIdle(t, 50*time.Millisecond, nil, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	waitConns(t, e.srv, 1)

	if rep, _ := c.call(1, map[string]any{"type": "lease", "board": "d75884", "holder": "h1"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease: %#v", rep)
	}
	rep, _ := c.call(2, map[string]any{"type": "shutdown_if_idle"})
	if asMap(rep["error"]) != nil {
		t.Fatalf("shutdown_if_idle: %#v", rep)
	}
	res := asMap(rep["result"])
	if asBool(res["shutdown"]) || !asBool(res["busy"]) {
		t.Fatalf("held-lease ask = %#v, want busy refusal", res)
	}
	if got := asInt(res["leases"]); got != 1 {
		t.Fatalf("leases = %v, want 1 (the caller's own lease still counts — it outlives the connection)", got)
	}
	if fn, _, n := seam.armed(); fn != nil || n != 0 {
		t.Fatal("a lease-busy refusal armed the handoff timer")
	}

	// release, re-ask: now the handoff fires
	if rep, _ := c.call(3, map[string]any{"type": "release", "board": "d75884", "holder": "h1"}); asMap(rep["error"]) != nil {
		t.Fatalf("release: %#v", rep)
	}
	rep, _ = c.call(4, map[string]any{"type": "shutdown_if_idle"})
	res = asMap(asMap(rep)["result"])
	if !asBool(res["shutdown"]) {
		t.Fatalf("post-release ask = %#v, want shutdown:true", res)
	}
	fn, d, n := seam.armed()
	if fn == nil || n != 1 {
		t.Fatal("the idle ask never armed the handoff timer")
	}
	if d != shutdownHandoffDelay {
		t.Fatalf("handoff window = %s, want the reply-flush %s", d, shutdownHandoffDelay)
	}
	fn()
	select {
	case <-e.srv.IdleExited():
	case <-time.After(2 * time.Second):
		t.Fatal("IdleExited never closed after the handoff fired")
	}
}

// TestShutdownIfIdleBusyByLiveCapture: a live capture session (seeded
// the census map directly — the capture face's own tests own the full
// spool flow) is census'd the same as a client: busy, no arming.
func TestShutdownIfIdleBusyByLiveCapture(t *testing.T) {
	seam := installIdleSeam(t)
	e := newEnvIdle(t, 50*time.Millisecond, nil, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	waitConns(t, e.srv, 1)

	e.srv.mu.Lock()
	e.srv.captures["cap-fake"] = &captureSession{id: "cap-fake"}
	e.srv.mu.Unlock()
	t.Cleanup(func() {
		e.srv.mu.Lock()
		delete(e.srv.captures, "cap-fake")
		e.srv.mu.Unlock()
	})

	rep, _ := c.call(1, map[string]any{"type": "shutdown_if_idle"})
	res := asMap(asMap(rep)["result"])
	if asBool(res["shutdown"]) || !asBool(res["busy"]) {
		t.Fatalf("live-capture ask = %#v, want busy refusal", res)
	}
	if got := asInt(res["captures"]); got != 1 {
		t.Fatalf("captures = %v, want 1", got)
	}
	if fn, _, n := seam.armed(); fn != nil || n != 0 {
		t.Fatal("a capture-busy refusal armed the handoff timer")
	}
}

// TestShutdownIfIdleHandoff: the idle ask promises shutdown:true,
// arms exactly one reply-flush timer, and the timer's firing closes
// the idle channel exactly once — the signal serve's main loop
// already treats as "walk the graceful shutdown". The regular idle
// machinery must stand down (no double arming), and the promise is
// idempotent-shaped: a second ask answers shutdown:true again WITHOUT
// a second timer.
func TestShutdownIfIdleHandoff(t *testing.T) {
	seam := installIdleSeam(t)
	e := newEnvIdle(t, 50*time.Millisecond, nil, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	waitConns(t, e.srv, 1)

	rep, _ := c.call(1, map[string]any{"type": "shutdown_if_idle"})
	if asMap(rep["error"]) != nil {
		t.Fatalf("shutdown_if_idle: %#v", rep)
	}
	res := asMap(rep["result"])
	if !asBool(res["shutdown"]) {
		t.Fatalf("idle ask = %#v, want shutdown:true", res)
	}
	if asBool(res["busy"]) {
		t.Fatalf("busy present on the idle promise: %#v", res)
	}
	if got, want := asInt(res["pid"]), os.Getpid(); int(got) != want {
		t.Fatalf("pid = %v, want %d", got, want)
	}
	fn, _, n := seam.armed()
	if fn == nil || n != 1 {
		t.Fatal("the idle ask never armed exactly one handoff timer")
	}
	// the regular idle machinery stood down: the handoff's own arming
	// is the only one, and idleHalted refuses any re-arm from a
	// connection drop (the connection stays open here, but the state
	// pin matters for the drop shape).
	e.srv.mu.Lock()
	halted := e.srv.idleHalted
	e.srv.mu.Unlock()
	if !halted {
		t.Fatal("the handoff did not stand the regular idle machinery down")
	}

	// the idempotent-shaped re-ask: same promise, no second timer
	rep2, _ := c.call(2, map[string]any{"type": "shutdown_if_idle"})
	res2 := asMap(asMap(rep2)["result"])
	if !asBool(res2["shutdown"]) {
		t.Fatalf("re-ask = %#v, want shutdown:true again", res2)
	}
	if _, _, n := seam.armed(); n != 1 {
		t.Fatalf("the re-ask armed a second timer (arms = %d, want 1)", n)
	}

	fn()
	select {
	case <-e.srv.IdleExited():
	case <-time.After(2 * time.Second):
		t.Fatal("IdleExited never closed after the handoff fired")
	}
	// exactly-once: firing the spent closure again (the
	// Stop()-returned-false race shape) must neither panic (the
	// double-close hazard) nor change anything — the channel stays
	// closed, still exactly one close.
	fn()
	select {
	case <-e.srv.IdleExited():
	default:
		t.Fatal("IdleExited re-opened after the spent closure fired again")
	}
}

// TestShutdownIfIdleCloseRace: a Close that beats the handoff timer
// stands the closure down — no panic, no late close. This is the pin
// for the exactly-once discipline the double-close hazard demands.
func TestShutdownIfIdleCloseRace(t *testing.T) {
	seam := installIdleSeam(t)
	e := newEnvIdle(t, 50*time.Millisecond, nil, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	waitConns(t, e.srv, 1)

	rep, _ := c.call(1, map[string]any{"type": "shutdown_if_idle"})
	if !asBool(asMap(asMap(rep)["result"])["shutdown"]) {
		t.Fatalf("idle ask = %#v, want shutdown:true", rep)
	}
	fn, _, n := seam.armed()
	if fn == nil || n != 1 {
		t.Fatal("the idle ask never armed the handoff timer")
	}

	e.srv.Close() // the graceful shutdown beat the 25ms window
	fn()          // ...and the closure fires anyway, late
	// no panic above is the assertion; the late fire also leaves the
	// channel alone (Close owns the ending)
	assertNoIdleExit(t, e.srv, 100*time.Millisecond)
}

// TestShutdownIfIdleAfterIdleExitFired: a daemon whose idle exit
// already fired answers shutdown:true without arming anything — the
// promise was already made by the window.
func TestShutdownIfIdleAfterIdleExitFired(t *testing.T) {
	seam := installIdleSeam(t)
	e := newEnvIdle(t, 50*time.Millisecond, nil, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	waitConns(t, e.srv, 1)

	// the regular idle exit fires first
	e.srv.mu.Lock()
	e.srv.idleFired = true
	close(e.srv.idleCh)
	e.srv.mu.Unlock()

	rep, _ := c.call(1, map[string]any{"type": "shutdown_if_idle"})
	res := asMap(asMap(rep)["result"])
	if !asBool(res["shutdown"]) {
		t.Fatalf("post-idle-exit ask = %#v, want shutdown:true", res)
	}
	if fn, _, n := seam.armed(); fn != nil || n != 0 {
		t.Fatal("the post-idle-exit ask armed a handoff timer")
	}
}
