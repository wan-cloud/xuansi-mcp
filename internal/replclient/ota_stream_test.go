package replclient

// ota_stream_test.go — the v10 uplink lane's ota cargo (OTA ops wave
// T6): OtaStreamWrite opens with ota.begin (ack carrying the target
// slot), rides the SAME pumps as FsStreamWrite (per-frame {received}
// acks, the source-shaped pacing), and lands on the staged auto-commit
// ({staged:true, slot, len, sha_ok:true} — the lane's terminal shape).
// The mock's uplink lane plays the fw's exact wire behavior with
// st.ota armed (fs_stream_test.go's mockUpstream).

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// scriptOta arms the mock board's ota upload lane.
func scriptOta(b *mockBoard, wantSha string, failCommit bool) *streamRecording {
	rec := &streamRecording{}
	st := &mockUpstream{ota: true, wantSha: wantSha, failCommit: failCommit, rec: rec}
	b.setUplink(st)
	return rec
}

func TestOtaStreamWriteHappyPath(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	data := make([]byte, 150000) // spans the TCP window at FsStreamChunk
	for i := range data {
		data[i] = byte(i*13 + 7)
	}
	rec := scriptOta(b, strings.Repeat("a", 64), false)
	slot, err := c.OtaStreamWrite(context.Background(), data, strings.Repeat("a", 64))
	if err != nil {
		t.Fatalf("OtaStreamWrite: %v", err)
	}
	if slot != "ota_1" {
		t.Fatalf("slot = %q, want ota_1 (the ack's and commit's label)", slot)
	}
	wantChunks := (len(data) + FsStreamChunk - 1) / FsStreamChunk
	if len(rec.countFrames()) != wantChunks {
		t.Fatalf("board saw %d frames, want %d", len(rec.countFrames()), wantChunks)
	}
	var all []byte
	for _, f := range rec.countFrames() {
		all = append(all, f...)
	}
	if string(all) != string(data) {
		t.Fatalf("uplink bytes diverge: %dB vs %dB", len(all), len(data))
	}
	for _, ch := range rec.chs {
		if ch != 253 {
			t.Fatalf("uplink frame ch=%d, want 253", ch)
		}
	}
}

func TestOtaStreamWriteCommitRefusal(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	scriptOta(b, strings.Repeat("a", 64), true)
	_, err := c.OtaStreamWrite(context.Background(), []byte("a plausible image body"), strings.Repeat("a", 64))
	if err == nil {
		t.Fatal("the staged refusal must surface")
	}
	var oe *OpError
	if !errors.As(err, &oe) || oe.Class != "api" || !strings.Contains(oe.Msg, "commit failed") {
		t.Fatalf("err = %v, want the board's api refusal verbatim", err)
	}
}

func TestOtaStreamWriteOpenRefused(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	b.handlers["ota.begin"] = func(args map[string]any) (map[string]any, *boardError) {
		return nil, &boardError{class: "api",
			msg: "ota busy: stream owned by another connection (ota.abort on that connection frees it)"}
	}
	_, err := c.OtaStreamWrite(context.Background(), []byte("image"), strings.Repeat("a", 64))
	var oe *OpError
	if !errors.As(err, &oe) || oe.Class != "api" || !strings.Contains(oe.Msg, "another connection") {
		t.Fatalf("err = %v, want the begin refusal verbatim", err)
	}
}

func TestOtaStreamWriteClientSideGuards(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	if _, err := c.OtaStreamWrite(context.Background(), nil, strings.Repeat("a", 64)); err == nil {
		t.Fatal("an empty image must refuse client-side (the fw refuses len=0)")
	}
	if _, err := c.OtaStreamWrite(context.Background(), []byte("image"), "short"); err == nil {
		t.Fatal("a short sha pin must refuse client-side (zero frames moved)")
	}
}

// TestOtaStreamWriteShaVerdictRequired: the staged reply without
// sha_ok (a board that skipped the pin verdict) is a shape breach.
func TestOtaStreamWriteShaVerdictRequired(t *testing.T) {
	b := newMockBoard(t)
	c := NewClient(b.Link)
	defer c.Close()

	scriptOta(b, "", false) // wantSha "" → the mock's staged reply lacks sha_ok
	_, err := c.OtaStreamWrite(context.Background(), []byte("image bytes"), strings.Repeat("b", 64))
	if err == nil || !strings.Contains(err.Error(), "sha_ok") {
		t.Fatalf("err = %v, want the missing-sha_ok breach named", err)
	}
}

// TestOtaStreamStagedWinsOverDeath: the OTA lane's terminal reply —
// the staged verdict — delivered together with the link's end must
// win over the death notice on both pump disciplines. A mid-stream
// {received} ack or the open {streaming} ack delivered with the end is
// not terminal for this lane (the begin never direct-commits), so
// those waits must return the death error with zero further writes.
func TestOtaStreamStagedWinsOverDeath(t *testing.T) {
	for _, leg := range []struct {
		kind  string
		chunk int
	}{
		{"usb", usbStreamChunk},
		{"tcp", FsStreamChunk},
	} {
		for i := 0; i < 32; i++ {
			runStagedWinsOverDeath(t, leg.kind, leg.chunk, i)
		}
	}
	for i := 0; i < 32; i++ {
		runOtaMidAckOnDead(t, i)
		runOtaOpenAckOnDead(t, i)
	}
}

func runStagedWinsOverDeath(t *testing.T, kind string, chunk int, i int) {
	t.Helper()
	data := make([]byte, 2*chunk)
	sha := strings.Repeat("a", 64)
	ack := streamReplyFrame(t, map[string]any{"streaming": true, "slot": "ota_1", "expected_len": int64(len(data))})
	mid := streamReplyFrame(t, map[string]any{"received": int64(chunk)})
	staged := streamReplyFrame(t, map[string]any{"staged": true, "slot": "ota_1", "len": int64(len(data)), "sha_ok": true})
	// the final write (frame 2) releases the staged verdict and ends
	// the stream; the gate holds the writer there while the router
	// consumes both
	c, l := newReactClient(t, kind, []linkReaction{
		{frames: [][]byte{ack}},
		{frames: [][]byte{mid}},
		{frames: [][]byte{staged}, eof: true},
	}, 3)

	type res struct {
		slot string
		err  error
	}
	done := make(chan res, 1)
	go func() {
		slot, err := c.OtaStreamWrite(context.Background(), data, sha)
		done <- res{slot, err}
	}()
	waitFor(t, c.Dead)
	close(l.gate)

	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("%s iteration %d: OtaStreamWrite: %v — a delivered staged verdict must outrank the death notice", kind, i, r.err)
		}
		if r.slot != "ota_1" {
			t.Fatalf("%s iteration %d: slot = %q, want ota_1", kind, i, r.slot)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s iteration %d: OtaStreamWrite did not return after the gate opened", kind, i)
	}
	if got := len(l.countWire()); got != 3 {
		t.Fatalf("%s iteration %d: %d frames reached the link, want 3 (begin + 2 payload frames)", kind, i, got)
	}
}

func runOtaMidAckOnDead(t *testing.T, i int) {
	t.Helper()
	data := make([]byte, 2*usbStreamChunk)
	sha := strings.Repeat("a", 64)
	ack := streamReplyFrame(t, map[string]any{"streaming": true, "slot": "ota_1", "expected_len": int64(len(data))})
	mid := streamReplyFrame(t, map[string]any{"received": int64(usbStreamChunk)})
	c, l := newReactClient(t, "usb", []linkReaction{
		{frames: [][]byte{ack}},
		{frames: [][]byte{mid}, eof: true},
	}, 2)

	done := make(chan error, 1)
	go func() {
		_, err := c.OtaStreamWrite(context.Background(), data, sha)
		done <- err
	}()
	waitFor(t, c.Dead)
	close(l.gate)

	select {
	case err := <-done:
		if !errors.Is(err, ErrDead) {
			t.Fatalf("iteration %d: mid-ack err = %v, want ErrDead", i, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("iteration %d: mid-ack leg did not return after the gate opened", i)
	}
	if got := len(l.countWire()); got != 2 {
		t.Fatalf("iteration %d: mid-ack leg put %d frames on the wire, want 2 — frame 2 must not reach the dead link", i, got)
	}
}

func runOtaOpenAckOnDead(t *testing.T, i int) {
	t.Helper()
	data := []byte("a plausible image body")
	sha := strings.Repeat("a", 64)
	ack := streamReplyFrame(t, map[string]any{"streaming": true, "slot": "ota_1", "expected_len": int64(len(data))})
	c, l := newReactClient(t, "tcp", []linkReaction{{frames: [][]byte{ack}, eof: true}}, 1)

	done := make(chan error, 1)
	go func() {
		_, err := c.OtaStreamWrite(context.Background(), data, sha)
		done <- err
	}()
	waitFor(t, c.Dead)
	close(l.gate)

	select {
	case err := <-done:
		if !errors.Is(err, ErrDead) {
			t.Fatalf("iteration %d: open-ack err = %v, want ErrDead — the begin never direct-commits, so only an error reply wins on a dead link", i, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("iteration %d: open-ack leg did not return after the gate opened", i)
	}
	if got := len(l.countWire()); got != 1 {
		t.Fatalf("iteration %d: open-ack leg put %d frames on the wire, want 1 (the begin request only — zero payload frames)", i, got)
	}
}
