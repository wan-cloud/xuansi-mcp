package main

// detachleak_test.go — host-side tests for the detach-leak scenario:
// the pure parsers (the PSRAM figure, the ring-log drop lines, the
// report JSON) and — the load-bearing one — the single-threaded aux
// round itself, driven end-to-end over net.Pipe against a REAL Noise
// responder (the flynn library, the product's frozen handshake shape)
// with a scripted uplink lane: hello grants the controller, the open
// acks {streaming}, each frame acks {received}, the frame that reaches
// the total replies the commit. No board contact anywhere.

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	noise "github.com/flynn/noise"
	msgpack "github.com/vmihailenco/msgpack/v5"

	"xuansi/internal/replclient"
)

// scriptedBoard runs the responder side over one end of a connection:
// the real Noise NNpsk2 handshake (the product's prologue/psk_id —
// single-sourced through replclient's exported constants), then the
// frame loop answering the aux pump exactly as the fw's uplink lane
// does. helloRole overrides the hello reply's role (the wrong-role
// negative test). total is the upload's byte count.
func scriptedBoard(t *testing.T, conn net.Conn, psk [32]byte, total int, helloRole string, commitWritten chan<- struct{}) {
	t.Helper()
	go func() {
		defer conn.Close()
		hs, err := noise.NewHandshakeState(noise.Config{
			CipherSuite:           noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256),
			Pattern:               noise.HandshakeNN,
			Initiator:             false,
			Prologue:              replclient.NoisePrologueFor(replclient.PSKID(psk)),
			PresharedKey:          psk[:],
			PresharedKeyPlacement: 2,
		})
		if err != nil {
			t.Errorf("scripted board: hs init: %v", err)
			return
		}
		// message 1: [u16 BE 48][48B]
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			t.Errorf("scripted board: read msg1 header: %v", err)
			return
		}
		if n := int(binary.BigEndian.Uint16(hdr[:])); n != 48 {
			t.Errorf("scripted board: msg1 length %d, want 48", n)
			return
		}
		m1 := make([]byte, 48)
		if _, err := io.ReadFull(conn, m1); err != nil {
			t.Errorf("scripted board: read msg1: %v", err)
			return
		}
		if _, _, _, err := hs.ReadMessage(nil, m1); err != nil {
			t.Errorf("scripted board: process msg1: %v", err)
			return
		}
		m2, csIR, csRI, err := hs.WriteMessage(nil, nil)
		if err != nil {
			t.Errorf("scripted board: write msg2: %v", err)
			return
		}
		wire2 := make([]byte, 2+len(m2))
		binary.BigEndian.PutUint16(wire2, uint16(len(m2)))
		copy(wire2[2:], m2)
		if _, err := conn.Write(wire2); err != nil {
			t.Errorf("scripted board: send msg2: %v", err)
			return
		}
		tx, rx := csRI, csIR // responder -> initiator, initiator -> responder

		writeTransport := func(plain []byte) error {
			ct, err := tx.Encrypt(nil, nil, plain)
			if err != nil {
				return err
			}
			wire := make([]byte, 2+len(ct))
			binary.BigEndian.PutUint16(wire, uint16(len(ct)))
			copy(wire[2:], ct)
			_, err = conn.Write(wire)
			return err
		}
		reply := func(id int64, result map[string]any) error {
			payload, err := msgpack.Marshal(map[string]any{"op": "reply", "id": id, "result": result})
			if err != nil {
				return err
			}
			f, err := ctrlFrame(payload)
			if err != nil {
				return err
			}
			return writeTransport(f)
		}

		var acc []byte // decrypted plaintext, parsed into board frames
		received := 0
		for {
			var th [2]byte
			if _, err := io.ReadFull(conn, th[:]); err != nil {
				return // the aux closed — normal teardown
			}
			n := int(binary.BigEndian.Uint16(th[:]))
			if n < 16 {
				t.Errorf("scripted board: transport frame length %d under the 16 minimum", n)
				return
			}
			ct := make([]byte, n)
			if _, err := io.ReadFull(conn, ct); err != nil {
				t.Errorf("scripted board: transport read: %v", err)
				return
			}
			pt, err := rx.Decrypt(nil, nil, ct)
			if err != nil {
				t.Errorf("scripted board: decrypt: %v", err)
				return
			}
			acc = append(acc, pt...)
			for len(acc) >= 5 {
				ln := int(binary.BigEndian.Uint32(acc[:4]))
				if len(acc) < 4+ln {
					break // frame still arriving
				}
				frame, rest := acc[4:4+ln], acc[4+ln:]
				typ, body := frame[0], frame[1:]
				acc = rest
				if typ == 0x02 {
					// one uplink data frame: [ch][u32 seq][payload]
					received += len(body) - 5
					if received > total {
						t.Errorf("scripted board: received %d over the %d total", received, total)
						return
					}
					if received == total {
						if err := reply(2, map[string]any{"committed": true, "len": int64(total), "sha_ok": true}); err != nil {
							t.Errorf("scripted board: commit write: %v", err)
							return
						}
						commitWritten <- struct{}{}
						// the park: EOF is the aux's instant close —
						// any further byte indicts the close timing.
						leftover, _ := io.ReadAll(conn)
						if len(leftover) > 0 {
							t.Errorf("scripted board: %d bytes followed the commit reply (the close must be the aux's next op)", len(leftover))
						}
						return
					}
					if err := reply(2, map[string]any{"received": int64(received)}); err != nil {
						t.Errorf("scripted board: ack write: %v", err)
						return
					}
					continue
				}
				var msg map[string]any
				msg, derr := decodeBoardMsg(body)
				if derr != nil {
					t.Errorf("scripted board: decode request: %v", derr)
					return
				}
				id, _ := msg["id"].(int64)
				op, _ := msg["op"].(string)
				switch op {
				case "hello":
					if err := reply(id, map[string]any{"role": helloRole, "protocol_ver": int64(11)}); err != nil {
						t.Errorf("scripted board: hello reply: %v", err)
						return
					}
				case "fs.stream_write":
					if err := reply(id, map[string]any{"streaming": true}); err != nil {
						t.Errorf("scripted board: open reply: %v", err)
						return
					}
				default:
					t.Errorf("scripted board: unexpected op %q", op)
					return
				}
			}
		}
	}()
}

func TestAuxRoundCommitThenInstantClose(t *testing.T) {
	psk, err := replclient.DerivePSK(fakeMaster)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, dtUploadBytes)
	for i := range data {
		data[i] = byte(i*29 + 7)
	}

	a, b := net.Pipe()
	commitWritten := make(chan struct{}, 1)
	scriptedBoard(t, b, psk, len(data), "controller", commitWritten)

	dial := func() (net.Conn, error) { return a, nil }
	st := runAuxRound(dial, psk, data, dtPath, sha256Hex(data), replclient.DialOpts{HandshakeTimeout: 6 * time.Second})
	if !st.hit {
		t.Fatalf("aux round did not hit: %s", st.reason)
	}
	if st.received != int64(len(data)) {
		t.Fatalf("commit len = %d, want %d", st.received, len(data))
	}
	select {
	case <-commitWritten:
	case <-time.After(5 * time.Second):
		t.Fatal("the scripted board never wrote the commit reply")
	}
	// the aux closed its end — and the FIN IS the trigger of the race,
	// so "closed" must be proven, not "the read stopped": a deadline
	// error here means the close never happened (the mutation this
	// assertion guards against — dropping link.Close() from the commit
	// path — would otherwise still report a hit on every round while
	// the scripted board hangs in its leftover drain). A locally closed
	// net.Pipe end reads io.ErrClosedPipe; a remote close reads io.EOF;
	// a still-open pipe reads only the deadline.
	a.SetDeadline(time.Now().Add(2 * time.Second))
	_, rerr := a.Read(make([]byte, 16))
	if rerr == nil || errors.Is(rerr, os.ErrDeadlineExceeded) {
		t.Fatalf("the aux side must be CLOSED after the hit (the close is the race's trigger): read err = %v — a deadline here means the close never happened", rerr)
	}
}

func TestAuxRoundRefusedWhenNotController(t *testing.T) {
	psk, err := replclient.DerivePSK(fakeMaster)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 1024)
	a, b := net.Pipe()
	commitWritten := make(chan struct{}, 1)
	scriptedBoard(t, b, psk, len(data), "observer", commitWritten)

	st := runAuxRound(func() (net.Conn, error) { return a, nil }, psk, data, dtPath, sha256Hex(data), replclient.DialOpts{})
	if st.hit || st.reason == "" {
		t.Fatalf("the aux round must fail when the hello role is not controller: %+v", st)
	}
	if !strings.Contains(st.reason, "want controller") {
		t.Fatalf("the failure names the role problem: %q", st.reason)
	}
}

func TestPSRAMKBOf(t *testing.T) {
	cases := []struct {
		name string
		hi   *replclient.HelloInfo
		want int64
		ok   bool
	}{
		{"int64 figure", &replclient.HelloInfo{Heap: map[string]any{"psram_free_kb": int64(2867)}}, 2867, true},
		{"float64 figure", &replclient.HelloInfo{Heap: map[string]any{"psram_free_kb": float64(2048)}}, 2048, true},
		{"missing key", &replclient.HelloInfo{Heap: map[string]any{"internal_free_kb": int64(90)}}, 0, false},
		{"no heap map", &replclient.HelloInfo{}, 0, false},
		{"nil hello", nil, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := psramKBOf(tc.hi)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("psramKBOf = (%d, %v), want (%d, %v)", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestInWindowDropLines(t *testing.T) {
	lines := []string{
		"[12] t=110ms tcp: conn accepted (n=1)",
		"[13] t=112ms noise: handshake ok (2 ms)",
		"[14] t=900ms repl: uplink stream dropped (detach: /lua/dtleak.tmp at 131072/196608 — .part residual)", // mid-upload detach: a drop, not a hit
		"[15] t=950ms repl: uplink stream dropped (detach: /lua/dtleak.tmp at 196608/196608 — .part residual)", // the in-window hit
		"[16] t=1000ms tcp: conn closed (n=1)",
		"[17] t=1200ms repl: uplink stream dropped (fatal: /lua/dtleak.tmp at 65526/196608)", // another why: counted as a drop
	}
	hits, drops := inWindowDropLines(lines, dtUploadBytes)
	if hits != 1 || drops != 3 {
		t.Fatalf("hits=%d drops=%d, want 1/3", hits, drops)
	}
	// the fw's ring line carries an em-dash; the matcher must not care
	hits2, drops2 := inWindowDropLines([]string{"repl: uplink stream dropped (detach: /x at 100/100 anything)"}, 100)
	if hits2 != 1 || drops2 != 1 {
		t.Fatalf("minimal line: hits=%d drops=%d, want 1/1", hits2, drops2)
	}
	if hits, drops := inWindowDropLines(nil, dtUploadBytes); hits != 0 || drops != 0 {
		t.Fatalf("no lines: hits=%d drops=%d", hits, drops)
	}
}

func TestDetachReportJSON(t *testing.T) {
	rep := detachReport{
		Scenario:      "detachleak",
		Started:       "2026-12-23T12:00:00+08:00",
		Board:         "192.0.2.10:7777",
		Rounds:        5,
		UploadBytes:   dtUploadBytes,
		PSRAMBeforeKB: 2867,
		PSRAMAfterKB:  2855,
		DeltaKB:       -12,
		BudgetKB:      64,
		DropLines:     1,
		InWindowHits:  1,
		HitRate:       "1/5",
		RoundsDetail: []detachRound{
			{Index: 1, AuxHit: true, Retake: true, Detail: "yield=true aux commit-close=true"},
		},
		Legs: []legRecord{
			{Name: "detach-sequence", Pass: true, Detail: "5/5 rounds reproduced"},
			{Name: "psram-delta", Pass: true, Detail: "delta -12KB within +-64KB"},
		},
		Verdict: "PASS",
	}
	b, err := json.Marshal(&rep)
	if err != nil {
		t.Fatal(err)
	}
	var back detachReport
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.DeltaKB != -12 || back.HitRate != "1/5" || len(back.RoundsDetail) != 1 || len(back.Legs) != 2 {
		t.Fatalf("round-trip lost fields: %#v", back)
	}
	if back.RoundsDetail[0].AuxHit != true || back.Legs[1].Name != "psram-delta" {
		t.Fatalf("nested records lost: %#v", back)
	}
	if strings.Contains(string(b), strings.Repeat("42", 32)) {
		t.Fatal("the JSON must never carry master key material")
	}
}

// the aux round's own wire shape: the uplink frames the pump writes
// are the frozen 65526-payload frames (dtChunk), checked against the
// production constant.
func TestAuxChunkBound(t *testing.T) {
	if dtChunk != 65526 {
		t.Fatalf("dtChunk = %d, want the fw case's 65526 (XS_FILE_MAX)", dtChunk)
	}
	// 192KB slices into 65526*3 + 30 — the 4-frame pump shape
	remaining := dtUploadBytes
	frames := 0
	for remaining > 0 {
		end := dtChunk
		if end > remaining {
			end = remaining
		}
		remaining -= end
		frames++
	}
	if frames != 4 {
		t.Fatalf("192KB pumps %d frames, want 4 (65526 x3 + 30)", frames)
	}
}
