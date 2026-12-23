package main

// detachleak.go — the uplink detach-leak race, migrated from the fw
// vector suite (uplink.commit-detach-heap) to the daemon HIL: any
// relay's hand-off latency masks the µs race, so the migrated leg
// keeps the original's shape — ONE connection, ONE
// thread, no router — with the Noise channel underneath (NewNoiseLink
// directly; the AEAD per-frame cost is µs-class). Per round: the main
// connection yields (observer hello), the single-threaded Noise link
// takes the controller slot, an ack-paced 192KB upload runs, and the
// link is Close()d the instant the commit reply's bytes land — the FIN
// races the board's writer-completion bookkeeping, exactly the window
// the fw case pinned — then the main connection re-takes the slot.
// After N rounds the PSRAM delta must stay within the budget; the
// in-window detach hit-rate is recorded as observed (the fw case's
// pre-fix observable was -256KB per hit; post-fix the drop is reclaimed
// by design, so the hit-rate rides the ring log's detach drop lines).

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"xuansi/internal/replclient"
)

// detachOpts carries the scenario's command-line facts.
type detachOpts struct {
	board   string
	pskfile string
	outdir  string
	rounds  int
}

const (
	// dtUploadBytes is the per-round upload size — the fw case's own
	// 192KB figure.
	dtUploadBytes = 192 * 1024
	// dtBudgetKB is the post-run PSRAM delta budget.
	dtBudgetKB = 64
	// dtPath is the uploaded file's path on the board (removed at the end).
	dtPath = "/lua/dtleak.tmp"
	// dtChunk is the per-frame payload bound — the fw case's own 65526
	// (XS_FILE_MAX); the Noise link splits it into its own transport
	// chunks underneath, the byte stream is what the board sees.
	dtChunk = 65526
)

// auxStats is one aux round's outcome.
type auxStats struct {
	hit      bool   // the commit reply landed and the link closed on it
	reason   string // "" when hit; the failure detail otherwise
	received int64  // the board's byte account at the commit
}

// runAuxRound is the migrated raw leg: dial, handshake via NewNoiseLink
// (the initiator side, single-sourced — never re-implemented here),
// hello as the new controller, the ack-paced upload, and Close() the
// instant the commit reply's bytes land. dial is the seam the
// host-side test rides (net.Pipe); production dials the board raw.
func runAuxRound(dial func() (net.Conn, error), psk [32]byte, data []byte, path, sha string, o replclient.DialOpts) auxStats {
	fail := func(why string) auxStats { return auxStats{reason: why} }

	conn, err := dial()
	if err != nil {
		return fail("aux dial: " + err.Error())
	}
	link, err := replclient.NewNoiseLink(conn, psk, o)
	if err != nil {
		conn.Close()
		return fail("aux noise handshake: " + err.Error())
	}
	// armRead bounds every reply wait: a wedged board ends the round
	// honestly instead of hanging the scenario (the fw case's own 15s
	// recv deadline, mirrored).
	armRead := func() {
		conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	}
	writeReq := func(op string, id int64, args map[string]any) error {
		payload, err := requestPayload(op, id, args)
		if err != nil {
			return err
		}
		f, err := ctrlFrame(payload)
		if err != nil {
			return err
		}
		_, err = link.Write(f)
		return err
	}
	readReply := func(id int64) (map[string]any, error) {
		armRead()
		_, body, err := nextFrame(link)
		if err != nil {
			return nil, err
		}
		msg, err := decodeBoardMsg(body)
		if err != nil {
			return nil, err
		}
		if got, _ := msg["id"].(int64); got != id {
			return nil, fmt.Errorf("hil: aux reply id=%d, want %d", got, id)
		}
		if e, ok := msg["error"].(map[string]any); ok {
			return nil, fmt.Errorf("hil: aux reply error: %v", e)
		}
		return resultOf(msg), nil
	}

	// hello as the controller — the main connection yielded first.
	if err := writeReq("hello", 1, map[string]any{"client": "dtleak-aux"}); err != nil {
		link.Close()
		return fail("aux hello write: " + err.Error())
	}
	res, err := readReply(1)
	if err != nil {
		link.Close()
		return fail("aux hello: " + err.Error())
	}
	if role, _ := res["role"].(string); role != "controller" {
		link.Close()
		return fail(fmt.Sprintf("aux hello role=%q, want controller (did the main yield?)", role))
	}

	// open the lane
	if err := writeReq("fs.stream_write", 2, map[string]any{
		"path": path, "expected_len": len(data), "sha256": sha,
	}); err != nil {
		link.Close()
		return fail("aux open write: " + err.Error())
	}
	res, err = readReply(2)
	if err != nil {
		link.Close()
		return fail("aux open: " + err.Error())
	}
	if streaming, _ := res["streaming"].(bool); !streaming {
		link.Close()
		return fail(fmt.Sprintf("aux open reply: %#v (want streaming)", res))
	}

	// the ack-paced pump: one un-acked frame on the wire at a time.
	sent := 0
	seq := uint32(0)
	for sent < len(data) {
		end := sent + dtChunk
		if end > len(data) {
			end = len(data)
		}
		if _, err := link.Write(uplinkFrame(seq, data[sent:end])); err != nil {
			link.Close()
			return fail(fmt.Sprintf("aux pump @%dB: %v", sent, err))
		}
		sent = end
		seq++
		armRead()
		_, body, rerr := nextFrame(link)
		if rerr != nil {
			link.Close()
			return fail(fmt.Sprintf("aux frame reply @%dB: %v", sent, rerr))
		}
		// the fw case's own tightness: the bytes just landed — if this
		// is the commit, close NOW, before any further work.
		if bytesIndex(body, "committed") {
			link.Close()
			msg, derr := decodeBoardMsg(body)
			if derr != nil {
				return fail("aux commit decode: " + derr.Error())
			}
			cres := resultOf(msg)
			got, _ := cres["len"].(int64)
			return auxStats{hit: true, received: got}
		}
		msg, derr := decodeBoardMsg(body)
		if derr != nil {
			link.Close()
			return fail("aux ack decode: " + derr.Error())
		}
		ares := resultOf(msg)
		got, _ := ares["received"].(int64)
		if got != int64(sent) {
			link.Close()
			return fail(fmt.Sprintf("aux ack received=%d, want %d", got, sent))
		}
	}
	link.Close()
	return fail("frames exhausted without a commit reply")
}

// bytesIndex reports whether the needle appears in the frame body —
// the pre-decode commit sniff (the fw case scanned the reply bytes the
// same way before closing).
func bytesIndex(b []byte, needle string) bool {
	return len(needle) > 0 && strings.Contains(string(b), needle)
}

// psramKBOf reads hello's heap.psram_free_kb — the same heap face the
// fw case's probe read (hello -> heap -> psram_free_kb).
func psramKBOf(hi *replclient.HelloInfo) (int64, bool) {
	if hi == nil || hi.Heap == nil {
		return 0, false
	}
	switch v := hi.Heap["psram_free_kb"].(type) {
	case int64:
		return v, true
	case float64:
		return int64(v), true
	}
	return 0, false
}

// dropAtRe matches the fw's detach drop line account: "uplink stream
// dropped (detach: <path> at <received>/<expected> ...)" — an in-window
// detach shows received == expected (the writer had converged while
// the residual receive state was still live when the FIN landed).
var dropAtRe = regexp.MustCompile(`uplink stream dropped \([^)]* at (\d+)/(\d+)`)

// inWindowDropLines walks the ring log lines and counts the detach
// drop lines: drops overall, and the in-window hits where the board's
// account had already reached the full upload.
func inWindowDropLines(lines []string, expected int) (hits, drops int) {
	for _, ln := range lines {
		m := dropAtRe.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		drops++
		got, _ := strconv.ParseInt(m[1], 10, 64)
		want, _ := strconv.ParseInt(m[2], 10, 64)
		if want == int64(expected) && got == want {
			hits++
		}
	}
	return hits, drops
}

// detachRound is one round's record.
type detachRound struct {
	Index  int    `json:"round"`
	OK     bool   `json:"ok"`
	AuxHit bool   `json:"aux_commit_close"`
	Retake bool   `json:"main_retook"`
	Detail string `json:"detail,omitempty"`
}

// detachReport is the scenario's JSON evidence shape.
type detachReport struct {
	Scenario      string        `json:"scenario"`
	Started       string        `json:"started"`
	Board         string        `json:"board"`
	Rounds        int           `json:"rounds"`
	UploadBytes   int           `json:"upload_bytes"`
	PSRAMBeforeKB int64         `json:"psram_free_kb_before"`
	PSRAMAfterKB  int64         `json:"psram_free_kb_after"`
	DeltaKB       int64         `json:"delta_kb"`
	BudgetKB      int64         `json:"budget_kb"`
	DropLines     int           `json:"detach_drop_lines"`
	InWindowHits  int           `json:"in_window_hits"`
	HitRate       string        `json:"hit_rate"`
	RoundsDetail  []detachRound `json:"rounds_detail"`
	Legs          []legRecord   `json:"legs"`
	Verdict       string        `json:"verdict"`
}

// detachRun is one scenario execution's state.
type detachRun struct {
	h     *harness
	opts  detachOpts
	psk   [32]byte
	legs  []legRecord
	round []detachRound
}

func (r *detachRun) leg(name string, pass bool, detail string) {
	fmt.Println(verdictLine(pass, name, detail))
	r.legs = append(r.legs, legRecord{Name: name, Pass: pass, Detail: asciiLine(detail)})
	if pass {
		r.h.pass++
	} else {
		r.h.fail++
		r.h.failures = append(r.h.failures, name)
	}
}

func runDetachLeak(o detachOpts) int {
	h := &harness{}
	if o.board == "" {
		return envMissing(h, "detachleak", "-board", "the board's TCP endpoint, ip:port")
	}
	if o.pskfile == "" {
		return envMissing(h, "detachleak", "-pskfile", "the 64-hex master key file")
	}
	if o.rounds <= 0 {
		h.check(false, fmt.Sprintf("-rounds %d is not positive", o.rounds))
		return h.finish("detachleak")
	}
	master, err := readPSKMaster(o.pskfile)
	if err != nil {
		h.check(false, err.Error())
		return h.finish("detachleak")
	}
	psk, err := replclient.DerivePSK(master[:])
	clear(master[:])
	if err != nil {
		h.check(false, "DerivePSK: "+err.Error())
		return h.finish("detachleak")
	}

	r := &detachRun{h: h, opts: o, psk: psk}
	started := time.Now()
	fmt.Printf("=== uplink detach-leak HIL (migrated from the fw vector suite) - %s ===\n", started.Format(time.RFC3339))
	fmt.Printf("board: %s  pskfile: %s (the value never travels)  rounds: %d\n", o.board, o.pskfile, o.rounds)
	fmt.Printf("per round: main yields -> single-threaded Noise link takes controller -> %dKB ack-paced upload -> commit-reply-then-instant-close -> main re-takes\n", dtUploadBytes/1024)

	ctx := context.Background()
	dialOpts := replclient.DialOpts{Log: dialLog, HandshakeTimeout: 6 * time.Second}
	provider := func(string) ([32]byte, error) { return psk, nil }
	data := make([]byte, dtUploadBytes)
	for i := range data {
		data[i] = byte(i*29 + 7)
	}
	sha := sha256Hex(data)

	main, hi, err := dialNoiseClient(o.board, dialOpts, "dtleak-heap", provider)
	if err != nil {
		r.leg("detach-sequence", false, "initial dial: "+err.Error())
		return r.finish(started, 0, 0, 0, 0, 0)
	}
	logHello("main", hi)
	heap0, okHeap := psramKBOf(hi)
	if !okHeap {
		main.Close()
		r.leg("psram-delta", false, "hello carries no heap.psram_free_kb figure")
		return r.finish(started, 0, 0, 0, 0, 0)
	}
	r.h.note("heap0: psram_free=%dKB", heap0)

	retake := func() (*replclient.Client, bool) {
		for i := 0; i < 10; i++ {
			if main != nil && !main.Dead() {
				mhi, merr := main.Hello(false, "dtleak-main")
				role := ""
				if mhi != nil {
					role = mhi.Role
				}
				if merr == nil && role == "controller" {
					return main, true
				}
				r.h.note("re-take %d: role=%q err=%v", i+1, role, merr)
			} else {
				if main != nil {
					main.Close()
				}
				var mhi *replclient.HelloInfo
				var cerr error
				main, mhi, cerr = dialNoiseClient(o.board, dialOpts, "dtleak-main", provider)
				if cerr != nil {
					r.h.note("re-take %d: fresh dial: %v", i+1, cerr)
					continue
				}
				if mhi.Role != "controller" {
					r.h.note("re-take %d: fresh dial role=%q", i+1, mhi.Role)
					continue
				}
				return main, true
			}
			time.Sleep(300 * time.Millisecond)
		}
		return main, false
	}

	roundsOK := true
	for i := 0; i < o.rounds; i++ {
		// the yield: the main connection demotes itself to observer
		var yhi *replclient.HelloInfo
		var yerr error
		if main != nil {
			yhi, yerr = main.Hello(true, "dtleak-main")
		} else {
			yerr = fmt.Errorf("the main connection is gone")
		}
		yielded := yerr == nil && yhi != nil && yhi.Role == "observer"
		if !yielded {
			role := ""
			if yhi != nil {
				role = yhi.Role
			}
			r.h.note("round %d yield: role=%q err=%v", i+1, role, yerr)
		}

		st := runAuxRound(func() (net.Conn, error) {
			d := net.Dialer{Timeout: 10 * time.Second}
			return d.Dial("tcp", o.board)
		}, psk, data, dtPath, sha, dialOpts)

		var retook bool
		main, retook = retake()
		if st.hit && st.received != int64(len(data)) {
			r.h.note("round %d: commit len=%d, want %d", i+1, st.received, len(data))
		}
		ok := yielded && st.hit && retook && st.received == int64(len(data))
		roundsOK = roundsOK && ok
		det := fmt.Sprintf("yield=%v aux commit-close=%v (len %d/%d) re-take=%v", yielded, st.hit, st.received, len(data), retook)
		if st.reason != "" {
			det += " aux: " + st.reason
		}
		r.round = append(r.round, detachRound{Index: i + 1, OK: ok, AuxHit: st.hit, Retake: retook, Detail: det})
		r.h.note("round %d: %s", i+1, det)
	}

	// the final heap figure and the hit-rate account from the ring log
	var heap1 int64
	okHeap1 := false
	var lines []string
	if main != nil {
		fhi, ferr := main.Hello(false, "dtleak-heap")
		heap1, okHeap1 = psramKBOf(fhi)
		if ferr != nil || !okHeap1 {
			r.h.note("final heap probe: err=%v ok=%v", ferr, okHeap1)
		}
		if res, lerr := main.Op(ctx, "log.read", map[string]any{"tail": 128}); lerr == nil {
			if arr, ok := res["lines"].([]any); ok {
				for _, e := range arr {
					if s, ok := e.(string); ok {
						lines = append(lines, s)
					}
				}
			}
		} else {
			r.h.note("log.read: %v", lerr)
		}
		main.Op(ctx, "fs.rm", map[string]any{"path": dtPath})
		main.Close()
	} else {
		r.h.note("the main connection is gone — no final heap/log probes")
	}
	hits, drops := inWindowDropLines(lines, dtUploadBytes)

	delta := heap1 - heap0
	r.leg("detach-sequence", roundsOK,
		fmt.Sprintf("%d/%d rounds reproduced the trigger sequence (yield, aux controller, %dKB commit, instant close, re-take); in-window detach hits %d/%d, drop lines %d",
			countRounds(r.round), o.rounds, dtUploadBytes/1024, hits, o.rounds, drops))
	r.leg("psram-delta", okHeap && okHeap1 && delta >= -dtBudgetKB && delta <= dtBudgetKB,
		fmt.Sprintf("psram_free %dKB -> %dKB (delta %dKB, budget +/-%dKB) after %d rounds", heap0, heap1, delta, dtBudgetKB, o.rounds))
	return r.finish(started, heap0, heap1, hits, drops, delta)
}

func countRounds(rounds []detachRound) int {
	n := 0
	for _, d := range rounds {
		if d.OK {
			n++
		}
	}
	return n
}

// dialNoiseClient dials a full routed Noise client and hellos it (the
// detachleak main connection).
func dialNoiseClient(board string, o replclient.DialOpts, name string, psk replclient.PSKProvider) (*replclient.Client, *replclient.HelloInfo, error) {
	c, err := replclient.DialTCPNoise(board, o, name, psk)
	if err != nil {
		return nil, nil, err
	}
	hi, err := c.Hello(false, name)
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	return c, hi, nil
}

func (r *detachRun) finish(started time.Time, heap0, heap1 int64, hits, drops int, delta int64) int {
	code := r.h.finish("detachleak")
	verdict := "FAIL"
	if r.h.fail == 0 {
		verdict = "PASS"
	}
	rep := detachReport{
		Scenario:      "detachleak",
		Started:       started.Format(time.RFC3339),
		Board:         r.opts.board,
		Rounds:        r.opts.rounds,
		UploadBytes:   dtUploadBytes,
		PSRAMBeforeKB: heap0,
		PSRAMAfterKB:  heap1,
		DeltaKB:       delta,
		BudgetKB:      dtBudgetKB,
		DropLines:     drops,
		InWindowHits:  hits,
		HitRate:       fmt.Sprintf("%d/%d", hits, r.opts.rounds),
		RoundsDetail:  r.round,
		Legs:          r.legs,
		Verdict:       verdict,
	}
	writeJSONReport(r.opts.outdir, "detachleak", &rep)
	fmt.Printf("VERDICT: %s\n", verdict)
	return code
}
