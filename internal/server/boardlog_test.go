package server

// boardlog_test.go — the per-board log store (boardlog.go): the line
// parser, the multi-page sync's cursor discipline (no gaps, no dups),
// reboot detection (epoch change rewinds to idx 0, previous boot's
// history preserved), daemon-restart dedup (cursor seeded from the
// last persisted line), rotation across the two generations, the
// query filters — then the RPC faces over a real server: board_logs'
// warm sync (zero extra dials), the offline post-mortem mac6 path,
// the non-fatal sync error, the background loop + the tap's wake
// channel, and the clean shutdown under the loop's goroutine.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xuansi/internal/board"
	"xuansi/internal/discover"
	"xuansi/internal/replclient"
	"xuansi/internal/testutil"
)

// ---------------------------------------------------------------------------
// the line parser

func TestParseBoardLogLine(t *testing.T) {
	cases := []struct {
		raw     string
		idx, ms int64
		text    string
	}{
		{raw: "[12] t=3456ms boot: reset=software", idx: 12, ms: 3456, text: "boot: reset=software"},
		{raw: "[0] t=0ms boot: first line", idx: 0, ms: 0, text: "boot: first line"},
		{raw: "[3] t=45ms", idx: 3, ms: 45, text: ""},
		// legacy fw / torn shapes: unparsed, never a failure
		{raw: "plain legacy line", idx: -1, ms: -1, text: "plain legacy line"},
		{raw: "[12 no closing bracket", idx: -1, ms: -1, text: "[12 no closing bracket"},
		{raw: "[x] t=1ms bad idx", idx: -1, ms: -1, text: "[x] t=1ms bad idx"},
		{raw: "[12] t=badms text", idx: -1, ms: -1, text: "[12] t=badms text"},
		{raw: "[12] t=99 no-ms-unit", idx: -1, ms: -1, text: "[12] t=99 no-ms-unit"},
		{raw: "", idx: -1, ms: -1, text: ""},
	}
	for _, c := range cases {
		idx, ms, text := parseBoardLogLine(c.raw)
		if idx != c.idx || ms != c.ms || text != c.text {
			t.Errorf("parseBoardLogLine(%q) = (%d, %d, %q), want (%d, %d, %q)",
				c.raw, idx, ms, text, c.idx, c.ms, c.text)
		}
	}
}

// ---------------------------------------------------------------------------
// the store: multi-page sync, reboot, restart dedup, rotation, query

// logStoreEnv is the store-level unit seam: a bare Server whose only
// live faces are boardLogs and the (empty, in-memory) seat-window
// store (syncBoardLogs consults both — the window gate reads
// bootSeen/noteContact through the zero-value maps, safe reads), plus
// a scripted fake controller.
func logStoreEnv(t *testing.T) (*Server, *daemonBoard, *fakeCtl) {
	t.Helper()
	windows, err := NewSeatWindowStore("", nil)
	if err != nil {
		t.Fatalf("seat window store: %v", err)
	}
	s := &Server{
		boardLogs:   NewBoardLogStore(t.TempDir(), 0),
		logSyncWake: make(chan string, 16),
		seatWindows: windows,
		logf:        func(string, ...any) {},
	}
	db := &daemonBoard{}
	s.mu.Lock()
	db.bootSeen = &bootSight{epoch: 7}
	s.mu.Unlock()
	return s, db, newFakeCtl()
}

// scriptRing scripts log.read over a line ring: each since maps to a
// page of lines (fw shape "[i] t=Nms text") plus the post-page cursor.
func scriptRing(f *fakeCtl, pages map[int64][]string, nexts map[int64]int64) {
	f.on("log.read", func(args map[string]any) (map[string]any, *replclient.OpError) {
		since, _ := args["since"].(int64)
		return map[string]any{"lines": toAny(pages[since]), "next": nexts[since]}, nil
	})
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// TestBoardLogSyncPagesDrainTheRing: since=0 → page one, cursor
// advances → page two → the empty page stops the loop — five entries
// on disk, idx 0..4 contiguous, exactly three log.read calls with
// sinces 0, 2, 5.
func TestBoardLogSyncPagesDrainTheRing(t *testing.T) {
	s, db, f := logStoreEnv(t)
	scriptRing(f,
		map[int64][]string{
			0: {"[0] t=10ms boot: reset=software", "[1] t=20ms wifi: up"},
			2: {"[2] t=30ms lua: session ready", "[3] t=40ms job: queued", "[4] t=50ms idle"},
		},
		map[int64]int64{0: 2, 2: 5},
	)
	n, err := s.syncBoardLogs(context.Background(), "d75884", db, f)
	if err != nil {
		t.Fatalf("syncBoardLogs: %v", err)
	}
	if n != 5 {
		t.Fatalf("written = %d, want 5", n)
	}
	var reads []int64
	for _, c := range f.got() {
		if c.op == "log.read" {
			reads = append(reads, c.args["since"].(int64))
		}
	}
	if len(reads) != 3 || reads[0] != 0 || reads[1] != 2 || reads[2] != 5 {
		t.Fatalf("log.read sinces = %v, want [0 2 5]", reads)
	}
	out, err := s.boardLogs.Query("d75884", BoardLogQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 5 || out.TotalMatched != 5 {
		t.Fatalf("entries = %d (total %d), want 5/5", len(out.Entries), out.TotalMatched)
	}
	for i, e := range out.Entries {
		if e.Idx != int64(i) {
			t.Fatalf("entry %d has idx %d — a gap or a dup landed", i, e.Idx)
		}
		if e.BootEpoch != 7 {
			t.Fatalf("entry %d epoch = %d, want 7", i, e.BootEpoch)
		}
	}
}

// TestBoardLogRebootResetsCursorKeepsHistory: the epoch change rewinds
// the cursor to idx 0 (the new boot's whole history is captured) while
// the previous boot's entries stay on disk; the boot_epoch filter
// slices the two boots apart.
func TestBoardLogRebootResetsCursorKeepsHistory(t *testing.T) {
	s, db, f := logStoreEnv(t)
	// one board, two boots: since 0 answers whichever boot is current
	epoch := int64(7) // read only inside f.Op, which runs on the caller's goroutine
	f.on("log.read", func(args map[string]any) (map[string]any, *replclient.OpError) {
		since, _ := args["since"].(int64)
		if since != 0 {
			return map[string]any{"lines": []any{}, "next": int64(0)}, nil
		}
		if epoch == 7 {
			return map[string]any{"lines": toAny([]string{"[0] t=1ms boot: A", "[1] t=2ms run: A"}), "next": int64(2)}, nil
		}
		return map[string]any{"lines": toAny([]string{"[0] t=1ms boot: B", "[1] t=2ms run: B", "[2] t=3ms run: B"}), "next": int64(3)}, nil
	})
	if _, err := s.syncBoardLogs(context.Background(), "d75884", db, f); err != nil {
		t.Fatal(err)
	}
	// the board rebooted: epoch 7 → 8
	epoch = 8
	s.mu.Lock()
	db.bootSeen = &bootSight{epoch: 8}
	s.mu.Unlock()
	if since := s.boardLogs.CursorFor("d75884", 8); since != 0 {
		t.Fatalf("cursor after reboot = %d, want 0", since)
	}
	if _, err := s.syncBoardLogs(context.Background(), "d75884", db, f); err != nil {
		t.Fatal(err)
	}
	out, err := s.boardLogs.Query("d75884", BoardLogQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 5 || out.TotalMatched != 5 {
		t.Fatalf("entries = %d, want 5 (both boots' history preserved)", len(out.Entries))
	}
	oldBoot, newBoot := uint64(7), uint64(8)
	bo, _ := s.boardLogs.Query("d75884", BoardLogQuery{BootEpoch: &oldBoot})
	bn, _ := s.boardLogs.Query("d75884", BoardLogQuery{BootEpoch: &newBoot})
	if len(bo.Entries) != 2 || len(bn.Entries) != 3 {
		t.Fatalf("boot slices = %d/%d, want 2/3", len(bo.Entries), len(bn.Entries))
	}
	// chronological across the boot boundary: the new boot's lines
	// follow the old boot's on disk
	if bo.Entries[0].Text != "boot: A" || bn.Entries[0].Text != "boot: B" {
		t.Fatalf("boot slice order: %q / %q", bo.Entries[0].Text, bn.Entries[0].Text)
	}
}

// TestBoardLogDaemonRestartDedup: a fresh store over the same
// directory seeds the cursor from the last persisted line of the SAME
// boot — the re-offered page (a board whose ring still holds line 2)
// writes only the unseen tail, zero duplicates.
func TestBoardLogDaemonRestartDedup(t *testing.T) {
	dir := t.TempDir()
	first := NewBoardLogStore(dir, 0)
	if _, err := first.AppendSync("d75884", 7,
		[]string{"[0] t=1ms a", "[1] t=2ms b", "[2] t=3ms c"}, 3, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	restarted := NewBoardLogStore(dir, 0)
	if since := restarted.CursorFor("d75884", 7); since != 3 {
		t.Fatalf("seeded cursor = %d, want 3 (last idx + 1)", since)
	}
	// the board's ring re-offers line 2 with the new tail
	n, err := restarted.AppendSync("d75884", 7,
		[]string{"[2] t=3ms c", "[3] t=4ms d", "[4] t=5ms e"}, 5, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("written = %d, want 2 (the re-offered line deduped)", n)
	}
	out, err := restarted.Query("d75884", BoardLogQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 5 {
		t.Fatalf("entries = %d, want 5 (zero duplicates)", len(out.Entries))
	}
	seen := map[int64]bool{}
	for _, e := range out.Entries {
		if seen[e.Idx] {
			t.Fatalf("duplicate idx %d on disk", e.Idx)
		}
		seen[e.Idx] = true
	}
	// a restart into a DIFFERENT boot (the board rebooted while the
	// daemon was down) seeds nothing and captures from idx 0
	other := NewBoardLogStore(dir, 0)
	if since := other.CursorFor("d75884", 9); since != 0 {
		t.Fatalf("cross-boot restart cursor = %d, want 0", since)
	}
}

// TestBoardLogLegacyUnindexedDedup: the degenerate legacy shape —
// firmware with no NVS boot counter (bootEpoch 0), no line prefixes
// (parsed idx -1), and no next cursor — re-offers its WHOLE ring
// snapshot on every sync, and the epoch/idx discipline cannot exist
// there. The store dedups the snapshot against its previous copy
// instead (tail/head line overlap): the repeated snapshot writes
// nothing, an appended line or a ring wrap writes only the new tail,
// a genuinely repeated line still lands, and a disjoint snapshot (a
// new legacy boot) lands whole. A real boot identity arriving
// afterwards retires the legacy baseline: indexed lines take over
// under the normal epoch/idx dedup, and a later legacy snapshot is a
// fresh boot again, never deduped against the retired one.
func TestBoardLogLegacyUnindexedDedup(t *testing.T) {
	dir := t.TempDir()
	s := NewBoardLogStore(dir, 0)
	now := time.Date(2026, 12, 12, 6, 0, 0, 0, time.UTC)

	// the repeated identical snapshot: first sight writes both lines,
	// the re-offer writes zero (the ring did not move)
	n, err := s.AppendSync("d75884", 0, []string{"boot ok", "wifi up"}, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("first legacy snapshot wrote %d, want 2", n)
	}
	n, err = s.AppendSync("d75884", 0, []string{"boot ok", "wifi up"}, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("repeated legacy snapshot wrote %d, want 0 (the ring did not move)", n)
	}

	// one appended line: only the new tail lands
	n, err = s.AppendSync("d75884", 0, []string{"boot ok", "wifi up", "ready"}, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("appended line wrote %d, want 1 (\"ready\")", n)
	}

	// the ring wrapped by one: the snapshot's head overlaps the
	// previous tail — only the line past the overlap lands
	n, err = s.AppendSync("d75884", 0, []string{"wifi up", "ready", "tick"}, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("ring wrap by one wrote %d, want 1 (\"tick\")", n)
	}

	// a snapshot whose head does not overlap the previous tail lands
	// whole — and sets up the repeated-line shape
	n, err = s.AppendSync("d75884", 0, []string{"boot ok", "tick"}, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("disjoint legacy snapshot wrote %d, want 2", n)
	}

	// a genuinely repeated line past the overlap still lands (the
	// board logged it twice)
	n, err = s.AppendSync("d75884", 0, []string{"boot ok", "tick", "tick"}, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("repeated line wrote %d, want 1 (the second \"tick\" is new)", n)
	}

	// a disjoint new legacy boot lands whole
	n, err = s.AppendSync("d75884", 0, []string{"boot ok 2", "net"}, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("disjoint new legacy boot wrote %d, want 2", n)
	}

	// a real boot identity arrives: the legacy baseline is retired,
	// the indexed page lands whole under the epoch discipline...
	n, err = s.AppendSync("d75884", 7, []string{"[0] t=1ms boot: B", "[1] t=2ms run: B"}, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("first indexed page under the real epoch wrote %d, want 2", n)
	}
	n, err = s.AppendSync("d75884", 7, []string{"[0] t=1ms boot: B", "[1] t=2ms run: B"}, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("repeated indexed page wrote %d, want 0 (epoch/idx dedup)", n)
	}

	// ...and a later legacy snapshot is a fresh boot, never deduped
	// against the retired baseline (a stale baseline would write 0)
	n, err = s.AppendSync("d75884", 0, []string{"boot ok 2", "net"}, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("legacy snapshot after the real boot wrote %d, want 2 (the retired baseline must not dedup it)", n)
	}
}

// TestBoardLogLegacyWriteFailureDoesNotAdvanceBaseline: a FAILED legacy
// write must not advance the lastLegacy baseline — the re-offered
// snapshot after the failure lifts must land WHOLE, not deduped to
// zero. The failure is injected with a directory sitting exactly where
// the active file would go (os.OpenFile refuses a directory on Linux,
// macOS and Windows alike — the cross-platform blocker); a baseline
// that had wrongly advanced would swallow the retry's snapshot as a
// duplicate and answer 0.
func TestBoardLogLegacyWriteFailureDoesNotAdvanceBaseline(t *testing.T) {
	dir := t.TempDir()
	s := NewBoardLogStore(dir, 0)
	now := time.Date(2026, 12, 12, 6, 0, 0, 0, time.UTC)
	snapshot := []string{"boot line 1", "boot line 2"}

	// the blocker: a directory exactly at the active file's path
	if err := os.Mkdir(filepath.Join(dir, "aabbcc.jsonl"), 0o700); err != nil {
		t.Fatal(err)
	}
	if n, err := s.AppendSync("aabbcc", 0, snapshot, 0, now); err == nil {
		t.Fatalf("AppendSync under the blocker wrote %d entries; want the write failure", n)
	}

	// the blocker lifts and the SAME snapshot is re-offered: it must
	// land whole — the failed write advanced nothing
	if err := os.Remove(filepath.Join(dir, "aabbcc.jsonl")); err != nil {
		t.Fatal(err)
	}
	n, err := s.AppendSync("aabbcc", 0, snapshot, 0, now)
	if err != nil {
		t.Fatalf("AppendSync after the blocker: %v", err)
	}
	if n != 2 {
		t.Fatalf("the retried snapshot wrote %d, want 2 — the failed write advanced lastLegacy (the snapshot deduped to 0)", n)
	}
	out, err := s.Query("aabbcc", BoardLogQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 2 || out.Entries[0].Text != "boot line 1" || out.Entries[1].Text != "boot line 2" {
		t.Fatalf("entries = %+v, want both snapshot lines", out.Entries)
	}
}

// TestBoardLogRotationAndQueryAcrossGenerations: exceeding maxBytes
// rotates the active file onto .jsonl.1 (the previous generation
// removed first), and Query reads both generations in chronological
// order with BytesOnDisk summing them. The cap is sized at 2.5 pages
// off a measured page: pages one and two fit the active file, page
// three rotates them out together — the pair lands on .jsonl.1 and
// the disk holds all six entries across the two generations.
func TestBoardLogRotationAndQueryAcrossGenerations(t *testing.T) {
	dir := t.TempDir()
	line := func(i int) string {
		return fmt.Sprintf("[%d] t=%dms entry number %d %s", i, i*10, i, strings.Repeat("p", 40))
	}
	page := []string{line(0), line(1)}
	// measure one page's on-disk footprint with a probe store
	probe := NewBoardLogStore(t.TempDir(), 1<<30)
	if _, err := probe.AppendSync("d75884", 3, page, 2, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(probe.curPath("d75884"))
	if err != nil {
		t.Fatal(err)
	}
	s := NewBoardLogStore(dir, int64(len(b)*5/2))
	pages := [][]string{page, {line(2), line(3)}, {line(4), line(5)}}
	for i, p := range pages {
		if _, err := s.AppendSync("d75884", 3, p, uint32(2*(i+1)), time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	if fi, err := os.Stat(filepath.Join(dir, "d75884.jsonl.1")); err != nil {
		t.Fatalf("the previous generation never landed: %v", err)
	} else if fi.Size() == 0 {
		t.Fatal("the previous generation is empty — rotation did not move the old file")
	}
	out, err := s.Query("d75884", BoardLogQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 6 {
		t.Fatalf("entries across generations = %d, want 6", len(out.Entries))
	}
	for i, e := range out.Entries {
		if e.Idx != int64(i) {
			t.Fatalf("entry %d idx = %d — the generations interleaved", i, e.Idx)
		}
	}
	if out.BytesOnDisk <= 0 {
		t.Fatalf("bytes_on_disk = %d, want the sum of both generations", out.BytesOnDisk)
	}
	cur, _ := os.Stat(filepath.Join(dir, "d75884.jsonl"))
	bak, _ := os.Stat(filepath.Join(dir, "d75884.jsonl.1"))
	if out.BytesOnDisk != cur.Size()+bak.Size() {
		t.Fatalf("bytes_on_disk = %d, want %d (both generations)", out.BytesOnDisk, cur.Size()+bak.Size())
	}
}

// TestBoardLogQueryFilters: limit keeps the NEWEST entries in
// chronological order with truncated/total_matched carrying the cut;
// boot_epoch and the case-insensitive query filter; a negative limit
// is an error; a malformed trailing line (a torn write) and a long
// line are both survived.
func TestBoardLogQueryFilters(t *testing.T) {
	dir := t.TempDir()
	s := NewBoardLogStore(dir, 0)
	lines := []string{}
	for i := 0; i < 5; i++ {
		lines = append(lines, fmt.Sprintf("[%d] t=%dms boot %d: wifi scan started", i, i*10, i))
	}
	if _, err := s.AppendSync("d75884", 4, lines, 5, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	// limit: the newest 2 of 5, oldest→newest, truncated + total
	out, err := s.Query("d75884", BoardLogQuery{Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 2 || out.TotalMatched != 5 || !out.Truncated {
		t.Fatalf("limit: entries=%d total=%d truncated=%v, want 2/5/true", len(out.Entries), out.TotalMatched, out.Truncated)
	}
	if out.Entries[0].Idx != 3 || out.Entries[1].Idx != 4 {
		t.Fatalf("limit kept the wrong tail: idx %d, %d", out.Entries[0].Idx, out.Entries[1].Idx)
	}
	// a limit beyond the match count: no truncation flag
	out, _ = s.Query("d75884", BoardLogQuery{Limit: 100})
	if out.Truncated || len(out.Entries) != 5 {
		t.Fatalf("generous limit: entries=%d truncated=%v, want 5/false", len(out.Entries), out.Truncated)
	}
	// case-insensitive substring
	out, _ = s.Query("d75884", BoardLogQuery{Query: "WIFI SCAN"})
	if len(out.Entries) != 5 {
		t.Fatalf("query filter: entries=%d, want 5", len(out.Entries))
	}
	out, _ = s.Query("d75884", BoardLogQuery{Query: "no such text"})
	if len(out.Entries) != 0 || out.TotalMatched != 0 {
		t.Fatalf("query miss: entries=%d, want 0", len(out.Entries))
	}
	// boot_epoch filter
	epoch := uint64(4)
	out, _ = s.Query("d75884", BoardLogQuery{BootEpoch: &epoch})
	if len(out.Entries) != 5 {
		t.Fatalf("epoch filter: entries=%d, want 5", len(out.Entries))
	}
	other := uint64(5)
	out, _ = s.Query("d75884", BoardLogQuery{BootEpoch: &other})
	if len(out.Entries) != 0 {
		t.Fatalf("epoch miss: entries=%d, want 0", len(out.Entries))
	}
	// negative limit refuses
	if _, err := s.Query("d75884", BoardLogQuery{Limit: -1}); err == nil {
		t.Fatal("negative limit must refuse")
	}
	// limit clamps to the 1000 cap, not an error
	if _, err := s.Query("d75884", BoardLogQuery{Limit: 5000}); err != nil {
		t.Fatalf("over-cap limit should clamp, not refuse: %v", err)
	}
}

// TestBoardLogQuerySurvivesTornTailAndLongLines: a torn trailing line
// (the crash shape) is skipped honestly, and a line longer than the
// scanner's default 64KiB (but under the 1MiB cap) survives whole —
// a long ESP log line must never break the scan.
func TestBoardLogQuerySurvivesTornTailAndLongLines(t *testing.T) {
	dir := t.TempDir()
	s := NewBoardLogStore(dir, 0)
	if _, err := s.AppendSync("d75884", 2, []string{"[0] t=1ms ok"}, 1, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	long := fmt.Sprintf("[1] t=2ms %s", strings.Repeat("x", 200*1024))
	if _, err := s.AppendSync("d75884", 2, []string{long}, 2, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	// a torn tail: half a JSON line, as a mid-write crash leaves it
	f, err := os.OpenFile(filepath.Join(dir, "d75884.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"ts":"2026-01-01T00:00:00Z","idx":2,"board_ms":-1,"te`)
	f.Close()

	out, err := s.Query("d75884", BoardLogQuery{})
	if err != nil {
		t.Fatalf("query over a torn tail: %v", err)
	}
	if len(out.Entries) != 2 {
		t.Fatalf("entries = %d, want 2 (the torn line skipped)", len(out.Entries))
	}
	if out.Entries[1].Text != long[len("[1] t=2ms "):] || len(out.Entries[1].Text) != 200*1024 {
		t.Fatal("the long line's text did not survive the scan whole")
	}
}

// TestBoardLogBadMac6Refused: a mac6 that is not exactly 6 lowercase
// hex chars is refused on both faces — the file-name shape is the
// path-traversal guard.
func TestBoardLogBadMac6Refused(t *testing.T) {
	s := NewBoardLogStore(t.TempDir(), 0)
	for _, bad := range []string{"../etc", "D75884", "d7588", "d758844", "d7588g", "", "a/bcde"} {
		if _, err := s.AppendSync(bad, 1, []string{"x"}, 1, time.Now().UTC()); err == nil {
			t.Errorf("AppendSync(%q) must refuse", bad)
		}
		if _, err := s.Query(bad, BoardLogQuery{}); err == nil {
			t.Errorf("Query(%q) must refuse", bad)
		}
		if got := s.CursorFor(bad, 1); got != 0 {
			t.Errorf("CursorFor(%q) = %d, want 0 (never touches disk)", bad, got)
		}
	}
}

// ---------------------------------------------------------------------------
// the RPC face over a real server

// scriptBoard scripts one board's hello (boot_epoch 7) and a one-page
// log ring.
func scriptBoard(f *fakeCtl, epoch int64, lines []string, next int64) {
	f.on("hello", func(args map[string]any) (map[string]any, *replclient.OpError) {
		return map[string]any{
			"protocol_ver": int64(7), "role": "controller", "fw": "xuansi-fw v0.1.0",
			"fw_build": "fb93acb", "fs": true, "chip": "ESP32-S3",
			"boot_epoch": epoch, "reset_reason": "software",
		}, nil
	})
	f.on("log.read", func(args map[string]any) (map[string]any, *replclient.OpError) {
		since, _ := args["since"].(int64)
		if since == 0 {
			return map[string]any{"lines": toAny(lines), "next": next}, nil
		}
		return map[string]any{"lines": []any{}, "next": next}, nil
	})
}

// TestBoardLogsRPCWarmSyncNoColdDial: board_logs on a warm board
// flushes the fresh lines off the live controller (zero extra dials),
// then answers them from disk; a second call syncs nothing new (the
// cursor holds) and the history does not duplicate.
func TestBoardLogsRPCWarmSyncNoColdDial(t *testing.T) {
	e := newEnv(t, nil, mkBoard("d75884", "xuansi-d75884.local"))
	f := e.fakes["d75884"]
	scriptBoard(f, 7, []string{"[0] t=10ms boot: reset=software", "[1] t=20ms wifi: up"}, 2)
	w := dialSock(t, e.sock)
	if rep, _ := w.call(1, map[string]any{"type": "lease", "board": "d75884", "holder": "st"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease: %#v", rep)
	}
	dials := e.dialedTCP("d75884")

	rep, _ := w.call(2, map[string]any{"type": "board_logs", "board": "d75884"})
	if asMap(rep["error"]) != nil {
		t.Fatalf("board_logs: %#v", rep)
	}
	res := asMap(rep["result"])
	if res["board"] != "d75884" {
		t.Fatalf("board: %#v", res["board"])
	}
	if res["synced"] != true {
		t.Fatalf("synced = %v, want true (warm controller)", res["synced"])
	}
	if got := asInt(res["count"]); got != 2 {
		t.Fatalf("count = %v, want 2", got)
	}
	if got := asInt(res["total_matched"]); got != 2 {
		t.Fatalf("total_matched = %v, want 2", got)
	}
	if res["truncated"] == true {
		t.Fatalf("truncated = %v, want false", res["truncated"])
	}
	entries, ok := res["entries"].([]any)
	if !ok || len(entries) != 2 {
		t.Fatalf("entries: %#v", res["entries"])
	}
	m0 := asMap(entries[0])
	if m0["text"] != "boot: reset=software" || asInt(m0["idx"]) != 0 || asInt(m0["board_ms"]) != 10 {
		t.Fatalf("entry[0]: %#v", m0)
	}
	if asInt(m0["boot_epoch"]) != 7 {
		t.Fatalf("entry[0] boot_epoch: %#v", m0["boot_epoch"])
	}
	if asStr(res["path"]) == "" || asInt(res["bytes_on_disk"]) <= 0 {
		t.Fatalf("path/bytes_on_disk: %v / %v", res["path"], res["bytes_on_disk"])
	}
	if _, has := res["sync_error"]; has {
		t.Fatalf("sync_error on a healthy sync: %#v", res["sync_error"])
	}
	if e.dialedTCP("d75884") != dials {
		t.Fatalf("dials = %d after the sync, want %d — the sync must ride the warm controller, never a cold dial", e.dialedTCP("d75884"), dials)
	}

	// second read: nothing new — the cursor holds, no duplicates
	rep, _ = w.call(3, map[string]any{"type": "board_logs", "board": "d75884"})
	res = asMap(rep["result"])
	if got := asInt(res["count"]); got != 2 {
		t.Fatalf("count after re-sync = %v, want 2 (zero duplicates)", got)
	}

	// a negative limit is a client-refusable server-class error
	rep, _ = w.call(4, map[string]any{"type": "board_logs", "board": "d75884", "limit": -5})
	errm := asMap(rep["error"])
	if errm == nil || errm["class"] != "server" {
		t.Fatalf("negative limit: %#v", rep)
	}
}

// TestBoardLogsRPCOfflineMac6: a board the registry never saw (powered
// off, never discovered) still answers its persisted history through
// an exact 6-hex mac6 — the post-mortem face, zero board contact.
func TestBoardLogsRPCOfflineMac6(t *testing.T) {
	e := newEnv(t, nil, mkBoard("d75884", "xuansi-d75884.local"))
	w := dialSock(t, e.sock)
	// seed history for a board this daemon never sighted
	if _, err := e.srv.boardLogs.AppendSync("999999", 5,
		[]string{"[0] t=5ms boot: reset=poweron", "[1] t=99ms panic: heap exhaustion"}, 2, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	rep, _ := w.call(1, map[string]any{"type": "board_logs", "board": "999999"})
	if asMap(rep["error"]) != nil {
		t.Fatalf("offline board_logs: %#v", rep)
	}
	res := asMap(rep["result"])
	if got := asInt(res["count"]); got != 2 {
		t.Fatalf("count = %v, want 2 (disk history)", got)
	}
	if res["synced"] == true {
		t.Fatalf("synced = %v, want false (nothing warm to sync)", res["synced"])
	}
	if _, has := res["sync_error"]; has {
		t.Fatalf("sync_error on no-warm-controller: %#v", res["sync_error"])
	}
	if e.dialedTCP("999999") != 0 || e.dialedUSB("999999") != 0 {
		t.Fatal("the offline query dialed a board that does not exist")
	}
	// a selector that resolves to nothing and is NOT a mac6: the
	// ordinary no_board refusal
	rep, _ = w.call(2, map[string]any{"type": "board_logs", "board": "does-not-exist"})
	errm := asMap(rep["error"])
	if errm == nil || errm["class"] != "no_board" {
		t.Fatalf("unknown selector: %#v", rep)
	}
}

// TestBoardLogsRPCSyncErrorNonFatal: a live sync that fails (the
// board timed out) is disclosed in sync_error while the DISK history
// still answers — never a failed request.
func TestBoardLogsRPCSyncErrorNonFatal(t *testing.T) {
	e := newEnv(t, nil, mkBoard("d75884", "xuansi-d75884.local"))
	f := e.fakes["d75884"]
	scriptBoard(f, 7, []string{"[0] t=10ms boot: reset=software"}, 1)
	w := dialSock(t, e.sock)
	if rep, _ := w.call(1, map[string]any{"type": "lease", "board": "d75884", "holder": "st"}); asMap(rep["error"]) != nil {
		t.Fatalf("lease: %#v", rep)
	}
	// the first read syncs the page in
	rep, _ := w.call(2, map[string]any{"type": "board_logs", "board": "d75884"})
	if asMap(rep["error"]) != nil {
		t.Fatalf("board_logs#1: %#v", rep)
	}
	// the next sync attempt times out (the board is wedged behind a
	// long op — the non-fatal shape)
	f.failOnce("log.read", fmt.Errorf("context deadline exceeded"))
	rep, _ = w.call(3, map[string]any{"type": "board_logs", "board": "d75884"})
	if asMap(rep["error"]) != nil {
		t.Fatalf("a failed sync must not fail the request: %#v", rep)
	}
	res := asMap(rep["result"])
	if res["synced"] == true {
		t.Fatalf("synced = %v, want false", res["synced"])
	}
	if asStr(res["sync_error"]) == "" {
		t.Fatalf("sync_error missing: %#v", res)
	}
	if got := asInt(res["count"]); got != 1 {
		t.Fatalf("count = %v, want 1 (disk history still answers)", got)
	}
	// sync=false skips the sync entirely (pure disk read)
	rep, _ = w.call(4, map[string]any{"type": "board_logs", "board": "d75884", "sync": false})
	res = asMap(rep["result"])
	if res["synced"] == true {
		t.Fatalf("sync=false still synced: %#v", res)
	}
	if got := asInt(res["count"]); got != 1 {
		t.Fatalf("count = %v, want 1", got)
	}
}

// TestBoardLogsRPCFiltersCrossing: limit / boot_epoch / query cross
// the wire and filter daemon-side.
func TestBoardLogsRPCFiltersCrossing(t *testing.T) {
	e := newEnv(t, nil, mkBoard("d75884", "xuansi-d75884.local"))
	f := e.fakes["d75884"]
	scriptBoard(f, 7, []string{
		"[0] t=1ms boot: reset=software",
		"[1] t=2ms wifi: connected",
		"[2] t=3ms lua: session ready",
	}, 3)
	w := dialSock(t, e.sock)
	rep, _ := w.call(1, map[string]any{"type": "board_logs", "board": "d75884"})
	if asMap(rep["error"]) != nil {
		t.Fatalf("board_logs: %#v", rep)
	}
	rep, _ = w.call(2, map[string]any{"type": "board_logs", "board": "d75884", "limit": 2, "query": "WIFI", "sync": false})
	if asMap(rep["error"]) != nil {
		t.Fatalf("board_logs filtered: %#v", rep)
	}
	res := asMap(rep["result"])
	if got := asInt(res["total_matched"]); got != 1 {
		t.Fatalf("total_matched = %v, want 1 (query filter)", got)
	}
	entries, _ := res["entries"].([]any)
	if len(entries) != 1 || asMap(entries[0])["text"] != "wifi: connected" {
		t.Fatalf("filtered entries: %#v", res["entries"])
	}
	// boot_epoch filter to the wrong boot: honest zero
	rep, _ = w.call(3, map[string]any{"type": "board_logs", "board": "d75884", "boot_epoch": 99, "sync": false})
	res = asMap(rep["result"])
	if got := asInt(res["count"]); got != 0 {
		t.Fatalf("count = %v, want 0 (epoch filter)", got)
	}
}

// ---------------------------------------------------------------------------
// the background loop + the tap's wake channel + clean shutdown

// newLogEnv builds a serving Server with the log sync loop armed at
// interval and one fake-wired board (the startup audit warms + taps
// it, which is itself the wake-channel trigger). script runs on the
// fake BEFORE Start so the audit's own dial sees the scripted board.
func newLogEnv(t *testing.T, interval time.Duration, script func(*fakeCtl)) (*Server, *fakeCtl, string) {
	t.Helper()
	reg := discover.NewRegistry(nil, nil,
		discover.WithUSB(func(ctx context.Context) ([]discover.Board, error) {
			return []discover.Board{mkBoard("d75884", "xuansi-d75884.local")}, nil
		}),
		discover.WithMDNS(func(ctx context.Context) ([]discover.Board, error) {
			return []discover.Board{mkBoard("d75884", "xuansi-d75884.local")}, nil
		}),
	)
	logDir := filepath.Join(testutil.ShortSockDir(t), "blog")
	f := newFakeCtl() // eager: the startup audit's dial races the test body's scripting
	if script != nil {
		script(f)
	}
	sock := filepath.Join(testutil.ShortSockDir(t), "bl.sock")
	srv, err := New(Opts{
		SockPath:             sock,
		Registry:             reg,
		GraceTTL:             10 * time.Second,
		RefreshInterval:      -1,
		BoardLogSyncInterval: interval,
		BoardLogsDir:         logDir,
		Log:                  newTestLogf(t, "srv: "),
		DisableProvision:     true,
		VaultDir:             filepath.Join(testutil.ShortSockDir(t), "vault"),
		NewSupervisor: func(ref board.BoardRef) *board.Supervisor {
			return board.NewSupervisor(ref, board.SupOpts{
				Log: newTestLogf(t, "sup: "),
				DialTCP: func() (board.Controller, error) {
					return f, nil
				},
				DialUSB: func() (board.Controller, error) {
					return f, nil
				},
			})
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	return srv, f, logDir
}

// waitLogEntries waits bounded for the board's active file to hold at
// least want entries (the background faces are async by design).
func waitLogEntries(t *testing.T, logDir, mac6 string, want int) {
	t.Helper()
	path := filepath.Join(logDir, mac6+".jsonl")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(path); err == nil && strings.Count(string(b), "\n") >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("the log history never reached %d entries within 5s", want)
}

// TestBoardLogTapWakeSyncsAheadOfTheTick: the interval is far beyond
// the test window — the ONLY path that can sync is the tap's wake
// channel (the startup audit's hello). The lines land, deduped, with
// zero dials beyond the audit's own.
func TestBoardLogTapWakeSyncsAheadOfTheTick(t *testing.T) {
	srv, f, logDir := newLogEnv(t, 30*time.Second, func(f *fakeCtl) { // no tick inside the test window
		scriptBoard(f, 7, []string{"[0] t=10ms boot: reset=software", "[1] t=20ms wifi: up"}, 2)
	})
	waitLogEntries(t, logDir, "d75884", 2)
	// the wake path never dials: the audit's single Resync dial is the
	// only TCP dial the board has seen, and the sync's first page asked
	// at the fresh cursor (since 0 — no file, no seed).
	var firstSince int64 = -1
	for _, c := range f.got() {
		if c.op == "log.read" && firstSince == -1 {
			firstSince, _ = c.args["since"].(int64)
		}
	}
	if firstSince != 0 {
		t.Fatalf("the sync's first log.read since = %d, want 0 (the fresh cursor)", firstSince)
	}
	// the clean shutdown under the loop's goroutine (race-checked):
	// the loop exits on the closed channel, Done closes within bound
	srv.Close()
	select {
	case <-srv.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the log sync loop held the shutdown open")
	}
}

// TestBoardLogTickSweepNoDuplicates: a fast tick sweeps repeatedly —
// the cursor discipline keeps the disk at exactly the ring's contents
// (no duplicates across sweeps).
func TestBoardLogTickSweepNoDuplicates(t *testing.T) {
	srv, f, logDir := newLogEnv(t, 20*time.Millisecond, func(f *fakeCtl) {
		scriptBoard(f, 7, []string{"[0] t=1ms boot", "[1] t=2ms wifi", "[2] t=3ms lua"}, 3)
	})
	waitLogEntries(t, logDir, "d75884", 3)
	// let several sweeps cross the same warm board
	deadline := time.Now().Add(150 * time.Millisecond)
	var sweeps int
	for time.Now().Before(deadline) {
		for _, c := range f.got() {
			if c.op == "log.read" {
				sweeps++
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sweeps < 2 {
		t.Fatalf("log.read calls = %d, want several sweeps inside the window", sweeps)
	}
	out, err := srv.boardLogs.Query("d75884", BoardLogQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 3 || out.TotalMatched != 3 {
		t.Fatalf("entries after %d sweeps = %d, want 3 (zero duplicates)", sweeps, len(out.Entries))
	}
	srv.Close()
	select {
	case <-srv.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the log sync loop held the shutdown open")
	}
}

// TestDaemonInfoCarriesBoardLogsDir: the identity face reports the
// log store's root — the discoverability half of the read face.
func TestDaemonInfoCarriesBoardLogsDir(t *testing.T) {
	e := newEnv(t, nil, mkBoard("d75884", "xuansi-d75884.local"))
	c := dialSock(t, e.sock)
	rep, _ := c.call(1, map[string]any{"type": "daemon_info"})
	if asMap(rep["error"]) != nil {
		t.Fatalf("daemon_info: %#v", rep)
	}
	res := asMap(rep["result"])
	want := e.srv.boardLogs.Dir()
	if got := asStr(res["board_logs_dir"]); got != want {
		t.Fatalf("board_logs_dir = %q, want %q", got, want)
	}
	// the store default (no Opts.BoardLogsDir) is the state-dir child
	if !strings.HasSuffix(want, "boardlogs") {
		// env injects a hermetic dir; sanity-check the shape only
		t.Fatalf("unexpected hermetic dir %q", want)
	}
}

// TestBoardLogsSyncBeforeTapHydratesBootEpochAndDedupes: reproduces
// the startup window where a controller is already warm (e.g. during
// startupAudit Resync) before tap() populates db.bootSeen. Syncing
// must hydrate BootEpoch from the live controller so entries never
// land with boot_epoch=0 and later duplicate under the real epoch.
func TestBoardLogsSyncBeforeTapHydratesBootEpochAndDedupes(t *testing.T) {
	s, db, f := logStoreEnv(t)
	// Pre-populate disk with idx 0..1 from an earlier daemon run of boot 909.
	if _, err := s.boardLogs.AppendSync("d75884", 909, []string{
		"[0] t=100ms boot: reset=ota",
		"[1] t=200ms wifi: up",
	}, 2, time.Date(2026, 12, 12, 4, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	// Simulate a fresh daemon process on the same directory, with db.bootSeen
	// still nil (pre-tap).
	s.boardLogs = NewBoardLogStore(s.boardLogs.Dir(), 0)
	s.mu.Lock()
	db.bootSeen = nil
	s.mu.Unlock()
	if s.bootSeenSnapshot(db) != nil {
		t.Fatal("precondition failed: db.bootSeen should be nil before tap")
	}
	scriptHello(f, 909, "d933947", "0.8.3", "ota")
	scriptRing(f,
		map[int64][]string{
			0: {"[0] t=100ms boot: reset=ota", "[1] t=200ms wifi: up", "[2] t=300ms ready"},
			2: {"[2] t=300ms ready"},
		},
		map[int64]int64{0: 3, 2: 3},
	)

	n, err := s.syncBoardLogs(context.Background(), "d75884", db, f)
	if err != nil {
		t.Fatalf("syncBoardLogs: %v", err)
	}
	if n != 1 {
		t.Fatalf("written = %d, want 1 (only idx 2; idx 0..1 already persisted)", n)
	}
	out, err := s.boardLogs.Query("d75884", BoardLogQuery{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 3 {
		t.Fatalf("total entries = %d, want 3: %+v", len(out.Entries), out.Entries)
	}
	for i, e := range out.Entries {
		if e.BootEpoch != 909 || e.Idx != int64(i) {
			t.Fatalf("entry[%d] = {epoch:%d idx:%d}, want {epoch:909 idx:%d}", i, e.BootEpoch, e.Idx, i)
		}
	}
}

// TestBoardLogStoreSeedAcrossRotationAndTrailingEpochZero: CursorFor
// must seed from the highest idx for the target epoch across both
// .jsonl.1 and .jsonl even if the active file is empty or ends with
// legacy epoch-0 entries.
func TestBoardLogStoreSeedAcrossRotationAndTrailingEpochZero(t *testing.T) {
	dir := t.TempDir()
	s1 := NewBoardLogStore(dir, 0)
	now := time.Date(2026, 12, 12, 4, 0, 0, 0, time.UTC)
	if _, err := s1.AppendSync("d75884", 77, []string{
		"[0] t=10ms a",
		"[1] t=20ms b",
	}, 2, now); err != nil {
		t.Fatal(err)
	}
	// Move active file to .jsonl.1 and leave active file with only an epoch-0 line.
	if err := os.Rename(s1.curPath("d75884"), s1.bakPath("d75884")); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.AppendSync("d75884", 0, []string{"legacy line"}, 0, now); err != nil {
		t.Fatal(err)
	}

	s2 := NewBoardLogStore(dir, 0)
	if got := s2.CursorFor("d75884", 77); got != 2 {
		t.Fatalf("CursorFor(77) across .jsonl.1 + trailing epoch-0 = %d, want 2", got)
	}
}

var _ = replclient.Event{} // keep the import shape aligned with the suite's fakes
