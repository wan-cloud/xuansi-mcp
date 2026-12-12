package server

// boardlog.go — the per-board rotating JSONL log store + the
// warm-controller log sync that feeds it. The fw keeps a bounded
// in-RAM log ring surfaced by the log.read op (a 512-entry ring paged
// at 256/answer, each line "[<idx>] t=<ms>ms <text>"); that ring dies
// with the board's boot and with the daemon's connection to it. This
// store is the durable tail: the daemon pages the ring out of every
// warm controller on a cadence (Opts.BoardLogSyncInterval) and at
// every tapped hello, landing one JSONL file per board —
// StateDir()/board-logs/<mac6>.jsonl (active) with the previous
// rotation generation at <mac6>.jsonl.1, capped at
// BoardLogMaxBytes per generation.
//
// The two invariants the design stands on:
//
//   - NEVER dial a cold board: the sync only ever rides an
//     already-warm controller (the background sweep, the tap's wake,
//     or board_logs' on-demand flush all hand the live controller in).
//   - never duplicate: the cursor discipline (CursorFor/AppendSync)
//     keys on the fw's NVS boot_epoch + the ring's line idx — a
//     daemon restart seeds from the last persisted line of the SAME
//     boot, and a board reboot (epoch change) rewinds to idx 0 so the
//     new boot's whole history is captured cleanly. Degenerate legacy
//     fw (no counter, no prefixes, no cursor) re-offers its whole ring
//     every sync; its dedup key is the previous raw snapshot itself
//     (the tail/head overlap), retired the moment a real boot identity
//     arrives.
//
// Cross-platform rotation notes (Windows included in every decision):
// the previous generation is REMOVED before the rename (Windows'
// os.Rename refuses to overwrite an existing destination), and no
// file descriptor is ever held across a rotation (Windows cannot
// rename an open file) — appends open O_APPEND, write, close.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"xuansi/internal/board"
	"xuansi/internal/paths"
)

// DefaultBoardLogMaxBytes is the per-generation rotation cap (4 MiB):
// with the active file plus the one previous generation, one board's
// on-disk history is bounded at ~8 MiB.
const DefaultBoardLogMaxBytes int64 = 4 * 1024 * 1024

// BoardLogEntry is one persisted log line: the daemon's arrival
// timestamp, the fw's boot identity (boot_epoch, 0/omitted on fw
// without the NVS counter), the fw ring's line index and board-side
// millisecond clock (both -1 on a legacy non-prefixed line), and the
// verbatim text.
type BoardLogEntry struct {
	TS        string `json:"ts"`
	BootEpoch uint64 `json:"boot_epoch,omitempty"`
	Idx       int64  `json:"idx"`
	BoardMS   int64  `json:"board_ms"`
	Text      string `json:"text"`
}

// boardLogCursor is the per-board in-memory sync cursor: the boot the
// cursor belongs to and the next ring idx to ask log.read for. For
// degenerate legacy firmware (no boot counter, unprefixed lines, no
// next cursor) that key cannot exist — lastLegacy carries the previous
// raw snapshot as the overlap baseline instead.
type boardLogCursor struct {
	bootEpoch  uint64
	nextIdx    uint32
	seeded     bool
	lastLegacy []string
}

// mac6Hex pins the board id shape: exactly 6 lowercase hex chars. The
// store builds file names from it, so a non-matching id is refused
// outright (path traversal by file name is impossible by
// construction).
var mac6Hex = regexp.MustCompile(`^[0-9a-f]{6}$`)

// validBoardMac6 answers whether mac6 is a strict 6-char lowercase-hex
// board id.
func validBoardMac6(mac6 string) bool { return mac6Hex.MatchString(mac6) }

// parseBoardLogLine splits one fw log line. The v7+ shape is
// "[<idx>] t=<ms>ms <text>" (e.g. "[12] t=3456ms boot: reset=software");
// anything else (legacy fw without the prefix, a torn tail) crosses
// unparsed — idx/boardMS -1, the raw line as text — never a failure.
func parseBoardLogLine(raw string) (idx int64, boardMS int64, text string) {
	idx, boardMS, text = -1, -1, raw
	if !strings.HasPrefix(raw, "[") {
		return
	}
	ce := strings.Index(raw, "]")
	if ce < 0 {
		return
	}
	n, err := strconv.ParseInt(raw[1:ce], 10, 64)
	if err != nil || n < 0 {
		return
	}
	rest := raw[ce+1:]
	if !strings.HasPrefix(rest, " t=") {
		return
	}
	rest = rest[len(" t="):]
	me := strings.Index(rest, "ms")
	if me < 0 {
		return
	}
	ms, err := strconv.ParseInt(rest[:me], 10, 64)
	if err != nil || ms < 0 {
		return
	}
	text = strings.TrimPrefix(rest[me+2:], " ")
	idx, boardMS = n, ms
	return
}

// BoardLogStore is the daemon-wide per-board log book. Dir is the
// state directory (paths.StateDir()/board-logs); each board's history
// is <mac6>.jsonl (active) + <mac6>.jsonl.1 (previous generation).
// One mutex covers the cursors AND the write/rotate path (a query
// racing a rotation would otherwise scan a generation mid-swap).
type BoardLogStore struct {
	dir      string
	maxBytes int64

	mu      sync.Mutex
	cursors map[string]*boardLogCursor
}

// NewBoardLogStore builds the store; maxBytes <= 0 falls back to
// DefaultBoardLogMaxBytes (tests shrink it to force rotation).
func NewBoardLogStore(dir string, maxBytes int64) *BoardLogStore {
	if maxBytes <= 0 {
		maxBytes = DefaultBoardLogMaxBytes
	}
	return &BoardLogStore{dir: dir, maxBytes: maxBytes, cursors: map[string]*boardLogCursor{}}
}

// Dir answers the store's root directory (daemon_info's
// board_logs_dir column).
func (s *BoardLogStore) Dir() string { return s.dir }

func (s *BoardLogStore) curPath(mac6 string) string {
	return filepath.Join(s.dir, mac6+".jsonl")
}

func (s *BoardLogStore) bakPath(mac6 string) string {
	return filepath.Join(s.dir, mac6+".jsonl.1")
}

// CursorFor answers the since value the next log.read page for mac6
// should carry, against the board's CURRENT boot epoch:
//
//   - first sight of a nonzero boot epoch in this daemon process scans
//     the persisted files (.jsonl.1 then .jsonl) for the highest idx
//     already landed under that exact epoch, so daemon restarts (even
//     across a rotation or after a transient epoch-0 sighting) never
//     re-persist already-landed lines;
//   - a CHANGED nonzero epoch (the board rebooted — epoch 0, pre-counter
//     fw, never counts as a change) rewinds nextIdx to 0 (or to any
//     persisted tail already on disk for that epoch) so the new boot's
//     whole history is captured without duplicating existing lines.
func (s *BoardLogStore) CursorFor(mac6 string, currentBootEpoch uint64) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cursorLocked(mac6)
	if currentBootEpoch != 0 {
		// a real boot identity retires the legacy snapshot baseline:
		// a later epoch-0 snapshot is a fresh legacy boot, never
		// deduped against the retired one.
		c.lastLegacy = nil
	}
	if !c.seeded {
		c.seeded = true
		c.bootEpoch = currentBootEpoch
		if currentBootEpoch != 0 {
			if maxIdx, ok := s.maxIdxForEpochLocked(mac6, currentBootEpoch); ok {
				c.nextIdx = uint32(maxIdx) + 1
			}
		}
		return c.nextIdx
	}
	if currentBootEpoch != 0 && currentBootEpoch != c.bootEpoch {
		c.bootEpoch = currentBootEpoch
		if maxIdx, ok := s.maxIdxForEpochLocked(mac6, currentBootEpoch); ok {
			c.nextIdx = uint32(maxIdx) + 1
		} else {
			c.nextIdx = 0
		}
	}
	return c.nextIdx
}

// cursorLocked answers (creating as needed) the board's cursor; the
// caller holds mu.
func (s *BoardLogStore) cursorLocked(mac6 string) *boardLogCursor {
	c := s.cursors[mac6]
	if c == nil {
		c = &boardLogCursor{}
		s.cursors[mac6] = c
	}
	return c
}

// maxIdxForEpochLocked scans the persisted generations (.jsonl.1 then
// .jsonl) for the highest parsed idx already stored for epoch. Both
// files are bounded by maxBytes, so the scan is bounded too, and
// scanning both handles a daemon restart right after rotation before
// the new active file has any lines. Caller holds mu.
func (s *BoardLogStore) maxIdxForEpochLocked(mac6 string, epoch uint64) (int64, bool) {
	if epoch == 0 {
		return 0, false
	}
	var maxIdx int64
	found := false
	for _, p := range []string{s.bakPath(mac6), s.curPath(mac6)} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			var e BoardLogEntry
			if json.Unmarshal(sc.Bytes(), &e) == nil && e.BootEpoch == epoch && e.Idx >= 0 {
				if !found || e.Idx > maxIdx {
					maxIdx, found = e.Idx, true
				}
			}
		}
		f.Close()
	}
	return maxIdx, found
}

// AppendSync persists one log.read page. Each line is parsed; a line
// whose parsed idx is already below the cursor (same boot, epoch
// nonzero) is dropped — belt-and-suspenders dedup on top of the
// since discipline. A degenerate legacy page (epoch 0, unprefixed
// lines, no next cursor) has no discipline to ride: it dedups against
// the previous raw snapshot's tail instead. The surviving entries are
// written (rotating when the page would cross the cap), then the
// cursor advances: to the fw's own next when it reports one, else one
// past the page's highest parsed idx (legacy pre-cursor fw). Returns
// the number of entries written.
func (s *BoardLogStore) AppendSync(mac6 string, bootEpoch uint64, lines []string, next uint32, now time.Time) (int, error) {
	if !validBoardMac6(mac6) {
		return 0, fmt.Errorf("boardlog: refusing mac6 %q (want 6 lowercase hex chars)", mac6)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cursorLocked(mac6)
	if bootEpoch != 0 {
		// the retirement CursorFor applies on its sightings: the
		// legacy baseline does not survive a real boot identity
		c.lastLegacy = nil
	}
	// The cursor's epoch tracks THIS append's epoch first: a reboot
	// mid-sequence shows up here (before any line lands) as a rewind
	// to idx 0 (or to the persisted tail if this epoch was already
	// partially stored on disk).
	if bootEpoch != 0 && (!c.seeded || bootEpoch != c.bootEpoch) {
		c.seeded = true
		c.bootEpoch = bootEpoch
		if maxIdx, ok := s.maxIdxForEpochLocked(mac6, bootEpoch); ok {
			c.nextIdx = uint32(maxIdx) + 1
		} else {
			c.nextIdx = 0
		}
	}
	dedup := bootEpoch != 0 && bootEpoch == c.bootEpoch
	ts := now.UTC().Format(time.RFC3339Nano)
	entries := make([]BoardLogEntry, 0, len(lines))
	maxIdx := int64(-1)
	for _, raw := range lines {
		idx, ms, text := parseBoardLogLine(raw)
		if dedup && idx >= 0 && uint64(idx) < uint64(c.nextIdx) {
			continue // already persisted under this boot's cursor
		}
		if idx > maxIdx {
			maxIdx = idx
		}
		entries = append(entries, BoardLogEntry{TS: ts, BootEpoch: bootEpoch, Idx: idx, BoardMS: ms, Text: text})
	}
	legacy := bootEpoch == 0 && next == 0 && len(lines) > 0 && maxIdx < 0
	if legacy {
		// degenerate legacy fw re-offers its whole ring snapshot on
		// every sync with no boot identity, no line prefixes and no
		// cursor — dedup against the previous snapshot's tail so the
		// re-offer writes nothing and only genuinely new lines land
		entries = entries[legacyLineOverlap(c.lastLegacy, lines):]
	}
	if len(entries) > 0 {
		if err := s.writeLocked(mac6, entries); err != nil {
			return 0, err
		}
	}
	if legacy {
		// advance the baseline only after a successful write: a
		// failed write must not advance dedup state
		c.lastLegacy = legacySnapshot(lines)
	}
	if next > 0 {
		c.nextIdx = next
	} else if maxIdx >= 0 && uint32(maxIdx)+1 > c.nextIdx {
		// legacy pre-cursor fw: the page's highest idx is the only
		// progress signal there is
		c.nextIdx = uint32(maxIdx) + 1
	}
	return len(entries), nil
}

// legacyLineOverlap answers the largest k (0 <= k <= min(len(prev),
// len(cur))) where prev's last k lines equal cur's first k
// element-by-element — the tail of the previous legacy snapshot that
// the current one re-offers as its head (an unmoved ring, or a wrap).
func legacyLineOverlap(prev, cur []string) int {
	lim := len(prev)
	if len(cur) < lim {
		lim = len(cur)
	}
	for k := lim; k > 0; k-- {
		eq := true
		for i := 0; i < k; i++ {
			if prev[len(prev)-k+i] != cur[i] {
				eq = false
				break
			}
		}
		if eq {
			return k
		}
	}
	return 0
}

// legacySnapshot saves the next overlap baseline as a bounded
// defensive copy — the fw ring is 512 entries, so the bound keeps the
// cursor bounded even against a degenerate longer reply, and the copy
// keeps the caller's slice out of the cursor's state.
func legacySnapshot(lines []string) []string {
	const keep = 512
	if len(lines) > keep {
		lines = lines[len(lines)-keep:]
	}
	out := make([]string, len(lines))
	copy(out, lines)
	return out
}

// writeLocked appends one page's entries to the active file, rotating
// first when the page would cross the size cap (an empty active file
// never rotates — a page larger than the whole cap still lands, the
// honest alternative is dropping history). Windows discipline: no file
// descriptor is ever held open across a rotation (Windows refuses to
// rename an open file), and the previous generation is removed before
// rename as belt-and-suspenders hygiene.
func (s *BoardLogStore) writeLocked(mac6 string, entries []BoardLogEntry) error {
	var buf bytes.Buffer
	for _, e := range entries {
		b, err := json.Marshal(e)
		if err != nil {
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	cur, bak := s.curPath(mac6), s.bakPath(mac6)
	if fi, err := os.Stat(cur); err == nil && fi.Size() > 0 && fi.Size()+int64(buf.Len()) > s.maxBytes {
		if err := os.Remove(bak); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Rename(cur, bak); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(cur, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, werr := f.Write(buf.Bytes()); werr != nil {
		f.Close()
		return werr
	}
	return f.Close()
}

// BoardLogQuery is the read face's parameter set: Limit (default 100,
// hard cap 1000), an optional boot_epoch filter, and an optional
// case-insensitive substring on the entry text.
type BoardLogQuery struct {
	Limit     int
	BootEpoch *uint64
	Query     string
}

// BoardLogQueryResult is the read face's reply: the matched tail in
// chronological order (oldest→newest), the total match count, the
// truncation flag, and the on-disk footprint (both generations).
type BoardLogQueryResult struct {
	Entries      []BoardLogEntry
	TotalMatched int
	Truncated    bool
	Path         string
	BytesOnDisk  int64
}

// Query reads one board's persisted history: the previous generation
// first (older), then the active file, line-scanned with a buffer
// sized so a long line never breaks the scan; malformed trailing
// lines are skipped honestly (a torn tail from a mid-append crash is
// expected, not fatal). Filters apply (boot_epoch; case-insensitive
// substring on text), the newest Limit entries survive in
// chronological order, and BytesOnDisk sums both generations. Never
// touches a board — this is the offline post-mortem face.
func (s *BoardLogStore) Query(mac6 string, q BoardLogQuery) (BoardLogQueryResult, error) {
	if !validBoardMac6(mac6) {
		return BoardLogQueryResult{}, fmt.Errorf("boardlog: refusing mac6 %q (want 6 lowercase hex chars)", mac6)
	}
	if q.Limit < 0 {
		return BoardLogQueryResult{}, fmt.Errorf("boardlog: limit %d is negative", q.Limit)
	}
	if q.Limit == 0 {
		q.Limit = 100
	}
	if q.Limit > 1000 {
		q.Limit = 1000
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res := BoardLogQueryResult{Entries: []BoardLogEntry{}, Path: s.curPath(mac6)}
	needle := strings.ToLower(q.Query)
	var matched []BoardLogEntry
	for _, path := range []string{s.bakPath(mac6), s.curPath(mac6)} {
		fi, err := os.Stat(path)
		if err != nil {
			continue // absent generation: honestly nothing there
		}
		res.BytesOnDisk += fi.Size()
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			var e BoardLogEntry
			if json.Unmarshal(sc.Bytes(), &e) != nil {
				continue // malformed line: skipped honestly
			}
			if q.BootEpoch != nil && e.BootEpoch != *q.BootEpoch {
				continue
			}
			if needle != "" && !strings.Contains(strings.ToLower(e.Text), needle) {
				continue
			}
			matched = append(matched, e)
		}
		f.Close()
	}
	res.TotalMatched = len(matched)
	if len(matched) > q.Limit {
		matched = matched[len(matched)-q.Limit:]
		res.Truncated = true
	}
	res.Entries = matched
	return res, nil
}

// boardLogNext reads log.read's next cursor across the numeric shapes
// the wire and the test fakes produce (int/int64/uint64/float64),
// clamped into the fw's uint32 domain; anything unparsable answers 0
// (the caller treats no-forward-progress as the page loop's stop).
func boardLogNext(res map[string]any) uint32 {
	var v float64
	switch n := res["next"].(type) {
	case int:
		v = float64(n)
	case int64:
		v = float64(n)
	case uint32:
		v = float64(n)
	case uint64:
		v = float64(n)
	case float64:
		v = n
	default:
		return 0
	}
	if v < 0 || v > math.MaxUint32 || v != math.Trunc(v) {
		return 0
	}
	return uint32(v)
}

// boardLogDirDefault is the store's default root (New's fallback when
// Opts.BoardLogsDir is empty).
func boardLogDirDefault() string { return filepath.Join(paths.StateDir(), "board-logs") }

// ---------------------------------------------------------------------------
// the warm-controller sync (Server side)
//
// The loop, the wake, and the on-demand flush share one helper —
// syncBoardLogs — which pages log.read off an ALREADY-WARM controller.
// Nothing here ever dials: a cold board's history is whatever the disk
// already holds (the read face works offline by design).

// logSyncBound is one log.read page's wait: the board's own reply is
// bounded by its budget arithmetic and a page is a small reply; a slow
// board surfaces as a non-fatal sync error (the disk history still
// answers on the read face).
const logSyncBound = 3 * time.Second

// maxLogSyncPages bounds one sync's pages: the fw's 512-entry ring
// drains in 2 pages at 256/answer, so 4 is margin — anything beyond
// it rides the next tick or wake (the cursor holds the position).
const maxLogSyncPages = 4

// syncBoardLogs pulls the board's NEW log lines off an already-warm
// controller into the durable store: pages of log.read {since} until
// the board answers empty or the cursor stops moving. NEVER dials —
// the caller hands over the live controller (background sweep, tap
// wake, or board_logs' on-demand flush). db.logSyncMu serializes the
// per-board syncs so the cursor discipline holds. The board's current
// boot_epoch comes from the last hello sighting (0 on pre-counter fw
// — the dedup keys that cannot exist are simply off).
func (s *Server) syncBoardLogs(ctx context.Context, mac6 string, db *daemonBoard, ctl board.Controller) (int, error) {
	// the seat window's belt (every caller is guarded upstream — the
	// sweep, the tap wake, board_logs' flush — but the helper itself
	// refuses too): a window armed between a caller's check and this
	// call still costs the board zero ops.
	if w, blocked := s.seatWindowBlocked(mac6); blocked {
		return 0, fmt.Errorf("board %s: log sync skipped: seat window active (scope %s, expires_at %s)",
			mac6, w.Scope, w.ExpiresAt.UTC().Format(time.RFC3339))
	}
	db.logSyncMu.Lock()
	defer db.logSyncMu.Unlock()
	var epoch uint64
	if seen := s.bootSeenSnapshot(db); seen != nil && seen.epoch > 0 {
		epoch = uint64(seen.epoch)
	} else if h, herr := ctl.Hello(false, "xuansi-daemon"); herr == nil && h != nil && h.BootEpoch > 0 {
		// A controller can become warm (e.g. during startupAudit Resync)
		// milliseconds before tap() records db.bootSeen. Hydrate the boot
		// identity from the live link once so synced entries never land
		// with boot_epoch=0 and later duplicate under the real epoch.
		if s.reg != nil {
			s.reg.Enrich(mac6, h)
		}
		s.noteBootSighting(mac6, db, h)
		epoch = uint64(h.BootEpoch)
	}
	total := 0
	for page := 0; page < maxLogSyncPages; page++ {
		if err := ctx.Err(); err != nil {
			return total, err // shutdown raced the sync: exit without the next page
		}
		since := s.boardLogs.CursorFor(mac6, epoch)
		pctx, cancel := context.WithTimeout(ctx, logSyncBound)
		res, err := ctl.Op(pctx, "log.read", map[string]any{"since": int64(since)})
		cancel()
		if err != nil {
			return total, err
		}
		s.noteBoardContact(mac6)
		lines := boardLogLines(res)
		if len(lines) == 0 {
			return total, nil
		}
		next := boardLogNext(res)
		written, err := s.boardLogs.AppendSync(mac6, epoch, lines, next, time.Now().UTC())
		if err != nil {
			return total, err
		}
		total += written
		if uint64(next) <= uint64(since) {
			// legacy pre-cursor fw (no next key) or no forward
			// progress: stop — an infinite page loop lives here
			// otherwise.
			return total, nil
		}
	}
	return total, nil
}

// boardLogLines pulls log.read's lines out of the reply across the
// wire and fake shapes ([]any of string, or []string).
func boardLogLines(res map[string]any) []string {
	switch arr := res["lines"].(type) {
	case []string:
		return arr
	case []any:
		out := make([]string, 0, len(arr))
		for _, el := range arr {
			if l, ok := el.(string); ok {
				out = append(out, l)
			}
		}
		return out
	}
	return nil
}

// boardLogSyncLoop is the background cadence (Opts.BoardLogSyncInterval
// > 0 arms it in Start): one sweep per tick over the warm controllers,
// plus the tap's wake channel — a fresh hello nudges THAT board's
// sync ahead of the tick. The loop exits on Close's closed channel or
// the audit context's end; the wake's buffered hints are exactly that
// (an overflow drop rides the next tick).
func (s *Server) boardLogSyncLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(s.opts.BoardLogSyncInterval)
	defer t.Stop()
	for {
		select {
		case <-s.closed:
			return
		case <-ctx.Done():
			return
		case <-t.C:
			s.boardLogSyncSweep(ctx)
		case mac6 := <-s.logSyncWake:
			var db *daemonBoard
			var ctl board.Controller
			s.mu.Lock()
			if d, ok := s.sups[mac6]; ok {
				db = d
				ctl = d.sup.Client() // warm only: nil when the link died
			}
			s.mu.Unlock()
			if db == nil || ctl == nil {
				continue // never a dial — the hint lapses honestly
			}
			// the seat window's background guard: a tapped hello from a
			// link that raced the window wakes nothing — the hint lapses
			// exactly like a dead one (the next tick re-evaluates).
			if _, blocked := s.seatWindowBlocked(mac6); blocked {
				continue
			}
			if _, err := s.syncBoardLogs(ctx, mac6, db, ctl); err != nil {
				s.logf("server: board %s: log sync (tap wake): %v", mac6, err)
			}
		}
	}
}

// boardLogSyncSweep is one background pass: snapshot the warm
// controllers under s.mu, then sync each OUTSIDE every server lock
// (the keepalive sweep's discipline — a wedged board must never hold
// the registry or the per-board seams hostage).
func (s *Server) boardLogSyncSweep(ctx context.Context) {
	type target struct {
		mac6 string
		db   *daemonBoard
		ctl  board.Controller
	}
	var targets []target
	s.mu.Lock()
	for mac6, db := range s.sups {
		if ctl := db.sup.Client(); ctl != nil {
			targets = append(targets, target{mac6: mac6, db: db, ctl: ctl})
		}
	}
	s.mu.Unlock()
	for _, tg := range targets {
		if err := ctx.Err(); err != nil {
			return
		}
		// the seat window's background guard: a windowed board's logs
		// ride the disk history alone (the board_logs read face's own
		// offline shape) — no log.read, no hello, zero contact.
		if _, blocked := s.seatWindowBlocked(tg.mac6); blocked {
			continue
		}
		if _, err := s.syncBoardLogs(ctx, tg.mac6, tg.db, tg.ctl); err != nil {
			s.logf("server: board %s: log sync: %v", tg.mac6, err)
		}
	}
}

// hBoardLogs serves board_logs {board, limit?, boot_epoch?, query?,
// sync?}: the board's PERSISTED log history, read off disk — an
// OFFLINE board still answers (post-mortem inspection: an exact
// 6-hex mac6 needs no discovery at all). sync (default true) flushes
// fresh lines off an ALREADY-WARM controller first (never a cold
// dial); a sync failure is non-fatal — the disk history answers with
// sync_error carrying the cause.
func (s *Server) hBoardLogs(ctx context.Context, req *Request) (any, error) {
	mac6 := ""
	if b, rerr := s.resolve(req.Board); rerr == nil {
		mac6 = b.MAC6
	} else if m := strings.ToLower(strings.TrimSpace(req.Board)); validBoardMac6(m) {
		// the board is not resolvable NOW (offline, never sighted) but
		// the selector is an exact mac6: the disk history is addressable
		// without discovery — the post-mortem face.
		mac6 = m
	} else {
		return nil, rerr
	}
	q := BoardLogQuery{Limit: req.Limit, BootEpoch: req.BootEpoch, Query: req.Query}
	if q.Limit < 0 {
		return nil, &RPCError{Class: "server",
			Msg: fmt.Sprintf("board_logs: limit %d is negative (0 = default 100, max 1000)", q.Limit)}
	}
	synced, syncErr := false, ""
	if req.Sync == nil || *req.Sync {
		if _, blocked := s.seatWindowBlocked(mac6); blocked {
			// the maintenance window owns the board: the sync is
			// skipped with the honest marker (the disk history answers
			// alone — the same offline shape a cold board already has).
			syncErr = "seat window active"
		} else if db, ok := s.lookupSupervisorBoard(mac6); ok && db != nil {
			if ctl := db.sup.Client(); ctl != nil { // warm only — never a dial
				if _, err := s.syncBoardLogs(ctx, mac6, db, ctl); err != nil {
					syncErr = err.Error()
				} else {
					synced = true
				}
			}
		}
	}
	out, err := s.boardLogs.Query(mac6, q)
	if err != nil {
		return nil, err
	}
	reply := map[string]any{
		"board":         mac6,
		"entries":       out.Entries,
		"count":         len(out.Entries),
		"total_matched": out.TotalMatched,
		"truncated":     out.Truncated,
		"synced":        synced,
		"path":          out.Path,
		"bytes_on_disk": out.BytesOnDisk,
	}
	if syncErr != "" {
		reply["sync_error"] = syncErr
	}
	return reply, nil
}
