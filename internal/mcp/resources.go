package mcp

// resources.go — the event face's MCP surface: one
// xuansi://boards/<mac6>/events RESOURCE per listed board
// whose content is the board's ring snapshot, plus the static
// xuansi_events_recent polling tool reading the same rings. Both
// halves are fed by ONE apiclient OnEvent handler (installed with the
// dynamic refresh loop, tools_dynamic.go) and reconciled against the
// dynamic face's board list — rings and resources exist exactly for
// the boards the last successful refresh listed, no more.
//
// # The watch lifecycle
//
// The daemon pushes events to a connection only after that connection
// sends watch_events {board} (proto.go: it subscribes THIS connection;
// source omitted = all sources — the ring layer filters per resource
// reader instead). refreshEvents sends it HOLDER-LESS (like the
// refresh's caps calls: never binds the connection) once per board per
// process lifetime: the daemon's per-board watcher sets survive board
// disappearance (dropConn — connection close — is the only
// unsubscribe), so a board that leaves and returns keeps its watch and
// is never re-watched. A refused watch (board's controller
// unreachable) is retried on the next refresh that lists the board.
// Rings are created BEFORE the watch is sent, so no event can arrive
// for a board without a ring to land in.
//
// # The subscription push (go-sdk v1.8.0 wiring)
//
// NewServer (server.go) arms the SDK's resource-subscription handlers;
// the SDK itself tracks which session subscribed to which URI and
// delivers notifications/resources/updated when the server calls
// Server.ResourceUpdated(uri). Our Subscribe/Unsubscribe handlers are
// no-ops — rings are process-global, so a subscription needs no
// per-session action; the contract is subscribe, READ the resource for
// the current snapshot, then re-read on every update notification (we
// never repush content inside the notification).
//
// Notification policy: COALESCED PER BOARD, never blocking the ring.
// feed appends to the ring synchronously — the rings (and the
// events_recent tool over them) are the LOSSLESS view; a storm can
// evict old entries per the 256 cap but never drops an event at the
// door. The resource-updated HINT rides a serial per-board notifier:
// a per-board in-flight flag holds AT MOST ONE hint per board (queued
// or being delivered) at any time, so a burst collapses into the
// in-flight hint instead of stacking redundant ones, and the channel
// occupancy never exceeds the distinct-board count. When delivery
// finishes, the notifier re-arms whenever events landed meanwhile —
// so every event is eventually followed by a notification (the
// eventual-notification guarantee), calm traffic still notifies per
// event, and a slow subscriber can never stall or starve the rings
// (the exact storm shape the coalescer was built for). A
// notification just means "re-read the snapshot" — the snapshot is
// always complete, so coalescing loses nothing.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"xuansi/internal/server"
)

// boardResourceURI is the per-board events resource address — mac6,
// never alias (aliases can collide and churn; the mac6 is stable).
func boardResourceURI(mac6 string) string { return "xuansi://boards/" + mac6 + "/events" }

// boardRebootDesc is the shared board.reboot reading
// guide — the events_recent tool's description and the per-board
// resource description both carry it, so an agent meeting either face
// can judge "normal bookkeeping vs abnormal reboot" from the event's
// own fields. The value table mirrors the fw's reset-reason mapping.
const boardRebootDesc = "board.reboot reading: source \"board\" events with kind board.reboot are synthesized daemon-side from hello boot_epoch changes. Judge them by reset_reason: power-on / usb / software = normal bookkeeping (usb = an explicit RTS reset — the daemon's one-shot USB reset fallback after an unresponsive no-reset open, or a deliberate reset dial; a plain CDC open no longer reboots the board, so a usb reason means a real reset happened, never a routine connection — frequent usb means the board keeps going unresponsive, inspect it; software with a fw_build change = reflash); panic / task-wdt / int-wdt / wdt / brownout / power-glitch / cpu-lockup = abnormal (a panic often follows a long in-budget call — inspect the board); deep-sleep / jtag / external / efuse / sdio / unknown = unexpected here, investigate. An epoch jump of +N (N>1) means N boots happened since the last sighting: reasons[] (when present) lists those boot causes oldest→newest with reset_reason always the LAST of them; at most the fw ring's 8 entries ride, reasons_partial:true flagging the cut; the key is absent on firmware without the ring. prev_epoch/new_epoch/gap_ms frame the window (a short gap_ms with repeated usb reasons = a board repeatedly going unresponsive on the USB route)."

// boardTransportDesc is the transport-switch reading guide —
// the events face's reboot guide's sibling, carried beside it on both
// event-reading faces.
const boardTransportDesc = "board.transport reading: source \"board\" events with kind transport are synthesized daemon-side on every switch of a daemon-held controller link. data carries from/to/rebooted: to:\"usb\" is a switch onto the USB route — the CDC open itself is no-reset (rebooted:false: running scripts, pin claims and boot_epoch preserved; the lease reply that caused it carries the same disclosure), while rebooted:true means the board was unresponsive on that open and the daemon's ONE-SHOT reset fallback rebooted it (running scripts died; the same reboot disclosure rides the lease reply). from:\"usb\" to:\"tcp\" is the transport upgrade back (rebooted:false — a redial is not a reboot; scripts survive), which happens at a default lease when TCP revives OR when an endpoint change forces the daemon to rebuild the board's dial seams over the live USB link. from \"\" just means no live controller was in hand before. A same-route re-lease, a release/shutdown yield (the route drops to none, not to another route), and mere redials fire nothing."

// boardLinkDesc is the link-state reading guide — the
// board.reboot family's sibling on the event-reading faces: the
// lease-period supervision loop's events, pure link state.
const boardLinkDesc = "board.link reading: source \"board\" events with kind link are synthesized daemon-side by the lease-period link supervisor: while a board holds a lease (held or grace) a per-board loop watches the daemon's controller link. data carries state and cause only — state down (the controller link died under the lease), state up (a route-aware redial recovered it; cause names what took it down, the four-value pathology vocabulary, \"link dead\" in practice). An up ALWAYS closes a matching down window: a first establishment under the lease (no down yet seen) is silent, and deliberate closes — a route switch's controller yield, release, a maintenance window's yield — never fire downs either (route switches speak through board.transport alone). A ping timeout never fires one (busy ≠ dead: an op in flight or a momentarily wedged board is not a death), and the loop NEVER reboots a board (its USB redial is the strict no-reset open). Reboots never ride board.link — read board.reboot for them: the recovery dial's hello sighting fires board.reboot exactly once on an epoch change, so read the pair together (link down/up frames the connectivity window; board.reboot says whether the board actually rebooted inside it)."

// boardProvisionedDesc is the zero-ritual
// completion event's reading guide — the board.reboot family's sibling
// on the event-reading faces.
const boardProvisionedDesc = "board.provisioned reading: source \"board\" events with kind board.provisioned are synthesized daemon-side when the zero-ritual provisioner completes a board's setup (the board was sighted on USB without wifi credentials; the daemon pushed the host vault's WiFi pair plus the daemon-generated device PSK over CDC and waited for the association). data carries board/ssid/ip — ssid is not classified secret (the frozen discipline) and NO PSK material ever appears in any event, reply, or log. On this event: the board is wifi-up with fresh credentials; its next mDNS appearance adds a live TCP route."

// provisionCoachDesc is the credential-coaching
// line the board-reading faces carry: state is visible, material is
// not, and the fix is the OWNER's CLI on the host — never an agent
// channel (2026-11-16).
const provisionCoachDesc = "provision_state is the wifi-credential verdict: ok = the board carries credentials; credless = it carries none (the daemon's zero-ritual provisioner arms for it — plug the board in over USB and it provisions itself); vault-empty = the board has none AND the host vault is empty — when you see credless/vault-empty, direct the USER to run `xuansi creds set` (or `xuansi creds import <file>`) on the HOST: credentials never cross the agent channel, and the device PSKs are daemon-generated per board, so the user provides nothing beyond WiFi. vault-error = the board has none AND the host vault read BROKEN (a malformed or unreadable creds.json) — NOT empty: the remedy is file-level (a malformed creds.json is rewritten by `xuansi creds set`; a corrupt per-board key file under psk/ is named in the log — delete it to re-arm generation). The device PSK is reconciled on every USB sighting: the daemon ensures this host's own key sits in one of the board's PSK slots the moment the board appears over USB (already present → confirmed; absent → written) — nothing for the agent to do, no material on any face."

// eventsSourcesDesc is the
// shared source-vocabulary + arming guide both event-reading faces
// carry: the full v7 push-source list, which sources need arming and
// which arm themselves, and what arming-follows-connection means for
// the reader.
const eventsSourcesDesc = "Event sources: gpio.N / uartN.rx / stdout / net / job — and, on protocol_ver≥7 boards (the list_boards protocol_ver column), log (ring lines incl. boot/phase/identity/wasm-load, as they land) and script (lifecycle kinds started / finished / killed, killed carrying its cause: budget / error / stop — a budget-killed script's verdict rides the event, not the eval reply) — plus the daemon-synthesized source board (kinds board.reboot, transport, link, and board.provisioned, below). Arming precondition: gpio.N / uartN.rx / stdout / net events flow only after the source is armed board-side (events.subscribe) — in this MCP face the in-contract arming path is xuansi_capture. log and script are AUTO-ARMED by this face: every xuansi_lease on a v7 board re-subscribes both (idempotent), so they flow without any extra call; the board-side arming rides the daemon's controller link and dies on a controller change (yield/redial/endpoint drift — the frozen arming-follows-connection semantic), and the NEXT lease restores it. Arming is deliberately not undone at release — the daemon has no source-unsubscribe path (subscriptions die with the connection only), so log/script events keep flowing into the ring between leases. Job-source caveat: job events are direct-delivered to the connection that SUBMITTED the job, so they appear here only for jobs submitted through THIS process (e.g. xuansi_submit) — never board-wide."

// notifyQueueDepth bounds the per-board re-read hint queue. The
// in-flight flag makes a board occupy AT MOST ONE slot — queued or
// being delivered — so occupancy never exceeds the number of DISTINCT
// boards and enqueue failure is impossible while boards ≤ depth (64:
// far above any bench). A pathological world above it degrades to
// hints retrying on the next event (never ring loss); the safety
// valve counts itself in hintQueueFull.
const notifyQueueDepth = 64

// eventState is the event face's whole mutable half: the per-board
// rings (only currently-listed boards), the once-per-board watch set,
// the board list the events_recent selector resolves against, and the
// coalescing notification state. One mutex serializes everything —
// event volume is low and every operation under it is a bounded copy.
type eventState struct {
	srv *mcpsdk.Server

	mu      sync.Mutex
	rings   map[string]*boardRing // mac6 → ring (listed boards only)
	watched map[string]bool       // mac6 → watch_events acked THIS connection
	boards  []dynBoard            // last successful refresh's board list
	// watchGen is the client generation the watched set was issued
	// against (v0.8.1): a reconnect bumps toolset.clientGen, and the
	// next refresh's resetWatchesIfGenMoved forgets the set — the new
	// connection's daemon-side watcher sets start empty, so every
	// board must be watched again.
	watchGen int64

	// notification coalescing (see the file comment): appended counts
	// every event a ring took; queuedUpTo is the appended value the
	// last QUEUED hint already covered — appended != queuedUpTo means
	// events lack a hint; inFlight marks a hint queued or being
	// delivered (at most one per board, ever).
	appended      map[string]int
	queuedUpTo    map[string]int
	inFlight      map[string]bool
	hintQueueFull int // times the enqueue safety valve fired (diagnostic; 0 unless >notifyQueueDepth boards)
	notifyCh      chan string
	stopped       bool // set under mu before notifyCh closes
}

func newEventState(srv *mcpsdk.Server) *eventState {
	es := &eventState{
		srv:        srv,
		rings:      map[string]*boardRing{},
		watched:    map[string]bool{},
		appended:   map[string]int{},
		queuedUpTo: map[string]int{},
		inFlight:   map[string]bool{},
		notifyCh:   make(chan string, notifyQueueDepth),
	}
	go es.notifyLoop()
	return es
}

// feed is the ONE apiclient OnEvent handler: an event for a listed
// board lands in its ring SYNCHRONONOUSLY (the lossless path — never
// blocked by a subscriber) and arms the board's resource-updated hint;
// an event for a board with no ring (not listed, or listed-but-not-
// yet-reconciled) is dropped — the daemon contract only pushes watched
// boards, so this is the churn race window, not a leak.
func (es *eventState) feed(ev server.EventPush) {
	es.mu.Lock()
	ring, ok := es.rings[ev.Board]
	if ok {
		ring.append(ringEvent{Source: ev.Event.Source, Data: ev.Event.Data, Ts: time.Now()})
		es.appended[ev.Board]++
		es.armHintLocked(ev.Board)
	}
	es.mu.Unlock()
}

// armHintLocked queues the board's re-read hint when the last queued
// hint no longer covers the ring's contents AND no hint for the board
// is in flight (queued or being delivered) — the at-most-one invariant
// that keeps channel occupancy ≤ the distinct-board count (caller
// holds mu). The send is non-blocking and under the lock — the
// notifier never locks to receive, and stop() closes the channel
// under the same lock, so a send can never race the close.
func (es *eventState) armHintLocked(mac6 string) {
	if es.stopped || es.inFlight[mac6] || es.appended[mac6] == es.queuedUpTo[mac6] {
		return
	}
	select {
	case es.notifyCh <- mac6:
		es.queuedUpTo[mac6] = es.appended[mac6]
		es.inFlight[mac6] = true
	default: // queue full (>notifyQueueDepth distinct boards): retried on the next event
		es.hintQueueFull++
	}
}

// notifyLoop serially delivers the resource-updated hints. After each
// delivery it clears the board's in-flight flag and re-arms when
// events landed meanwhile — that re-arm is what makes every event
// eventually followed by a notification even though arming during a
// delivery is suppressed (bursts collapse into the in-flight hint;
// calm traffic is per-event). Exits when stop closes the channel.
func (es *eventState) notifyLoop() {
	for mac6 := range es.notifyCh {
		_ = es.srv.ResourceUpdated(context.Background(),
			&mcpsdk.ResourceUpdatedNotificationParams{URI: boardResourceURI(mac6)})
		es.mu.Lock()
		es.inFlight[mac6] = false
		es.armHintLocked(mac6) // events that landed during the delivery
		es.mu.Unlock()
	}
}

// stop ends the notifier loop (idempotent; rings stay readable).
func (es *eventState) stop() {
	es.mu.Lock()
	defer es.mu.Unlock()
	if !es.stopped {
		es.stopped = true
		close(es.notifyCh)
	}
}

// reconcile aligns rings and resources with the refresh's board list
// and returns the mac6s that still need a watch_events. Rings and
// resources appear for newly-listed boards; a board that left loses
// both (memory freed) — a returning board starts a FRESH ring. SDK
// add/remove calls happen OUTSIDE es.mu (they notify sessions and can
// block on a slow one); the map mutations inside are what feed()
// races, and they are atomic under the lock.
func (es *eventState) reconcile(boards []dynBoard) (needWatch []string) {
	live := map[string]bool{}
	var add []*dynBoard
	for i := range boards {
		b := &boards[i]
		live[b.mac6] = true
		if _, ok := es.rings[b.mac6]; !ok {
			add = append(add, b)
		}
	}
	var remove []string
	for mac6 := range es.rings {
		if !live[mac6] {
			remove = append(remove, mac6)
		}
	}

	es.mu.Lock()
	for _, b := range add {
		es.rings[b.mac6] = newBoardRing()
	}
	for _, mac6 := range remove {
		delete(es.rings, mac6)
		delete(es.appended, mac6)   // hint state goes with the ring; a
		delete(es.queuedUpTo, mac6) // returning board starts fresh
	}
	es.boards = boards
	for _, b := range boards {
		if !es.watched[b.mac6] {
			needWatch = append(needWatch, b.mac6)
		}
	}
	es.mu.Unlock()

	for _, b := range add {
		mac6 := b.mac6
		es.srv.AddResource(&mcpsdk.Resource{
			URI:      boardResourceURI(mac6),
			Name:     "board " + mac6 + " events",
			MIMEType: "application/json",
			Description: fmt.Sprintf(
				"Recent events of board %s — this process's local ring of the last %d WHOLE events per source, newest last, with per-source overflow counts in the JSON. Subscribe to be notified when new events land, then re-read this resource for the snapshot (poll xuansi_events_recent for filtered reads); notifications are per-board coalesced re-read hints — every event is followed by one, bursts collapse, and the snapshot you read is always complete. The daemon's own event delivery is fire-and-forget, so a board flooding events can lose some at its queues. "+eventsSourcesDesc+" "+boardRebootDesc+" "+boardTransportDesc+" "+boardLinkDesc+" "+boardProvisionedDesc, mac6, ringCap),
		}, es.readHandler(mac6))
	}
	for _, mac6 := range remove {
		es.srv.RemoveResources(boardResourceURI(mac6))
	}
	return needWatch
}

// markWatched records an acked watch_events (monotonic: the daemon
// keeps per-connection watches for the connection's life).
func (es *eventState) markWatched(mac6 string) {
	es.mu.Lock()
	es.watched[mac6] = true
	es.mu.Unlock()
}

// resetWatchesIfGenMoved pins the watched set to the client
// generation gen: when the reconnect face swapped the connection since
// the last pin, every remembered watch died with it (daemon-side
// watcher sets are per-connection) — the set is forgotten so
// reconcile re-issues watch_events for every board. Answers whether a
// reset actually dropped something (the caller's log line).
func (es *eventState) resetWatchesIfGenMoved(gen int64) bool {
	es.mu.Lock()
	defer es.mu.Unlock()
	if es.watchGen == gen {
		return false
	}
	es.watchGen = gen
	if len(es.watched) == 0 {
		return false
	}
	es.watched = map[string]bool{}
	return true
}

// readHandler serves the board's resource: the ring snapshot as JSON.
func (es *eventState) readHandler(mac6 string) mcpsdk.ResourceHandler {
	uri := boardResourceURI(mac6)
	return func(_ context.Context, _ *mcpsdk.ReadResourceRequest) (*mcpsdk.ReadResourceResult, error) {
		es.mu.Lock()
		var snap boardSnapshot
		if ring, ok := es.rings[mac6]; ok {
			snap = ring.snapshot(mac6)
		}
		es.mu.Unlock()
		if snap.Board == "" { // the board left between list and read
			snap = boardSnapshot{Board: mac6, RingCap: ringCap, Sources: []ringSource{}}
		}
		b, err := json.Marshal(snap)
		if err != nil {
			return nil, err
		}
		return &mcpsdk.ReadResourceResult{
			Contents: []*mcpsdk.ResourceContents{{URI: uri, MIMEType: "application/json", Text: string(b)}},
		}, nil
	}
}

// resolve maps an events_recent board selector to a mac6 against the
// last refresh's list: exact mac6, exact alias, then unique prefix
// across both. Unknown or ambiguous selectors are api-class-shaped
// errors naming the candidates (the daemon's own resolve vocabulary).
func (es *eventState) resolve(sel string) (string, error) {
	es.mu.Lock()
	boards := es.boards
	es.mu.Unlock()
	if len(boards) == 0 {
		return "", fmt.Errorf("no boards known yet — the event rings follow the periodic board refresh (start the face with a positive Refresh); retry shortly after startup or use xuansi_list_boards")
	}
	var candidates []string
	for _, b := range boards {
		if sel == b.mac6 {
			return b.mac6, nil
		}
		if b.alias != "" && sel == b.alias {
			return b.mac6, nil
		}
		if strings.HasPrefix(b.mac6, sel) || (b.alias != "" && strings.HasPrefix(b.alias, sel)) {
			candidates = append(candidates, candidateName(b))
		}
	}
	switch len(candidates) {
	case 1:
		for _, b := range boards {
			if candidateName(b) == candidates[0] {
				return b.mac6, nil
			}
		}
	case 0:
		return "", fmt.Errorf("unknown board %q — known: %s", sel, joinCandidates(boards))
	}
	return "", fmt.Errorf("ambiguous board %q — candidates: %s", sel, strings.Join(candidates, ", "))
}

func candidateName(b dynBoard) string {
	if b.alias != "" {
		return b.alias + " (" + b.mac6 + ")"
	}
	return b.mac6
}

// chip answers the board's hello chip string from the last refresh's
// board list — the push pairing's architecture source (the
// daemon-cached hello chip; NO fresh crossing). A board the
// list does not carry, or one whose hello predates the chip column,
// answers "" — the caller's conservative single-artifact push.
func (es *eventState) chip(mac6 string) string {
	es.mu.Lock()
	defer es.mu.Unlock()
	for _, b := range es.boards {
		if b.mac6 == mac6 {
			return b.chip
		}
	}
	return ""
}

// protocolVerAtLeast answers whether the board's last-refresh hello
// sighting reported a protocol version ≥ v — the seat's feature gate
// (v7 = the log/script event sources). A board the list does
// not carry, or one never sighted (protoVer 0), answers false —
// conservative: no arming crossing until the era is known.
func (es *eventState) protocolVerAtLeast(mac6 string, v int64) bool {
	es.mu.Lock()
	defer es.mu.Unlock()
	for _, b := range es.boards {
		if b.mac6 == mac6 {
			return b.protoVer >= v
		}
	}
	return false
}

func joinCandidates(boards []dynBoard) string {
	names := make([]string, 0, len(boards))
	for _, b := range boards {
		names = append(names, candidateName(b))
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// ---------------------------------------------------------------------------
// the refresh seam (called by the dynamic loop, tools_dynamic.go)

// refreshEvents reconciles the event face with a SUCCESSFUL refresh's
// board list (nil boards = the refresh failed; the face stays put,
// sticky like the toolset), arms the ONE apiclient event feed on first
// use, and sends watch_events for newly-listed boards that do not have
// one yet — holder-less, once per board.
//
// v0.8.1 reconnect discipline: the watch set is per CONNECTION
// (dropConn is the only unsubscribe), so a client swap must re-issue
// watch_events for every board. The last-seen client generation rides
// es — when the reconnect moved it, the watched set is forgotten and
// reconcile asks for every board again on the fresh connection.
func (ts *toolset) refreshEvents(ctx context.Context, boards []dynBoard) {
	es := ts.ev
	if es == nil || boards == nil {
		return
	}
	ts.ensureFeed()
	if es.resetWatchesIfGenMoved(ts.clientGen.Load()) {
		ts.logline("daemon reconnect: re-issuing watch_events for every listed board")
	}
	for _, mac6 := range es.reconcile(boards) {
		if _, err := ts.call(ctx, server.Request{Type: "watch_events", Board: mac6}); err != nil {
			continue // refused (unreachable board?): retried on the next refresh listing it
		}
		es.markWatched(mac6)
	}
}

// ensureFeed installs the ONE apiclient OnEvent handler feeding the
// rings (idempotent; the cancel is safe after client death). Armed by
// the first event reconcile so the static-only face never carries a
// feed it cannot use — the daemon pushes nothing to an unwatched
// connection anyway.
func (ts *toolset) ensureFeed() {
	ts.feedMu.Lock()
	defer ts.feedMu.Unlock()
	if ts.feedStop == nil {
		ts.feedStop = ts.client().OnEvent(func(ev server.EventPush) {
			if ts.ev != nil {
				ts.ev.feed(ev)
			}
		})
	}
}

// rearmEventFeed re-arms the event feed after a client swap (the
// reconnect face's call — ensureAlive): the old feed rode the dead
// connection and stopped with its death, so the rings would go quiet
// while the toolset stays live. Never-armed stays never-armed (the
// refresh loop arms on first use as before); a re-arm on a dead
// client is skipped — the next swap retries.
func (ts *toolset) rearmEventFeed() {
	ts.feedMu.Lock()
	defer ts.feedMu.Unlock()
	if ts.feedStop == nil {
		return // never armed: nothing to re-arm
	}
	ts.feedStop() // the dead client's registration: idempotent cancel
	c := ts.client()
	if c.IsDead() {
		return
	}
	ts.feedStop = c.OnEvent(func(ev server.EventPush) {
		if ts.ev != nil {
			ts.ev.feed(ev)
		}
	})
}

// stopFeed tears the event feed down (no-op when never armed).
func (ts *toolset) stopFeed() {
	ts.feedMu.Lock()
	defer ts.feedMu.Unlock()
	if ts.feedStop != nil {
		ts.feedStop()
		ts.feedStop = nil
	}
}

// stopEvents tears the whole event face down — the apiclient feed and
// the notifier loop (idempotent; rings stay readable until the toolset
// itself is gone). The dynamic loop's stop func calls this; tests that
// drive refreshEvents directly call it from cleanup.
func (ts *toolset) stopEvents() {
	ts.stopFeed()
	if ts.ev != nil {
		ts.ev.stop()
	}
}

// ---------------------------------------------------------------------------
// the polling tool

type eventsRecentIn struct {
	Board        string `json:"board" jsonschema:"board selector: mac6 / alias (resolved against the last refresh's board list, locally — no daemon call)"`
	SourcePrefix string `json:"source_prefix,omitempty" jsonschema:"filter by source prefix: \"gpio\" (all gpio.N), \"uart1.rx\" (exact), \"job\"; omit for every source"`
	Limit        int    `json:"limit,omitempty" jsonschema:"cap on the merged newest-last view (default 50; 0 = default); the rings bound the reply at 256 events per source regardless"`
}

type eventsRecentOut struct {
	Board     string         `json:"board" jsonschema:"resolved mac6 of the read board"`
	Events    []ringEvent    `json:"events" jsonschema:"whole events, newest last, merged across the matching sources"`
	Dropped   map[string]int `json:"dropped,omitempty" jsonschema:"per matching source: whole events evicted by that ring's 256 cap since the ring started"`
	Truncated bool           `json:"truncated,omitempty" jsonschema:"true when limit cut the merged view (older events exist in the rings)"`
}

// eventsRecent is the polling half of the event face: a LOCAL read of
// the rings — no daemon call, no lease. Registered with the static set
// (contract name), but its content rides the dynamic refresh: with the
// refresh off there is no board list and the tool says so.
func (ts *toolset) eventsRecent(_ context.Context, _ *mcpsdk.CallToolRequest, in eventsRecentIn) (*mcpsdk.CallToolResult, eventsRecentOut, error) {
	if in.Limit < 0 {
		return nil, eventsRecentOut{}, fmt.Errorf("api: events_recent: limit must be ≥ 0 (got %d)", in.Limit)
	}
	if in.Limit == 0 {
		in.Limit = 50
	}
	es := ts.ev
	mac6, err := es.resolve(in.Board)
	if err != nil {
		return nil, eventsRecentOut{}, fmt.Errorf("api: events_recent: %v", err)
	}
	es.mu.Lock()
	var events []ringEvent
	var dropped map[string]int
	var truncated bool
	if ring, ok := es.rings[mac6]; ok {
		events, dropped, truncated = ring.recent(in.SourcePrefix, in.Limit)
	} else {
		events, dropped = []ringEvent{}, map[string]int{}
	}
	es.mu.Unlock()
	return nil, eventsRecentOut{Board: mac6, Events: events, Dropped: dropped, Truncated: truncated}, nil
}
