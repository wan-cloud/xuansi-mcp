// proto.go — the daemon↔agent internal wire contract (unix socket +
// length-prefixed JSON, internal-readability first). This file is the single
// source of truth for the message shapes; the MCP layer codes against
// this comment.
//
// # Framing
//
//	[u32 BE len][len bytes of UTF-8 JSON]
//
// len counts ONLY the JSON payload. Messages above MaxMsgBytes (1 MiB —
// the largest legitimate payload is a chunked fs_write: ~786KB of file
// bytes base64-encoded with ample margin; the board itself carries the
// file 64 KiB at a time over the chunked transport) are a protocol
// violation: the writer refuses them and the reader drops the
// connection.
//
// # Message types (the "type" key discriminates)
//
// Request  {"type": <req type>, "id": <int>, ...params}
// Reply    {"type":"reply", "id", "result" | "error"}
// Event    {"type":"event", "board": <mac6>, "event": {"source","data"}}
// CaptureDone {"type":"capture_done", "capture_id", "path", "bytes",
// "reason":"limit"|"stopped"|"error"} (MB-level capture completion
// push; documented here first)
//
// Every request gets exactly one reply carrying the same id. Events are
// pushed unsolicited (only after watch_events established the
// subscription for that connection) and carry no id.
//
// # Delivery policy (per agent connection)
//
// Each connection's outbound queue holds 256 messages — its replies and
// its event pushes. Events are fire-and-forget (the fw's tap semantics):
// an event that meets a full queue is dropped (logged), so a slow
// consumer can never stall the board's read loop. Replies are never
// SILENTLY dropped: a reply that meets a full queue evicts the OLDEST
// QUEUED EVENT (logged) — a slow agent still receives every answer, at
// the price of its oldest unseen events. The one wedged shape — a
// client that pipelines so many requests the queue holds nothing but
// replies, then stops reading — is bounded, never blocking: the daemon
// waits up to 1s for the writer to drain (with the connection's queue
// lock released, so every other connection keeps being served), then
// evicts the OLDEST QUEUED REPLY — logged and counted. Nothing in the
// delivery path may stall the daemon.
//
// # Requests
//
//	list_boards    {}                          → {boards:[{mac6,alias,sources,host,ip,port,usb_path,fw,fw_version,model?,model_source,model_id?,mfg_date?,protocol_ver,boot_epoch?,reset_reason?,chip?,ota_slot?,ota_img_state?,ota_sha?,last_seen?,transport,last_seen_age_ms,stale,sec,psk,lease:{holder,since,session,grace_deadline?}|null}],mdns_error}   (model/model_source: the model chain's verdict on both rows — model_source is always conf | efuse | unknown; model is absent when unknown, and also when efuse names a record the daemon's model table lacks; model_id/mfg_date: the raw eFuse record, present together — whatever the verdict — iff the sighting carried one; sec/psk: the channel-security face — sec is noise1 | none | unknown (the hello sighting's own word, else the daemon's dial experience, else the TXT advertisement, else unknown), psk is ok | mismatch | unknown (the Noise key check's verdict; status words only, never key material))
//	board_status   {board}                      → {board:{... (the list_boards row shape, sec/psk included)}, connected, transport, last_seen_age_ms, stale, lease:{holder,since,session,grace_deadline}?|null, scripts?, scripts_error?}
//	lease          {board, holder?, transport?} → {board, holder, session, transport:"tcp"|"usb", rebooted:bool, transport_note?}
//	release        {board, holder?}             → {board, holder}
//	eval           {board, code, args?, holder?} → {out, value?}   (lease required)
//	submit         {board, code, tag, args?, holder?} → board ack {tag, queued}  (lease required)
//	script_start   {board, name, code, holder?}  → board ack       (lease required; runs under the LEASE's session namespace — the eval-session rule)
//	script_stop    {board, name, holder?}        → board ack       (lease required)
//	fs_write       {board, path, data, holder?, sha256?} → {size}     (lease required; data = base64 (JSON []byte). Chunks are 64KB: <=65472B with no sha256 key is one verbatim fs.write; everything else rides the chunked transport — fs.write_part per 65472B chunk + one fs.write_commit carrying the payload's sha256 — transparent here: same request, same {size} reply. A PRESENT sha256 key (64 hex) switches the write to the verified path for ANY size: even a small payload rides write_part + commit and the board's own commit-sha verdict is the verification (the daemon refuses a malformed sha with zero board contact))
//	fs_read        {board, path}                 → {data: base64}  (read-only, no lease; assembled from fs.read_part windows — files beyond the fw's 64KB chunk come back complete; reply shape unchanged. The independent read tool — the push path no longer reads back)
//	fs_rm          {board, path, holder?}        → {}              (lease required; the removal path — the board's own fs.rm {path} verbatim, same gate as fs_write; a missing file is the board's api not-found, class/msg unmodified)
//	session_reset  {board, session?, holder?}    → {stopped:n}     (lease required; session omitted = 0. The board's own session.reset {session} verbatim under eval's gate — releases that session's scripts AND pins. ns-0 is where bare evals claim pins (owner _eval, shared across evals): the early full HIL could only sweep it by the release-lease/re-lease detour because session.* is deliberately outside the ops allowlist — THIS request type is the dedicated path instead. {stopped:n} counts scripts stopped (a pins-only ns-0 sweep answers 0 while still releasing the pins); board error class/msg crosses unmodified)
//	job_wait       {board, tag, timeout_ms}      → {done:bool, value?, error?, elapsed_ms}  (read-only, NO lease, never dials the board — the daemon parks on its OWN event tap for the job's completion event. Tracks jobs SUBMITTED THROUGH THIS daemon (the board direct-delivers job events to the submitting connection — a foreign connection's jobs are invisible, honestly): a tag never submitted and never seen is an api refusal; done:true carries the job's bridged value, or error {class, msg, hint — the cleanup ritual} when the job died; timeout_ms 1..55000 bounds the wait (under the 60s request ceiling) and a timeout answers {done:false, elapsed_ms} — a RESULT, never an error)
//	watch_events   {board, source?}              → {board}         (subscribes THIS connection; source, when given, is additionally events.subscribe'd board-side)
//	op             {board, op, args?, holder?}   → board reply result  (the ops face — see below)
//	capture_start  {board, source, max_bytes?, max_seconds?, dest?, holder?} → {capture_id, path}  (lease required; see the capture section below)
//	capture_stop   {capture_id}                  → {path, bytes, reason:"stopped"}
//	boards_pin     {mac6, ip, port}              → {pinned, endpoint}  (declares the registry's pin source — see the pin section below)
//	boards_unpin   {mac6}                        → {unpinned}       (removes exactly the pin declaration)
//	boards_alias   {board, alias}                → {aliased, alias}  (names a board in boards.conf — see the alias face below)
//	boards_unalias {board}                       → {unaliased}       (removes a pure alias line — the alias face below)
//	ota.push       {boards[], path, sha256?, activate?, confirm?, force?} → {rows:[…]}  (the fleet push — see the OTA section below)
//	ota.status     {board}                       → the board's ota.status verbatim + board  (ro, no lease — see the OTA section below)
//	daemon_info    {}                            → {version, pid, sock, started_at}  (the daemon's own identity — v0.8.1: version is Opts.Version ("" in bare builds), pid the daemon process's, sock the unix socket path, started_at the daemon's New time as RFC3339 UTC. Holder-less, zero board contact. The version-handoff pair's read half: a client's spawn probes it before deciding whether the running daemon matches it)
//	board_logs     {board, limit?, boot_epoch?, query?, sync?} → {board, entries, count, total_matched, truncated, synced, sync_error?, path, bytes_on_disk}  (the board's PERSISTED log history, read off disk — works for an offline board (an exact 6-hex mac6 needs no discovery; post-mortem inspection). entries are the matched tail, oldest→newest, newest limit kept (default 100, max 1000; total_matched + truncated carry the cut); boot_epoch filters to one boot; query is a case-insensitive substring on the text. sync (default true) flushes fresh lines off an ALREADY-WARM controller first — never a cold dial; a sync failure is non-fatal (sync_error carries it, the disk history still answers). Holder-less, zero lease)
//	window_open    {board | all, ttl_ms?, reason?, force?, renew_only?} → {window, yielded[], dropped_leases[]}  (opens the maintenance seat window — see the seat-window section below)
//	window_close   {board | all}  → {closed, boards[], all}  (ends the seat window(s) — see the seat-window section below)
//	window_status  {}            → {active, all?, boards?, leases}  (the active seat windows — see the seat-window section below)
//	ping           {}                            → {ok:true, version, pid, sock, started_at}  (daemon_info + ok — the backwards-compatible liveness probe; answers ok as long as the daemon reads the wire)
//	shutdown_if_idle {}                          → {shutdown:bool}  (the version-handoff pair's action half — v0.8.1: a daemon with no OTHER connections, no live captures, no held leases and no open maintenance seat window stands itself down: it answers {shutdown:true, pid} and closes its idle-exit channel ~25ms later (the reply-flush window), so `xuansi serve`'s main loop walks its ordinary graceful shutdown — socket removed, board links closed, board-side scripts keep running. A BUSY daemon refuses with the census: {shutdown:false, busy:true, clients, leases, captures, pid} plus seat_windows (the active window count) whenever it is above zero — an open seat window is work-in-progress the census counts, so a windowed daemon is NEVER killed. A daemon already on its way out answers {shutdown:true, pid} again, idempotent-shaped)
//
// eval/submit/op args numbers: the fw args bridge is int-only (v3),
// so the daemon validates the args tree BEFORE any board contact — an
// integral float64 (JSON's only integer shape) converts to int64 and
// msgpack-encodes as an int; a non-integral float, or one at or beyond
// ±2^53 — where the float64 decode may have already corrupted a JSON
// integer literal client-side, a sign-symmetric hazard, hence a
// sign-symmetric guard — is a daemon-side "api" error naming the
// offending path under the face's prefix ("eval args: a.b[2]:
// non-integer or |v|≥2^53 number", same shape for op as "op args: …").
// The largest integers that cross are ±(2^53-1).
//
// # The ops face (op passthrough)
//
// op forwards ONE allowlisted board op over the warm controller under
// eval's lease gate — uniformly: EVERY allowlisted op requires the
// lease, including the read-only diag/caps ops (the gate is the face's
// shape, not each op's). The allowlist (server.go's opAllowlist — the
// single source; every rendered listing is sorted from it):
//
//	budget.get, budget.set, caps, diag.heapinfo, diag.i2cslave,
//	diag.pins, diag.stats, diag.streamtest, la.disarm, la.edge_arm,
//	la.info, la.listen_arm, la.read, la.sample_arm, la.stop,
//	log.read, lua.check, ota.abort, ota.activate, ota.begin,
//	ota.confirm, ota.status, wifi.off, wifi.setup, wifi.status
//
// diag.i2cslave toggles the board's INTERNAL I2C echo-slave loopback
// fixture ({mode:-1..1} = status/off/on) — the generated loopback
// drivers' sparring partner; it crosses under the same uniform gate
// and args walk as every other op.
//
// budget.get is the one assembled view: the frozen wire has no getter
// op (budget.set refuses its no-keys form), so the daemon reads caps —
// whose limits block reflects the runtime budgets — and projects the
// {eval_ms, event_ms} pair; the board never sees a budget.get op.
//
// args cross through the SAME numeric walk as eval/submit (controller
// rule): integral JSON numbers convert to int64 and msgpack-encode
// as ints (budget.set's counters would otherwise reach the fw as
// floats and be refused), while non-integral or ±2^53 numbers refuse
// daemon-side under the "op args:" prefix — every other value shape,
// strings included (wifi.setup's ssid/password), crosses verbatim (the
// board is the authority). The board's reply result — or its error
// class/msg, verbatim like eval's — is the reply. Anything else
// (eval/submit/fs.*/script.*/session.* and every other diag.*) is a
// daemon-side "server" class refusal naming the op: those faces keep
// their own request types with their own semantics.
//
// # Capture (the MB-level face)
//
//	capture_start {board, source, max_bytes?=64MiB, max_seconds?=600, dest?}
//	              → {capture_id, path}            (lease required)
//	capture_stop  {capture_id} → {path, bytes, reason:"stopped"}
//	push          {"type":"capture_done", capture_id, path, bytes,
//	              reason:"limit"|"stopped"|"error"}
//
// A capture spools one watched source to a host file (the daemon is
// the writer, the agent gets the path): $XDG_DATA_HOME/xuansi/captures/<UTC
// ts>-<mac6>-<source>-cap<N>.bin|.jsonl — uart/stdout land byte-exact
// as raw streams, gpio/net as JSON lines ({"ts","source","data"} per
// line, ts fixed-width RFC3339 nanos). The default name embeds the
// capture sequence N (the capture_id's number): unique by
// construction, even for two same-second starts of the same
// board+source. An explicit dest NEVER truncates: files open
// O_CREAT|O_EXCL, and a path owned by a live capture or an existing
// file is a server-class refusal naming the collision. source is the
// subscribable set gpio.N / uart1.rx / uart2.rx /
// stdout / net; "job" is refused with an api-class error (job
// results are direct-delivered to the submitting connection, not a
// subscribable source) and anything else is a server-class refusal.
// dest, when given, must be a bare basename (no separators) inside
// the captures root. The start subscribes the source board-side
// (events.subscribe, like watch_events); stopping does NOT
// unsubscribe — another watcher of the same source must not lose its
// events (daemon policy: subscriptions die with the connection only).
// Bounds clamp to 1..64MiB and 1..600s. A RAW chunk that would cross
// max_bytes is truncated so the file lands exactly on the cap; a JSON
// line that would cross is left UNWRITTEN (a truncated line would be
// corrupt JSON). The bounds end a capture (reason:"limit"),
// capture_stop ends it early (reason:"stopped", flushing the tail the
// tap already fed before the stop signal), a disk failure ends
// it as reason:"error"; daemon shutdown with live captures ends them
// reason:"stopped" (a shutdown is a deliberate stop, not a failure).
// Every ending pushes capture_done exactly once to the starting
// connection; capture_stop on an unknown/finished id is a server-class
// error (the push carries the reason that actually won any race).
//
// BOARD selectors are mac6 / alias / hostname prefixes resolved by the
// discovery registry: unique prefix hits, ambiguity or no
// match is a structured error listing candidates.
//
// # board.reboot (the synthesized boot-visibility event, with the
// boot-cause history ring)
//
// The daemon sights each board's boot identity at every tapped hello
// (boot_epoch, the fw's NVS per-boot counter). A CHANGED epoch fires
// one board event — source "board", data {kind:"board.reboot", board,
// prev_epoch, new_epoch, reset_reason, gap_ms, [fw_build pair],
// [fw_version pair], [reasons], [reasons_partial]} — fanned out to
// watchers like any board event. A same-epoch redial is not a reboot
// (redial ≠ reboot); epoch 0 (a fw without the key) is "unknown" and never
// fires on its own (0→N does — a reflash reboots). The baseline is
// in-memory: a daemon restart re-baselines silently.
//
// reasons (protocol v6 fw) recovers the boot-causes an epoch delta > 1
// would otherwise lose: the fw's NVS last-8 reset-reason ring (hello
// reset_history, oldest→newest, its final entry this boot's reason)
// contributes its tail delta entries — so reasons[last] ==
// reset_reason, always. delta ≤ 1: the key is absent (nothing was
// lost). delta > 8 (or a ring shorter than delta): the 8 (or fewer)
// kept entries ride and reasons_partial:true flags the cut. Pre-v6 fw
// (no ring): the key is absent, honestly.
//
// # board.transport (the synthesized route-switch event)
//
// The daemon fires one board event on every switch of a daemon-held
// controller link — source "board", data {kind:"transport", from, to,
// rebooted} — fanned out like any board event. from is the route in
// hand before the switch ("" when no live controller), to the route
// after ("tcp"/"usb"); rebooted is the honest two-state verdict:
// false when the switch took the USB route through a NO-RESET CDC
// open (the default — the board's live session, running scripts, pin
// claims and boot_epoch all survive) or upgraded back to TCP (redial
// ≠ reboot); true only when the board was unresponsive on the
// USB open and the daemon's ONE-SHOT reset fallback rebooted it
// (running scripts died). The switch sites:
//
//   - any lease taking the USB route with a fresh open (auto-fallback
//     or explicit; from "tcp" or "" → "usb", rebooted per the actual
//     connect — false on the no-reset open, true only after the
//     reset fallback);
//   - the USB→TCP upgrade — a default lease finding a warm USB
//     controller with TCP live again ("usb" → "tcp", rebooted:false —
//     redial ≠ reboot), OR the endpoint-drift seam rebuild closing
//     a live USB route whose fresh resolution is TCP-capable
//     (supervisor()'s rebuild branch — the same upgrade completing
//     outside any lease; TCP revived WITH an endpoint change).
//
// A same-route re-lease, a release/shutdown yield (the route drops to
// none, not to another route), and mere redials never fire.
//
// # The pin face
//
// boards_pin {mac6, ip, port} declares the registry's third source:
// an explicit endpoint for a board this host's discovery cannot route
// (cross-subnet mDNS blindness, multicast-blocked APs). The pin takes
// effect IMMEDIATELY (list_boards shows the entry with source "pin"
// right away; a still-undiscovered board appears as a pin-only entry)
// and survives every discovery refresh — the pinned endpoint also
// OVERRIDES the mdns face's address while pinned (the pin exists
// because discovery gets this board's route wrong for this host).
// Dial priority is usb > pin > mdns. Runtime pins are in-memory
// daemon state (they do not survive a daemon restart); the durable
// form is boards.conf's `name=mac6@ip:port` line, read at daemon
// start. boards_unpin removes exactly the pin declaration — a board
// another source still sees keeps that face; a pin-only entry
// degrades to last-known (stale). A bad mac6 / empty ip / port
// outside 1..65535 is a "server" class refusal (the registry is the
// validator; a refused pin materializes nothing).
//
// # The alias face (the boards.conf write face)
//
// boards_alias {board, alias} names a board: the alias takes effect
// IMMEDIATELY (list_boards/board_status show it and it is a selector
// at once) and is PERSISTED in the daemon's boards.conf — the single
// source of truth: a restart re-reads the file, so there is no
// in-memory-only alias and no precedence rule. board is the ordinary
// selector (so a board can be renamed through the alias it already
// has); the reply echoes the resolved mac6 and the alias as written.
//
// The file is human-writable too, and the daemon's edit is narrow: on
// the board's existing line ONLY the name changes — an @endpoint,
// key=value tokens, comments, blank or malformed lines and every other
// byte (line endings included) stay exactly as they are. A board with
// no line gets `alias=mac6` added after the file's last complete line
// (a file that does not end with a newline still does not); a missing
// file is created at the daemon's boards-file path (`xuansi serve
// --boards-file`, by default the user config dir's xuansi/boards.conf).
//
// boards_unalias {board} removes the alias again — but ONLY by
// deleting a pure alias line (`alias=mac6` and nothing else). A line
// that also declares an @endpoint or key=value tokens is refused with
// the line quoted and the coach naming the safe edit (nothing is
// written); so is a board named on more than one line. The safe edit
// is to RENAME the name to the board's own mac6 — by hand, or right
// here as boards_alias{board, alias: <its mac6>} — which keeps the
// endpoint and the model and leaves the board answering to its mac6
// as an unaliased board does. A boards.conf line needs its name: one
// without it (or no line at all) parses to nothing, and the endpoint
// and model= on it are lost at the next start. A board that was never
// aliased answers success (idempotent-shaped).
//
// Refusals: a selector naming no board, or more than one, is the
// usual no_board / ambiguous; an alias outside
// ^[a-z0-9][a-z0-9_-]{0,31}$, one another board already answers to
// (another board's alias, or a prefix of a known mac6 or hostname —
// Resolve's own rules), or a payload line is a "server" class refusal
// carrying the coach. Uniqueness is checked against the boards the
// daemon knows at write time; a board discovered later that collides
// surfaces through the ordinary selector-ambiguity error.
//
// The daemon reads boards.conf when it starts: a hand edit takes
// effect at the next daemon start (the running daemon keeps the
// aliases it read, apart from what these two requests change), and a
// hand edit racing an alias write inside one read-modify-write window
// ends last-writer-wins (single-operator discipline).
//
// # The seat window (the maintenance stand-down)
//
// The seat window is the daemon's maintenance gate: while a window is
// active, the windowed board belongs to an EXTERNAL tool (a flasher, a
// bench operator, another daemon), and the daemon stands down — every
// board-touching request (the seventeen types: lease, release, eval,
// submit, script_start, script_stop, fs_write, fs_read, fs_rm,
// session_reset, op, watch_events, stream_read, capture_start,
// la_capture, ota.push, ota.status) is refused with class busy BEFORE
// its handler runs: zero dials, zero ops, message naming the target,
// the window's scope, expires_at and reason. A per-board window covers
// exactly that board; the fleet window (all) covers every board,
// including ids the daemon has not resolved. ota.push checks EVERY
// selector in boards[] before touching any board.
//
// The read-only faces keep answering without contact: board_status
// skips its script.list leg (reply carries seat_window), board_logs
// skips the warm sync (synced:false, sync_error:"seat window active";
// the disk history still answers), list_boards rows carry seat_window,
// daemon_info carries seat_windows while any window is active.
//
//	window_open {board | all, ttl_ms?, reason?, force?, renew_only?}
//
// Exactly one of board (an ordinary selector, or an exact 6-hex mac6
// for a board the daemon cannot resolve right now — offline boards are
// windowable) or all (the fleet window). ttl_ms 0 takes the 30m
// default; negative or beyond the 4h cap is an api refusal; opening
// over an active window renews it (opened_at preserved, deadline
// moved, reason replaced when non-empty) and renew_only:true refuses
// api-class when the target is not already active. reason is the human
// note the status faces carry. Boards with a live lease refuse the
// open class held (holder(s) named, zero side effects) unless force,
// which drops the leases WITHOUT the session.reset teardown. The
// window is persisted BEFORE the warm controllers yield, so no
// concurrent request can redial while the links close. Yielded links
// are listed in yielded (a TCP close releases the board's controller
// slot by itself; a USB link gets the voluntary observer hello first);
// dropped_leases lists the force-dropped boards.
//
//	window_close {board | all} → {closed, boards[], all}
//
// close{board} ends exactly that board's window; close{all} ends ALL
// maintenance: the fleet window (all:true in the reply) plus every
// per-board window (boards carries the swept mac6s). Idempotent: a
// clean no-op replies closed:false.
//
//	window_status {} → {active, all?, boards?, leases}
//
// active is the count of live windows; all and boards (a mac6-keyed
// map) are present exactly while non-empty. Every window renders
// {scope, board?, opened_at, expires_at, remaining_s, reason?}.
// leases is the live-lease map keyed by mac6, each entry the same
// lease shape list_boards' lease column renders (holder, session,
// since, grace_deadline only while grace counts down), read off the
// same no-teardown snapshot window_open's held check reads (zero
// board contact; a due grace lease stays invisible — the reaper owns
// it). The daemon leg always carries the key, {} when nothing is
// held.
//
// The window state is persisted atomically (Opts.SeatWindowPath; the
// serve face uses the per-OS state dir's seat-window.json), so a
// window opened while the daemon is down is honored from the first
// millisecond it starts, and an expired window prunes itself on the
// next use.
//
// # Transport (the lease route decision)
//
// lease's optional "transport" field still OVERRIDES; omitted, the
// DAEMON resolves the route from the live registry sources:
//
//	"" (absent)            the daemon decides — a TCP-capable source
//	                       (pin/mdns) live ⇒ tcp (NEVER a gratuitous
//	                       USB route, whatever USB's state; the lease
//	                       itself touches no board); only USB live ⇒
//	                       usb, the AUTO-FALLBACK: the CDC open happens
//	                       AT LEASE TIME with NO RESET (rebooted:false,
//	                       the no-reset disclosure in the reply —
//	                       scripts, pins and boot_epoch survive; an
//	                       unresponsive board trips the daemon's
//	                       ONE-SHOT reset fallback, disclosed as
//	                       rebooted:true + the reboot note — never
//	                       silent); no live source ⇒ the host-side
//	                       lease of an unreachable board (ops refuse
//	                       fast with cause "source gone").
//	"tcp"                  force the TCP route (honest unreachable at
//	                       op time when TCP is dead — never a silent
//	                       USB open).
//	"usb"                  force the USB route: same no-reset default,
//	                       same disclosure.
//
// The reply always names the resolved route: transport ("tcp"/"usb"),
// rebooted (the honest two-state verdict: false on a no-reset open —
// which preserves the board's live session — and on a warm re-lease
// riding the existing session; true only when THIS lease's connect
// rebooted an unresponsive board through the one-shot reset
// fallback), and transport_note (the disclosure text, present on every
// usb-route lease). The held/refusal checks run BEFORE any USB open
// (a board leased by someone else must not be touched); a lease whose
// USB open then fails stays held host-side (release or retry).
//
// USB→TCP upgrade: a default (or explicit-tcp) lease that finds a
// warm USB controller with TCP live again YIELDS the controller slot and
// re-arms the TCP route (no board touch; the first op dials) — one
// board.transport event carries the switch (below).
//
// The same route truth extends to the two seams a lease does not
// sit on. The DRIFT rebuild (any Host/IP/Port/USBPath change re-faces
// the registry entry) carries a live USB controller across the seam
// when the USBPath is unchanged and the fresh resolution still
// decides USB — no close, no re-open (a re-open is a gratuitous
// dial), no event; a drift that closes a live USB route with TCP
// capable is the usb→tcp upgrade above. The COLD-REDIAL seam (an op
// finding no live controller — the route died under the lease: wifi
// transition, drift close, a dead CDC link) re-applies the lease's
// decision: a live default lease with only USB live re-opens the CDC
// fallback (no reset by default; the one-shot reset fallback only
// when the board answers nothing — disclosed as the board.transport
// event tcp→usb), so a release→re-lease is never the recovery ritual;
// an explicit "tcp" lease keeps the honest TCP failure, and an
// UNLEASED crossing keeps the TCP-only redial (no CDC dial without a
// holder's consent).
//
// Warm-controller reuse stays transport-agnostic: whichever controller
// is live serves every subsequent request — a USB lease's warm link
// carries default-transport ops up to release, with no implicit
// dialing of the other seam. Releasing a USB-transport lease (and
// daemon shutdown on a live USB controller) voluntarily YIELDS the
// controller slot first (the controller-slot yield — observer hello,
// then close): the
// board cannot see a CDC close, so this is what lets the next TCP
// lease take controller without any reboot ritual.
// An unknown transport value is a "server" class error.
//
// # The OTA face (protocol v10)
//
// ota.push stages one host-side image on every listed board in
// parallel (each board over its own lane — the daemon NEVER opens CDC
// for OTA: the 2026-11-15 rule; a board whose live route is USB is
// refused) and answers one row per board:
// {board, from:{ver,slot,sha}, to:{ver,slot,sha}, outcome, detail,
// seconds} with outcome ∈ pushed | no-op | rolled-back | refused |
// failed. Identity is the image's OWN esp_app_desc (offset 0x20:
// version + app_elf_sha256 — the same bytes the fw reads its running
// header with); the activate leg's proof is the triple match host-
// parse == activate-receipt == post-reboot hello. Preflight per board:
// a running image already matching the bin's elf sha answers no-op;
// running img_state=pending_verify refuses (the IDF refuses a new
// begin — confirm or wait the 45s milestone); active leases / live LA
// captures / running scripts refuse with the occupants listed unless
// force (the reboot kills them); residual writing state is aborted
// first; a staged image matching the bin (len + transport sha) skips
// the transport. A bad image (wrong app_desc magic), a pinned-sha
// mismatch or an over-slot size refuses the WHOLE push with zero board
// contact. activate=false leaves the image staged (otadata untouched).
// A rolled-back row is the DESIGN landing of a bad image: the
// bootloader returned the previous version, still online — a verdict,
// not a fault. The request carries its own ceiling above the 60s
// default (the reboot-return wait alone is bounded at 60s; the TCP
// return measured at ~8s).
//
// ota.status is the ro observation request: the board's ota.status
// result verbatim plus {board}, no lease (the op face's allowlisted
// ota.status is the lease-gated direct control for the same op).
//
// # Holder semantics (the lease identity — read this twice)
//
// The lease holder is a client-supplied string carried on requests
// ("holder"). A connection's holder binds at its first request that
// carries one; afterwards a different holder on the same connection is
// a "holder" class error. Requests without "holder" act as the
// connection's bound holder; a connection that never supplied one uses
// a generated per-connection id.
//
// A socket disconnect is the agent-gone signal: every live lease of
// that holder enters the grace TTL (board state KEPT). Re-entering
// within the TTL — from ANY connection — re-supplies the same holder
// and the lease is adopted back live without touching the board
// (scripts keep running, pins stay claimed). This is how the CLI
// (xuansi lease --holder H … eval --holder H) and the MCP layer's agents
// survive across invocations/processes.
//
// # Error taxonomy ({"error":{"class","msg","hint"?}})
//
// Board op errors preserve the fw class and msg VERBATIM (the six bench
// classes oom/compile/rt/api/budget/timeout, plus the frame-layer
// class protocol, including ` at byte N` suffixes). Daemon-side
// classes: held (fields holder/since/grace_expiry present), not_held,
// teardown (retry shortly), no_board, ambiguous, holder (connection
// bound to a different holder), unreachable (dial/hello failed),
// psk_mismatch (the Noise channel's key check failed — the board IS
// a Noise board whose PSK does not match this host's vault; retrying
// the same dial cannot change it; carries the hint field coaching the
// USB reconcile), legacy_refused (the board speaks plaintext TCP only
// and legacy plaintext is not allowed — carries the hint field
// coaching the USB reconcile and the daemon's
// --allow-legacy-plaintext opt-in), slot_held (controller arbitration
// window exhausted — the deliberate
// reset, via the USB route's one-shot fallback or an explicit reset
// dial, is the caller's explicit last resort), busy (the target sits
// inside an active maintenance seat window — zero board contact, the
// msg names the target, scope, expires_at and reason), api
// (daemon-side refusals that deliberately mirror the board's own
// class: eval/submit args numbers that cannot cross the int-only args
// bridge — see the args note above), server (malformed request, unknown
// type, bad params, bad transport, off-allowlist op). The fs_write
// 16 KiB cap refusal is gone: bigger writes ride the chunked
// transport instead of being refused.
//
// # Board-pathology fields (board-touching failures)
//
// A board-touching op that fails TRANSPORT-side (never reached the
// board, lost the link, or could not take the controller slot) carries
// two extra fields inside error: cause ∈ {"source gone" (no live
// discovery source — refused with zero dial), "dial failed" (endpoint
// did not answer within the bounded ~18s dial), "link dead" (the
// connection died under the op, or the op could not complete over
// it — the daemon re-establishes; resend is reasonable), "arbitration"
// (the controller-slot arbitration window exhausted)} and last_seen_age_ms (int;
// milliseconds since the daemon's last protocol crossing with the
// board, -1 = never crossed). A board-ANSWERED error (class
// oom/compile/rt/api/budget/timeout/protocol crossing verbatim) means
// the board WAS reached — those carry neither field.
package server

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"xuansi/internal/la"
)

// ErrMsgOversize is WriteMsg's size refusal, distinguishable from an
// IO failure with errors.Is: an outbound message above MaxMsgBytes is
// a daemon-side construction bug (the writer built a reply the wire
// refuses), NOT a dead peer — the connection must survive it (an
// eval reply embedding a full 1 MiB frames window once
// rendered ~1.37 MiB after base64, and writeLoop treated the refusal
// as a dead peer, tearing down a healthy connection instead of
// answering — the caller never saw the stall's cause).
var ErrMsgOversize = errors.New("server: message exceeds the frame cap")

// MaxMsgBytes caps one framed message (see the framing contract above).
const MaxMsgBytes = 1 << 20

// Request is one client request. Only the fields the documented request
// types read are typed; unknown keys are ignored.
type Request struct {
	Type   string `json:"type"`
	ID     int64  `json:"id"`
	Board  string `json:"board,omitempty"`
	Holder string `json:"holder,omitempty"`
	// Transport selects the lease route: "" (default) = the daemon
	// decides from the live sources (TCP when a TCP-capable source is
	// live; the USB auto-fallback — no reset by default, with the
	// honest rebooted disclosure in the reply — when only USB is),
	// "tcp" forces the TCP route, "usb" forces the fallback with the
	// same no-reset default. Lease only; see the transport contract
	// above. Unknown values are a "server" class error. The explicit
	// choice PINS the route for the lease's life: drift rebuilds
	// and cold redials re-apply it — an explicit "tcp" never falls
	// back to USB at op time, and the pin clears at release.
	Transport string `json:"transport,omitempty"`
	// RelayToken is stream_relay's seat-window exception: the token the
	// ACTIVE window minted (window_open's reply carries it; memory-only
	// — a daemon restart loses it, renew re-mints). A board-touching
	// request inside a window refuses busy; a stream_relay carrying the
	// current window's token is the one passage. Coordination state,
	// not a security boundary.
	RelayToken string `json:"relay_token,omitempty"`
	// Version is fw_fetch's pinned fw version ("x.y.z"; "" or "latest"
	// rides the stable entry).
	Version string `json:"version,omitempty"`
	// URL overrides the distribution root/manifest for fw_versions and
	// fw_fetch (tests and mirrors; "" = the default
	// images-repo entry).
	URL    string `json:"url,omitempty"`
	Code   string `json:"code,omitempty"`
	Tag    string `json:"tag,omitempty"`
	Name   string `json:"name,omitempty"`
	Path   string `json:"path,omitempty"`
	Data   []byte `json:"data,omitempty"` // JSON base64 ↔ board bin
	Source string `json:"source,omitempty"`
	// Op is the op passthrough request's board op — allowlisted (see
	// the ops-face note in the contract above); eval/submit/fs/script/
	// session ops are NOT reachable through it.
	Op   string `json:"op,omitempty"`
	Args any    `json:"args,omitempty"` // eval/submit: array|map → Lua ARGS; op: the op's args object — numbers validated daemon-side either way
	// Session is session_reset's target namespace — 0 (the bare-eval
	// membership) when omitted; see the session_reset contract line.
	Session int `json:"session,omitempty"`
	// CaptureID addresses one capture (capture_stop's target).
	CaptureID string `json:"capture_id,omitempty"`
	// MaxBytes / MaxSeconds bound one capture (0 = the 64MiB / 600s
	// defaults; clamped 1..64MiB and 1..600 daemon-side).
	MaxBytes   int64 `json:"max_bytes,omitempty"`
	MaxSeconds int64 `json:"max_seconds,omitempty"`
	// Ch is stream_read's channel (the stream-channel domain 1..254; 254
	// = the diag.streamtest channel). Max optionally bounds the batch's
	// frame count (0 = the board's default; 1..64).
	Ch  int   `json:"ch,omitempty"`
	Max int64 `json:"max,omitempty"`
	// Dest overrides a capture's filename (a bare basename inside the
	// captures root — path separators are refused daemon-side).
	Dest string `json:"dest,omitempty"`
	// BudgetMs is eval/submit's per-call budget override (protocol
	// v6): 1..30000 forwarded to the board as the args key budget_ms for
	// THIS call only; 0 (omitted) = the session budget, wire key absent.
	// The reply wait derives from it daemon-side (replclient's
	// opTimeoutFor: budget+margin), so a budgeted call is never cut off
	// by the fixed eval ceiling.
	BudgetMs int64 `json:"budget_ms,omitempty"`
	// Sha256 is fs_write's expected-content digest: when
	// present (64 hex chars — anything else is a zero-contact api
	// refusal) the write rides the VERIFIED path for any size, the
	// chunked transport landing the file with one fs.write_commit
	// carrying this sha; the board's own commit verdict (its
	// chunk-by-chunk ledger) is the verification. Absent = the classic
	// split (<=65472B one fs.write, above it the chunked transport with
	// the daemon-computed digest).
	Sha256 string `json:"sha256,omitempty"`
	// TimeoutMS bounds job_wait's park on the event tap (1..55000 —
	// under the 60s per-request ceiling so the timeout reply always
	// leaves the daemon before the request ctx dies).
	TimeoutMS int64 `json:"timeout_ms,omitempty"`
	// Mac6 is boards_pin/boards_unpin's exact board id: 6 hex
	// chars, validated — never a selector.
	Mac6 string `json:"mac6,omitempty"`
	// Alias is boards_alias's new name for Board (the ordinary board
	// selector, resolved daemon-side) — validated by the registry
	// against the alias charset and the boards it knows, then written
	// to boards.conf verbatim.
	Alias string `json:"alias,omitempty"`
	// IP/Port are boards_pin's pinned endpoint (validated daemon-side;
	// the reply echoes the joined endpoint).
	IP   string `json:"ip,omitempty"`
	Port int    `json:"port,omitempty"`

	// The LA capture fields (protocol v9). LaPort/LaPin/Baud/RingKB
	// arm the listen engine (la_capture): LaPort selects the hw UART
	// (1..2), LaPin the explicit GPIO, Baud the int 1200..5000000 or
	// the string "auto", RingKB the on-board ring (REQUIRED
	// 64..4096 — no fw default on any arm, the edge/samples shape);
	// MaxSeconds rides la_capture as the time bound (seconds → the
	// fw's max_ms, clamped 1..600 like capture's) and stretches this
	// request's OWN ceiling past the 60s default (Server.process). CaptureID addresses one landed object
	// (la_info/la_frames/la_repeat/la_decode_uart). IdleNS overrides
	// la_frames' idle threshold (0 = the capture's own). Baud (int
	// only there) and Parity ("" | "E" | "O") are la_decode_uart's
	// params. Mode gates la_capture's mode domain — "listen" (default)
	// and "edge".
	Mode   string `json:"mode,omitempty"`
	LaPort int    `json:"la_port,omitempty"`
	LaPin  int    `json:"la_pin,omitempty"`
	Baud   any    `json:"baud,omitempty"`
	RingKB int    `json:"ring_kb,omitempty"`
	IdleNS uint64 `json:"idle_ns,omitempty"`
	Parity string `json:"parity,omitempty"`

	// The edge face. Pins arm the edge engine (la_capture mode
	// "edge": 1..4 GPIOs, no port/baud); Trig is the optional trigger
	// (pin ∈ pins, kind edge_r|edge_f|level, level for kind=level,
	// pre_kb < ring_kb).
	Pins []int        `json:"pins,omitempty"`
	Trig *la.TrigMeta `json:"trig,omitempty"`

	// The edge analysis crossings: FromNS/ToNS bound la_edges/
	// la_runs ([from, to) absolute ns, 0 = open); Max bounds their
	// rows (default 256, hard cap 4096); Kind/Bins are la_hist's
	// (kind pulse|period; bins 2..256, 0 = 32); A/B are la_measure's
	// two points ({t_ns} or {edge_i}, exactly one each); CaptureIDB
	// is la_diff's second capture; Proto is la_decode_wire's
	// (onewire|ws2812).
	FromNS     uint64           `json:"from_ns,omitempty"`
	ToNS       uint64           `json:"to_ns,omitempty"`
	Kind       string           `json:"kind,omitempty"`
	Bins       int              `json:"bins,omitempty"`
	A          *la.MeasurePoint `json:"a,omitempty"`
	B          *la.MeasurePoint `json:"b,omitempty"`
	CaptureIDB string           `json:"capture_id_b,omitempty"`
	Proto      string           `json:"proto,omitempty"`

	// The samples face. RateHz arms the sample engine
	// (la_capture mode "samples": one of the six notches
	// {1,2,5,10,20,40}MHz); Trig's samples vocabulary rides Ch
	// (0..7 = D0..D7) and the kind "bits" window (Mask/Value/Width).
	// BusMode/Cpol/Cpha/CSMask cross la_decode_bus's spi params
	// (BusMode 0..3, 0 = the default; the pointers carry presence —
	// one member of the pair given must agree with a nonzero mode);
	// SdaCh/SclCh cross the i2c channel override (nil = the 2/1
	// defaults).
	RateHz  int  `json:"rate_hz,omitempty"`
	BusMode int  `json:"bus_mode,omitempty"`
	Cpol    *int `json:"cpol,omitempty"`
	Cpha    *int `json:"cpha,omitempty"`
	CSMask  int  `json:"cs_mask,omitempty"`
	SdaCh   *int `json:"sda_ch,omitempty"`
	SclCh   *int `json:"scl_ch,omitempty"`

	// Stream flips la_capture into the live sliding-window
	// pull: the daemon reads 32640B windows off the LIVE ring as it
	// captures (the p90 budget cadence), the ring recycles behind the
	// read cursor, and the tail lands post-stop — listen/edge only
	// (samples refuse zero-contact: the 1..40MB/s stream outpaces the
	// measured 0.215-0.322MB/s link; edge+trig refuses:
	// the pre-trigger ring is circular — the live window opens after
	// fire only, arm trig-less to stream).
	Stream bool `json:"stream,omitempty"`

	// The LA analysis-extension fields (2026-11-17). Pattern
	// rides la_search (hex bytes for kind "bytes", a 0/1 string for
	// kind "bits"); MinNS/MaxNS/Level are the timing kind's predicate
	// (pointers: presence is the claim); WindowNS is la_adjacent's
	// window; Ratio is la_glitch's threshold multiplier; BinMS/
	// MaxBins are la_activity's; Fmt is la_export's ("vcd"). Ch (the
	// stream_read field above) re-rides as the LA channel selector
	// (0..7 samples / 0..len(pins)-1 edge); RateHz re-rides as
	// la_bits' explicit bit rate; Max re-rides as the row bound.
	Pattern  string   `json:"pattern,omitempty"`
	MinNS    *uint64  `json:"min_ns,omitempty"`
	MaxNS    *uint64  `json:"max_ns,omitempty"`
	Level    *int     `json:"level,omitempty"`
	WindowNS uint64   `json:"window_ns,omitempty"`
	Ratio    *float64 `json:"ratio,omitempty"`
	BinMS    int      `json:"bin_ms,omitempty"`
	MaxBins  int      `json:"max_bins,omitempty"`
	Fmt      string   `json:"fmt,omitempty"`

	// The OTA fields (protocol v10). Boards lists ota.push's
	// targets (selectors, resolved daemon-side; the reply's rows key by
	// the RESOLVED mac6); Path is the host-side image file ota.push
	// stages; Sha256 optionally pins its full-file digest (64 hex —
	// a mismatch is a zero-contact api refusal); Activate carries the
	// wire's default-true as a tri-state (nil = activate: push, reboot,
	// verify; false = stage only); Confirm adds the post-activate
	// ota.confirm (the 45s pending milestone, cleared now); Force
	// overrides the occupants refusal (active leases / live LA captures
	// / running scripts — listed in the non-forced row's detail) — and
	// window_open re-rides it to drop live leases without teardown
	// instead of the held refusal.
	Boards   []string `json:"boards,omitempty"`
	Activate *bool    `json:"activate,omitempty"`
	Confirm  bool     `json:"confirm,omitempty"`
	Force    bool     `json:"force,omitempty"`

	// The per-board log face's fields (board_logs). Limit caps the
	// newest entries returned (0 = default 100; hard cap 1000; negative
	// is a server-class refusal); BootEpoch optionally filters to one
	// boot's entries (presence is the claim — 0 filters to legacy
	// epoch-less entries); Query is an optional case-insensitive
	// substring on the entry text; Sync carries the wire's default-true
	// as a tri-state (nil = flush fresh lines off an already-warm
	// controller before reading; false = pure offline disk read).
	Limit     int     `json:"limit,omitempty"`
	BootEpoch *uint64 `json:"boot_epoch,omitempty"`
	Query     string  `json:"query,omitempty"`
	Sync      *bool   `json:"sync,omitempty"`

	// The seat-window face's fields (window_open/window_close/
	// window_status — see the seat-window section above). All targets
	// the fleet window; window_open/window_close take EXACTLY ONE of
	// All or Board (an api refusal otherwise). TTLMS bounds window_open
	// in milliseconds (0 = DefaultSeatWindowTTL, 30m; negative or
	// beyond MaxSeatWindowTTL is an api refusal). Reason is the human
	// note the status faces carry. Force (the ota.push field re-ridden)
	// drops live leases without teardown instead of the held refusal.
	// RenewOnly refuses window_open when the targeted window is not
	// already active.
	All       bool   `json:"all,omitempty"`
	TTLMS     int64  `json:"ttl_ms,omitempty"`
	Reason    string `json:"reason,omitempty"`
	RenewOnly bool   `json:"renew_only,omitempty"`
}

// RPCError is the structured error half of a reply.
type RPCError struct {
	Class string `json:"class"`
	Msg   string `json:"msg"`
	// Hint is the coached next step for the two channel-security
	// classes (psk_mismatch, legacy_refused): the text names the USB
	// reconcile and the --allow-legacy-plaintext opt-in. Agents branch
	// on the CLASS, never on message text — the hint is the remedy,
	// not the classifier. Absent on every other class (the msg already
	// carries the story there).
	Hint string `json:"hint,omitempty"`
	// Held-detail fields (class "held" only): who holds it, since when,
	// and the grace deadline when the holder is gone.
	Holder      string `json:"holder,omitempty"`
	Since       string `json:"since,omitempty"`
	GraceExpiry string `json:"grace_expiry,omitempty"`
	// Board-pathology fields (board-touching failures only):
	// why the crossing failed and how long ago the daemon last reached
	// the board. Cause is one of the four-value taxonomy — "source gone"
	// (registry has no live source; refused with zero dial), "dial
	// failed" (endpoint did not answer within the bounded attempts),
	// "link dead" (connection died under the op, or the op could not
	// complete over it — daemon redials), "arbitration" (the
	// controller-slot arbitration window exhausted). LastSeenAgeMS is -1 when the
	// daemon never crossed the board at all. Both absent on non-board
	// errors (lease gating, malformed requests, board-ANSWERED errors —
	// an OpError crossed verbatim means the board was reached fine).
	Cause         string `json:"cause,omitempty"`
	LastSeenAgeMS *int64 `json:"last_seen_age_ms,omitempty"`
	// Agent-facing failure fields (the composer's shape — agentFail):
	// LeaseState is the failure moment's lease word — "held" (a live
	// lease), "grace" (the holder is gone, board state kept), "none".
	// Rebooted/ResetReason/BootEpoch carry the classified reboot
	// verdict of a failed board-touching op (BootEpoch = the
	// post-reboot epoch; a PRESENT false Rebooted is "checked, not a
	// reboot", absent is unchecked). All absent on non-board errors.
	LeaseState  string `json:"lease_state,omitempty"`
	Rebooted    *bool  `json:"rebooted,omitempty"`
	ResetReason string `json:"reset_reason,omitempty"`
	BootEpoch   *int64 `json:"boot_epoch,omitempty"`
}

// Error renders like a board error line: "<class>: <msg>", plus the
// pathology brackets when the daemon attaches them — cause,
// last_seen_age_ms, the lease word, and the joined reboot triple —
// the CLI and the MCP tool-error text are this exact string, so an
// agent reading either seat sees the cause and the last-contact age
// without a second call.
func (e *RPCError) Error() string {
	s := e.Class + ": " + e.Msg
	if e.Cause != "" {
		s += " [cause: " + e.Cause + "]"
	}
	if e.LastSeenAgeMS != nil {
		s += fmt.Sprintf(" [last_seen_age_ms: %d]", *e.LastSeenAgeMS)
	}
	if e.LeaseState != "" {
		s += " [lease: " + e.LeaseState + "]"
	}
	var rb []string
	if e.Rebooted != nil {
		rb = append(rb, fmt.Sprintf("rebooted: %t", *e.Rebooted))
	}
	if e.ResetReason != "" {
		rb = append(rb, "reset: "+e.ResetReason)
	}
	if e.BootEpoch != nil {
		rb = append(rb, fmt.Sprintf("boot_epoch: %d", *e.BootEpoch))
	}
	if len(rb) > 0 {
		s += " [" + strings.Join(rb, " ") + "]"
	}
	return s
}

// Reply is the response half of a request: exactly one per request id,
// carrying result XOR error.
type Reply struct {
	Type   string    `json:"type"` // "reply"
	ID     int64     `json:"id"`
	Result any       `json:"result,omitempty"`
	Error  *RPCError `json:"error,omitempty"`
}

// WireEvent is the event payload: source (gpio.N / uartN.rx /
// stdout / net / job; "board" for the daemon-synthesized kinds —
// board.reboot, transport) and its data map.
type WireEvent struct {
	Source string         `json:"source"`
	Data   map[string]any `json:"data,omitempty"`
}

// EventPush is the unsolicited board event: {"type":"event", board, event}.
type EventPush struct {
	Type  string    `json:"type"` // "event"
	Board string    `json:"board"`
	Event WireEvent `json:"event"`
}

// CaptureDone is the unsolicited capture-completion push:
// {"type":"capture_done", capture_id, path, bytes, reason}. It rides
// the starting connection's outbound queue with REPLY priority (never
// dropped for a full queue the way event pushes are — it is the only
// answer a blocking capture waiter gets).
type CaptureDone struct {
	Type      string `json:"type"` // "capture_done"
	CaptureID string `json:"capture_id"`
	Path      string `json:"path"`
	Bytes     int64  `json:"bytes"`
	Reason    string `json:"reason"` // "limit" | "stopped" | "error"
}

// WriteMsg frames and writes one JSON message.
func WriteMsg(w io.Writer, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("server: encode message: %w", err)
	}
	if len(payload) > MaxMsgBytes {
		return fmt.Errorf("%w: message %d bytes exceeds the %d limit", ErrMsgOversize, len(payload), MaxMsgBytes)
	}
	hdr := make([]byte, 4, 4+len(payload))
	binary.BigEndian.PutUint32(hdr, uint32(len(payload)))
	if _, err := w.Write(append(hdr, payload...)); err != nil {
		return fmt.Errorf("server: write message: %w", err)
	}
	return nil
}

// WriteFrame writes one length-prefixed payload — raw bytes, no JSON
// assumption: the send half of ReadFrame's framing. The daemon→board
// direction itself moves raw bytes (the relay adds no framing); this
// is the exported primitive the byte faces share. One write, like
// WriteMsg: a split header/payload write could interleave on a conn
// some other goroutine also writes.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) > MaxMsgBytes {
		return fmt.Errorf("%w: frame length %d exceeds the %d limit", ErrMsgOversize, len(payload), MaxMsgBytes)
	}
	buf := make([]byte, 4, 4+len(payload))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(payload)))
	buf = append(buf, payload...)
	if _, err := w.Write(buf); err != nil {
		return fmt.Errorf("server: write frame: %w", err)
	}
	return nil
}

// ReadFrame reads one length-prefixed payload (bytes, undecoded). A
// declared length above MaxMsgBytes is fatal for the connection (the
// caller must treat the error as unrecoverable); a payload that decodes
// to garbage is the caller's to classify.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("server: read header: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxMsgBytes {
		return nil, fmt.Errorf("server: frame length %d exceeds the %d limit", n, MaxMsgBytes)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, fmt.Errorf("server: read %d-byte payload: %w", n, err)
	}
	return payload, nil
}

// ReadMsg reads one framed message and decodes it into v.
func ReadMsg(r io.Reader, v any) error {
	payload, err := ReadFrame(r)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(payload, v); err != nil {
		return fmt.Errorf("server: decode %d-byte payload: %w", len(payload), err)
	}
	return nil
}
