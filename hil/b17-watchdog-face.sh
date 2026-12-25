#!/usr/bin/env bash
# b17-watchdog-face.sh — the watchdog seat face HIL (three legs + the
# MCP seat) against the REAL bench board 97c1ac: the TWDT reboot cause
# reaching the single reply (the signature case), the unreachable
# control case (the kernel-level cable-pull: two ss -K link deaths
# under an in-flight eval, the board healthy throughout), and the USB
# busy-never-dead counter-case.
#
# One DEDICATED daemon life on a private sock (the working-tree HEAD
# build). The RESIDENT user-session daemon is stopped for the duration
# and restored at exit (it holds the board's
# controller slot otherwise, and every board-touching request would
# wedge in the forced-observer keepalive window); the resident's
# `xuansi mcp` children are stopped too (they ensure-spawn a fresh
# resident the moment the old one dies — found live on this bench).
# Evidence goes to EVIDDIR (the PRIVATE mgmt repo's evidence dir is
# the canonical home — this public repo carries none); failing runs
# keep their own attempt-N transcript; rerun with ATTEMPT=N after a
# fix. ASCII only.
set -euo pipefail
# the USB legs probe the board's CDC node: B17_USB carries it (no pinned default;
# the guard runs here, before the resident-daemon stop, so an unset bench fact costs nothing)
: "${B17_USB:?B17_USB not set (the board\'s USB by-id node)}"
# the whole suite addresses the board by mac6: B17_BOARD carries it (no pinned default)
: "${B17_BOARD:?B17_BOARD not set (the board\'s mac6)}"
# the F finale dials the board directly through the Noise channel (the fw refuses
# plaintext dials): B17_PSKFILE carries the 64-hex master key file (the value never
# travels; the daemon-side legs key themselves from the daemon's own vault)
: "${B17_PSKFILE:?B17_PSKFILE not set (the 64-hex master key file)}"
cd "$(dirname "$0")/.."

run="${RUN:-/tmp/opencode/b17}"
rm -rf "$run"; mkdir -p "$run"
eviddir="${EVIDDIR:-$run/evidence}"
mkdir -p "$eviddir"
attempt="${ATTEMPT:-1}"
board="${B17_BOARD:?B17_BOARD not set (the board\'s mac6)}"
# the run-date-derived capture name: the log's own date stays honest
# across reruns (the 2026-12-17 hardcode was yesterday's)
tag="$(date +%F)"
log="$eviddir/${tag}-b17-watchdog-face-attempt${attempt}.log"
exec > >(tee "$log") 2>&1
echo "capture: $log ($(date -Is))"
echo "repo HEAD: $(git rev-parse --short HEAD) - dirty files: $(git status --porcelain | wc -l)"
echo "attempt: ${attempt} (honest count - failures keep their own transcript)"

# --- the resident daemon + its mcp children: stop for the duration ---
RESIDENT_SOCK="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/xuansi/daemon.sock"
SERVE_LOG_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/xuansi"
NPX_BIN=""
WAS_RUNNING=0
MCP_PIDS=""
# the resident's full command line, captured at stop time: the EXACT
# respawn recipe. npm launchers run under /usr/bin/node — the exe
# readlink alone is not a launcher, and an executable NPX_BIN
# short-circuited the candidate search below into a silent no-op
# restore (the 2026-12-17 attempt-3 tail: "no xuansi launcher found
# or none bound"). The argv carries the real entry script.
RESIDENT_ARGV=()

restore_resident() {
  echo ""
  echo "--- restore the resident daemon (detached, standard socket) ---"
  if [ -S "$RESIDENT_SOCK" ]; then
    echo "restore: $RESIDENT_SOCK already present - a daemon owns it; not respawning"
    return 0
  fi
  # recipe 1: the captured argv — the exact command the resident was
  # running (correct for node/npm launchers AND native binaries)
  if [ ${#RESIDENT_ARGV[@]} -gt 0 ]; then
    echo "restore: respawning the captured argv: ${RESIDENT_ARGV[*]}"
    mkdir -p "$SERVE_LOG_DIR"
    setsid "${RESIDENT_ARGV[@]}" >>"$SERVE_LOG_DIR/serve.log" 2>&1 </dev/null &
    local i=0
    while [ $i -lt 25 ]; do
      [ -S "$RESIDENT_SOCK" ] && break
      sleep 0.2; i=$((i+1))
    done
    if [ -S "$RESIDENT_SOCK" ]; then
      echo "restore: resident daemon respawned (captured argv), socket $RESIDENT_SOCK bound"
      return 0
    fi
    echo "restore: the captured argv did not bind within 5s - falling back to the npx-cached launchers"
  fi
  if [ -z "$NPX_BIN" ] || [ ! -x "$NPX_BIN" ]; then
    # try each npx-cached launcher until one actually binds the socket
    # (a cache hash can exist without its platform subpackage)
    while [ ! -S "$RESIDENT_SOCK" ]; do
      NPX_BIN="$(ls -1 "$HOME"/.npm/_npx/*/node_modules/.bin/xuansi 2>/dev/null | head -1 || true)"
      [ -z "$NPX_BIN" ] && break
      echo "restore: trying $NPX_BIN"
      mkdir -p "$SERVE_LOG_DIR"
      setsid "$NPX_BIN" serve --sock "$RESIDENT_SOCK" >>"$SERVE_LOG_DIR/serve.log" 2>&1 </dev/null &
      local i=0
      while [ $i -lt 25 ]; do
        [ -S "$RESIDENT_SOCK" ] && break
        sleep 0.2; i=$((i+1))
      done
      [ -S "$RESIDENT_SOCK" ] && break
      echo "restore: $NPX_BIN did not bind within 5s - next candidate"
      failed="$NPX_BIN"
      NPX_BIN=""
      CANDIDATES="$(ls -1 "$HOME"/.npm/_npx/*/node_modules/.bin/xuansi 2>/dev/null || true)"
      for c in $CANDIDATES; do
        [ "$c" = "$failed" ] && continue
        NPX_BIN="$c"; break
      done
      [ -z "$NPX_BIN" ] && break
    done
  fi
  if [ -S "$RESIDENT_SOCK" ]; then
    echo "restore: resident daemon respawned ($NPX_BIN), socket $RESIDENT_SOCK bound"
  else
    echo "restore: no xuansi launcher found or none bound - the next 'xuansi mcp' start will ensure-spawn one"
  fi
}

echo "--- resident daemon state (pre-run) ---"
resident_pid="$(pgrep -f "serve --sock $RESIDENT_SOCK" | head -1 || true)"
if [ -n "${resident_pid:-}" ]; then
  exe="$(readlink -f "/proc/$resident_pid/exe" 2>/dev/null || true)"
  mapfile -t RESIDENT_ARGV < <(tr '\0' '\n' < "/proc/$resident_pid/cmdline" 2>/dev/null | sed '/^$/d')
  echo "resident serve pid=$resident_pid exe=${exe:-unknown} argv=${RESIDENT_ARGV[*]} - SIGINT for the duration of this run"
  # a bare interpreter (the npm-launcher shape) is not a respawnable
  # launcher: keep NPX_BIN empty so the npx fallback stays armed; the
  # captured argv is the primary restore recipe either way
  case "$exe" in
    */node|*/nodejs|*/bun|*/deno) NPX_BIN="" ;;
    *) NPX_BIN="$exe" ;;
  esac
  kill -INT "$resident_pid"
  i=0
  while kill -0 "$resident_pid" 2>/dev/null && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
  if kill -0 "$resident_pid" 2>/dev/null; then
    echo "resident did not exit within 10s of SIGINT - SIGKILL"
    kill -KILL "$resident_pid" 2>/dev/null || true
  fi
  WAS_RUNNING=1
else
  echo "no resident serve on $RESIDENT_SOCK"
fi
# the resident's mcp children ensure-spawn a fresh resident the moment
# the old one dies - stop them for the duration too (they respawn on
# their owning session's next use)
for pid in $(pgrep -f "xuansi mcp" 2>/dev/null || true) $(pgrep -f "xuansi-mcp" 2>/dev/null || true); do
  MCP_PIDS="$MCP_PIDS $pid"
done
if [ -n "$MCP_PIDS" ]; then
  echo "resident mcp children stopped for the duration:$MCP_PIDS"
  kill -INT $MCP_PIDS 2>/dev/null || true
  sleep 1
fi

# --- unit gates (must be green before the board is touched) ---
echo ""
echo "--- unit gates ---"
go vet ./...
go test ./... -count=1

# --- build the daemon binary fresh at HEAD ---
echo ""
echo "--- build the daemon binary fresh at HEAD ---"
make build
go version -m bin/xuansi-linux-amd64 | sed -n '1,4p'

# --- the board's USB node (L3's precondition; fail-soft: the driver's
#     P0 probe decides, and L3 gates on it) ---
USB_NODE="${B17_USB:?B17_USB not set (the board\'s USB by-id node)}"
if [ -e "$USB_NODE" ]; then
  echo "board USB node present: $USB_NODE"
else
  echo "NOTE: the board's USB node $USB_NODE is ABSENT - the board's USB is not host-connected; L3 will block at P0 (recorded honestly)"
fi

# --- one dedicated daemon life on a private sock ---
sock="$run/daemon.sock"
boards="$run/boards.conf"
cleanup() {
  # die-safe: never leave the HIL daemon or the bench holes behind
  if [ -n "${SRV:-}" ]; then
    kill -INT "$SRV" 2>/dev/null || true
    for _ in $(seq 1 100); do kill -0 "$SRV" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$SRV" 2>/dev/null || true
    wait "$SRV" 2>/dev/null || true
  fi
  for pid in $(pgrep -f "xuansi serve --sock $run/daemon.sock" 2>/dev/null || true); do
    kill -KILL "$pid" 2>/dev/null || true
  done
  restore_resident
}
trap cleanup EXIT
echo "# b17 boards.conf: no aliases - the mac6 selector is used directly" > "$boards"
mkdir -p "$run/xdg"
XDG_DATA_HOME="$run/xdg" bin/xuansi-linux-amd64 serve --sock "$sock" --grace-ttl 30s \
  --idle-exit 0 --no-provision --boards-file "$boards" 2>&1 &
SRV=$!
for _ in $(seq 1 100); do [ -S "$sock" ] && break; sleep 0.1; done
[ -S "$sock" ] || { echo "FAIL: the daemon sock never bound"; exit 1; }
echo "daemon pid=$SRV serving $sock (logs interleaved above)"
# the startup audit (the board's first sighting) must land CLEANLY
# before the driver runs: it takes the controller slot with the
# resident gone, and a failed audit (a leftover zombie slot on the
# board from an earlier run) means the bench wasn't clean — fail the
# run honestly instead of driving a contended daemon
ok=""
for _ in $(seq 1 180); do
  if grep -q "startup audit board $board: cold" "$log" 2>/dev/null; then ok=1; break; fi
  sleep 0.5
done
if [ -z "$ok" ]; then
  echo "FAIL: the startup audit for $board never went cold within 90s (a leftover controller slot? wait ~20s and rerun)"
  exit 1
fi
[ -n "$(bin/xuansi-linux-amd64 list -sock "$sock" 2>/dev/null | grep "$board")" ] || { echo "FAIL: board $board missing from list"; exit 1; }
echo "board $board discovered and audited cold; driver goes out"

set +e
B17_SOCK="$sock" B17_BIN="$(pwd)/bin/xuansi-linux-amd64" go run ./hil -scenario b17
rc=$?
set -e
echo "driver exit: ${rc}"

echo "daemon stopped"

if [ "$rc" -eq 0 ]; then
  cp "$log" "$eviddir/${tag}-b17-watchdog-face.log"
  echo "ALL PASS: canonical evidence copied alongside the attempt log (private evidence dir; this public repo keeps nothing)"
fi
exit "$rc"
