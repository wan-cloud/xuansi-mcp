#!/usr/bin/env bash
# detachleak.sh — the uplink detach-leak race migrated from the fw
# vector suite to the daemon HIL: per round the main connection yields, a
# single-threaded Noise link (NewNoiseLink, no router, no relay hop)
# takes the controller slot, an ack-paced 192KB upload lands its commit
# reply and the link is closed the instant those bytes arrive, then the
# main connection re-takes; after N rounds the PSRAM delta must stay
# within the +-64KB budget. The in-window detach hit-rate is recorded
# as observed. Verdict lines are "PASS|FAIL <leg>: <detail>" (ASCII)
# plus <outdir>/detachleak-<ts>.json.
#
# Usage: detachleak.sh [LOGPATH]
# Required env (no pinned defaults — the caller names everything):
#   DTLEAK_BOARD    the board's TCP endpoint, ip:port
#   DTLEAK_PSKFILE  path to the 64-hex master key file (the daemon
#                   vault's own format; the value never travels)
# Optional env:
#   DTLEAK_ROUNDS   commit-then-detach rounds (default 5)
#   DTLEAK_OUTDIR   the JSON evidence directory (default /tmp/xuansi-hil
#                   via the -outdir flag's own fallback)
set -euo pipefail
: "${DTLEAK_BOARD:?DTLEAK_BOARD not set (the board TCP endpoint, ip:port)}"
: "${DTLEAK_PSKFILE:?DTLEAK_PSKFILE not set (the 64-hex master key file)}"
cd "$(dirname "$0")/.."
LOG="${1:-}"
if [ -n "$LOG" ]; then
  mkdir -p "$(dirname "$LOG")"
  exec > >(tee "$LOG") 2>&1
fi
if [ -n "${DTLEAK_OUTDIR:-}" ]; then
  go run ./hil -scenario detachleak -board "$DTLEAK_BOARD" -pskfile "$DTLEAK_PSKFILE" -rounds "${DTLEAK_ROUNDS:-5}" -outdir "$DTLEAK_OUTDIR"
else
  go run ./hil -scenario detachleak -board "$DTLEAK_BOARD" -pskfile "$DTLEAK_PSKFILE" -rounds "${DTLEAK_ROUNDS:-5}"
fi
