#!/usr/bin/env bash
# noise.sh — the Noise-PSK acceptance scenario: handshake budget, negative dials (wrong psk /
# garbage / truncated / replayed transport ciphertext / plaintext),
# observer handshakes, OTA over Noise with 2 concurrent observer relays
# fs.reading through the flash-write window, relay connection load,
# relayed diag.lat, upload throughput. Verdict lines are
# "PASS|FAIL <leg>: <detail>" (ASCII) plus <outdir>/noise-<ts>.json.
#
# Usage: noise.sh [LOGPATH]
# Required env (no pinned defaults — the caller names everything):
#   NOISE_BOARD    the board's TCP endpoint, ip:port
#   NOISE_PSKFILE  path to the 64-hex master key file (the daemon
#                  vault's own format; the value never travels)
#   NOISE_FW       path to the fw image the ota-over-noise leg stages
#   NOISE_OUTDIR   the JSON evidence directory
# Optional env (the relay legs and the OTA observers ride a running
# daemon's stream_relay; pass the seat-window token when a window is
# armed):
#   XUANSI_SOCK         the daemon's unix socket
#   XUANSI_BOARD        the board the daemon names (mac6/alias; default
#                       falls back to NOISE_BOARD's host part)
#   XUANSI_RELAY_TOKEN  the active seat window's relay token
set -euo pipefail
: "${NOISE_BOARD:?NOISE_BOARD not set (the board TCP endpoint, ip:port)}"
: "${NOISE_PSKFILE:?NOISE_PSKFILE not set (the 64-hex master key file)}"
: "${NOISE_FW:?NOISE_FW not set (the fw image the ota-over-noise leg stages)}"
: "${NOISE_OUTDIR:?NOISE_OUTDIR not set (the JSON evidence directory)}"
cd "$(dirname "$0")/.."
LOG="${1:-}"
if [ -n "$LOG" ]; then
  mkdir -p "$(dirname "$LOG")"
  exec > >(tee "$LOG") 2>&1
fi
go run ./hil -scenario noise -board "$NOISE_BOARD" -pskfile "$NOISE_PSKFILE" -fw "$NOISE_FW" -outdir "$NOISE_OUTDIR"
