#!/usr/bin/env bash
# aux-abort watchdog stress leg (the never-reproduced timeout incident) — board #1 d75884 over TCP,
# no daemon (two direct replclient connections dance the controller
# seat ×100 rounds). Evidence goes to the caller's LOGPATH.
#
# Usage: b16-t11-abort.sh [LOGPATH]
set -euo pipefail
# the t7/t11 scenarios dial a TCP witness endpoint: T6_TCP_ENDP carries it (no pinned default)
: "${T6_TCP_ENDP:?T6_TCP_ENDP not set (the t7/t11 witness endpoint, host:port)}"
# the whole scenario dials the board directly through the Noise channel (the fw refuses
# plaintext dials): T6_PSKFILE carries the 64-hex master key file (the value never travels)
: "${T6_PSKFILE:?T6_PSKFILE not set (the 64-hex master key file)}"
# the scenario names the board by mac6 in its transcript: T11_BOARD carries it (no pinned default)
: "${T11_BOARD:?T11_BOARD not set (the board\'s mac6)}"
cd "$(dirname "$0")/.."
LOG="${1:-}"
if [ -n "$LOG" ]; then
  mkdir -p "$(dirname "$LOG")"
  exec > >(tee "$LOG") 2>&1
fi
go run ./hil -scenario b16t11abort
