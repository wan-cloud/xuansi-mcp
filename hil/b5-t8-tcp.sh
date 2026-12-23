#!/usr/bin/env bash
# TCP HIL: no-drain hello, USB/TCP coexistence arbitration
# (the controller-slot contract), keepalive dead-link (iptables DROP 4-tuple preferred; the
# wifi.off net-down path measured as the recorded alternative).
# Captures the transcript to $evid_dir/.
set -euo pipefail
# the tcp scenario dials the board's TCP endpoint AND opens its CDC node (the coexistence
# legs need the same board): B5T8_USB / B5T8_TCP carry them (no pinned defaults).
# The TCP dials ride the Noise channel (the fw refuses plaintext dials):
# B5T8_PSKFILE carries the 64-hex master key file (the value never travels)
: "${B5T8_USB:?B5T8_USB not set (the board\'s USB by-id node)}"
: "${B5T8_TCP:?B5T8_TCP not set (the board\'s TCP endpoint, host:port)}"
: "${B5T8_PSKFILE:?B5T8_PSKFILE not set (the 64-hex master key file)}"
cd "$(dirname "$0")/.."
evid_dir="${XUANSI_EVID_DIR:-/tmp/xuansi-hil}"
mkdir -p "$evid_dir"
# the run-date-derived capture name (the 2026-11-05 hardcode was the
# suite's first-run date; re-aimed reruns keep their own honest date)
log="$evid_dir/$(date +%F)-b5-t8-tcp.log"
exec > >(tee "$log") 2>&1
echo "capture: $log ($(date -Is))"
go run ./hil -scenario tcp -deadlink auto
