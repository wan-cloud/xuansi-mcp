#!/usr/bin/env bash
# USB HIL: run the Go HIL runner against the live board over CDC
# and capture the transcript to $evid_dir/. In-log hello lines bind the
# run to protocol_ver + fw_build; the runner asserts both in-process.
set -euo pipefail
# the usb scenario opens the board's CDC node: B5T8_USB carries it (no pinned default)
: "${B5T8_USB:?B5T8_USB not set (the board\'s USB by-id node)}"
cd "$(dirname "$0")/.."
evid_dir="${XUANSI_EVID_DIR:-/tmp/xuansi-hil}"
mkdir -p "$evid_dir"
# the run-date-derived capture name (the 2026-11-05 hardcode was the
# suite's first-run date; re-aimed reruns keep their own honest date)
log="$evid_dir/$(date +%F)-b5-t8-usb.log"
exec > >(tee "$log") 2>&1
echo "capture: $log ($(date -Is))"
go run ./hil -scenario usb
