#!/bin/sh
set -eu
PROJECT=/media/sf_LSI-COWRIE/LSI-Cowrie-Milestone1-Starter/LSI-Cowrie-Starter
RUNTIME="${XDG_RUNTIME_DIR:-/tmp}/lsi-cowrie-soc-${UID:-$(id -u)}"
mkdir -p "$RUNTIME"
chmod 700 "$RUNTIME"
LOG="$RUNTIME/cowrie.json"
STATE="$RUNTIME/state.json"
EXPORT="$RUNTIME/events.jsonl"
cd "$PROJECT"
if ! sudo -v; then
    echo 'SOC snapshot: sudo authorization failed; Docker log copy cannot start' >&2
    exit 1
fi
PYTHONPATH=src python3 -B -m lsi_cowrie.soc_snapshot --dest "$LOG" &
SYNC_PID=$!
trap 'kill "$SYNC_PID" 2>/dev/null || true' EXIT INT TERM
PYTHONPATH=src python3 -B -m lsi_cowrie.soc_live --log "$LOG" --state "$STATE" --export-events "$EXPORT" --interval 1
