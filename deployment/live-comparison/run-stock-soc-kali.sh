#!/bin/sh
# Optional companion. Reads only cowrie-stock-remote; never touches the LSI SOC runtime.
set -eu
if [ "$#" -ne 1 ]; then
    echo 'Usage: sh run-stock-soc-kali.sh /verified/absolute/path/to/cowrie.json' >&2
    exit 2
fi
PROJECT=/media/sf_LSI-COWRIE/LSI-Cowrie-Milestone1-Starter/LSI-Cowrie-Starter
RUNTIME="${XDG_RUNTIME_DIR:-/tmp}/lsi-cowrie-stock-soc-$(id -u)"
mkdir -p "$RUNTIME"
chmod 700 "$RUNTIME"
if ! sudo -v; then
    echo 'Stock snapshot: sudo authorization required for read-only Docker copy' >&2
    exit 1
fi
cd "$PROJECT"
PYTHONPATH=src python3 -B -m lsi_cowrie.stock_snapshot --log-path "$1" --dest "$RUNTIME/cowrie.json" &
SNAPSHOT_PID=$!
trap 'kill "$SNAPSHOT_PID" 2>/dev/null || true' EXIT INT TERM
PYTHONPATH=src python3 -B -m lsi_cowrie.soc_live --log "$RUNTIME/cowrie.json" --state "$RUNTIME/state.json" --export-events "$RUNTIME/events.jsonl" --interval 1
