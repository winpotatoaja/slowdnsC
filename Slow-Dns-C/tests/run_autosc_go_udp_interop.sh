#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
SERVER_PID=""

cleanup() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

READY="$TMP/port"
LOG="$TMP/server.log"

"$ROOT/build/autosc_reference_server" \
    -listen 127.0.0.1:0 \
    -requests 9 \
    -ready-file "$READY" >"$LOG" 2>&1 &
SERVER_PID=$!

attempt=0
while [ ! -s "$READY" ]; do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Go reference server exited before becoming ready" >&2
        exit 1
    fi
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 100 ]; then
        cat "$LOG" >&2
        echo "timed out waiting for Go reference server" >&2
        exit 1
    fi
    sleep 0.05
done

PORT="$(cat "$READY")"
"$ROOT/build/test_autosc_go_udp_client" "$PORT"
wait "$SERVER_PID"
SERVER_PID=""
grep -Fq "AutoSC Go reference server: served 9 independent UDP requests: PASS" "$LOG"
cat "$LOG"
