#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

cache_file="$(mktemp /tmp/enginea-runtime-cache.XXXXXX)"
log_file="build/slowdns-enginea-cache-selection.log"
trap 'rm -f "$cache_file"; if [ -n "${pid:-}" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi' EXIT INT TERM

./build/test_enginea_cache --seed-runtime "$cache_file"

./build/slowdns \
    -udp 1.1.1.1:53 \
    -pubkey 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 \
    -qtype NS -noise-timeout 5s -calibration-cache "$cache_file" \
    ns.test.example.com 127.0.0.1:0 >"$log_file" 2>&1 &
pid=$!

tries=0
while [ "$tries" -lt 50 ]; do
    if grep -q '^Engine A calibration cache selected QTYPE=NS ' "$log_file"; then
        break
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
        cat "$log_file"
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done

kill "$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true
pid=

grep -q '^Engine A calibration cache selected QTYPE=NS ' "$log_file" || {
    cat "$log_file"
    echo "production slowdns did not select the complete exact-key NS cache" >&2
    exit 1
}
grep -q 'profile pinned for process lifetime' "$log_file"
echo "Engine A production runtime exact-key profile selection: PASS"
