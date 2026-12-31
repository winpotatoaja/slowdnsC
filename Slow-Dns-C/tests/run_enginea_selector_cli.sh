#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

cache_file="$(mktemp /tmp/enginea-main-cache.XXXXXX)"
log_file="$(mktemp /tmp/enginea-main-selector.XXXXXX)"
cleanup() {
    rm -f "$cache_file" "$log_file"
}
trap cleanup EXIT INT TERM

./build/test_enginea_cache --seed-main "$cache_file"
set +e
timeout 1s ./build/slowdns \
    -udp 127.0.0.1:9 \
    -pubkey 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 \
    -qtype auto -adaptive-cache "$cache_file" -noise-timeout 60s \
    ns.test.example.com 127.0.0.1:0 >"$log_file" 2>&1
rc=$?
set -e
if [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ]; then
    cat "$log_file"
    exit "$rc"
fi
grep -q 'Engine A adaptive cache selected QTYPE=TXT EDNS=4096 QNAME=192' "$log_file"
grep -q 'starting SlowDNS supervisor: resolver=127.0.0.1:9 qtype=TXT' "$log_file"
if grep -q 'DNSTT AUTO enabled' "$log_file"; then
    echo "selected fixed profile must not start the AUTO QTYPE rotation worker" >&2
    cat "$log_file"
    exit 1
fi

# A different handshake timeout is a different cache key and must fall back
# to the legacy AUTO profile rather than reuse the cached selection.
set +e
timeout 1s ./build/slowdns \
    -udp 127.0.0.1:9 \
    -pubkey 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 \
    -qtype auto -adaptive-cache "$cache_file" -noise-timeout 30s \
    ns.test.example.com 127.0.0.1:0 >"$log_file" 2>&1
rc=$?
set -e
if [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ]; then
    cat "$log_file"
    exit "$rc"
fi
grep -q 'Engine A adaptive cache missing, stale or mismatched; falling back to legacy AUTO defaults' "$log_file"
grep -q 'starting SlowDNS supervisor: resolver=127.0.0.1:9 qtype=AUTO' "$log_file"

# A cache-backed profile must not silently override an explicitly fixed QTYPE.
set +e
./build/slowdns \
    -udp 127.0.0.1:9 \
    -pubkey 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 \
    -qtype NS -adaptive-cache "$cache_file" \
    ns.test.example.com 127.0.0.1:0 >"$log_file" 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ]
grep -q -- '-adaptive-cache requires -qtype auto' "$log_file"
echo "Engine A adaptive single-session runtime selection and deterministic fallback: PASS"
