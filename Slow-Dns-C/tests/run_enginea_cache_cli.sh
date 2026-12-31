#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

cache_file="$(mktemp /tmp/enginea-cli-cache.XXXXXX)"
trap 'rm -f "$cache_file"' EXIT INT TERM

./build/test_enginea_cache --seed "$cache_file"
output="$(./build/slowdns-enginea-calibrate \
    -udp 1.1.1.1:53 \
    -pubkey 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 \
    -qtype NS -edns-size 1232 -qname-budget 128 \
    -attempts 3 -cache "$cache_file" \
    ns.test.example.com)"

printf '%s\n' "$output" | grep -q '^cache=hit profiles=1 '
printf '%s\n' "$output" | grep -q '^# cache-hit qtype=NS edns=1232 qname=128 '
printf '%s\n' "$output" | grep -q '^NS edns=1232 qname=128 '
if printf '%s\n' "$output" | grep -q '^cache=saved'; then
    echo "cache hit must not refresh the saved timestamp or TTL" >&2
    exit 1
fi
echo "Engine A calibration CLI exact-key cache reuse: PASS"
