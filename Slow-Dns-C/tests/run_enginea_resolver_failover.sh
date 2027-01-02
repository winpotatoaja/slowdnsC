#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build

bad_cache="$(mktemp /tmp/enginea-failover-bad.XXXXXX)"
bad2_cache="$(mktemp /tmp/enginea-failover-bad2.XXXXXX)"
good_cache="$(mktemp /tmp/enginea-failover-good.XXXXXX)"
bad_short_cache="$(mktemp /tmp/enginea-failover-bad-short.XXXXXX)"
bad2_short_cache="$(mktemp /tmp/enginea-failover-bad2-short.XXXXXX)"
bad_log=build/enginea-failover-blackhole.log
bad2_log=build/enginea-failover-blackhole2.log
good_log=build/enginea-failover-responder.log
client_log=build/enginea-failover-client.log
all_failed_log=build/enginea-failover-all-failed.log
cancel_log=build/enginea-failover-cancel.log
bad_pid=
bad2_pid=
good_pid=
client_pid=
all_failed_pid=
cancel_pid=

cleanup() {
    for pid in "$client_pid" "$all_failed_pid" "$cancel_pid" "$good_pid" "$bad2_pid" "$bad_pid"; do
        if [ -n "$pid" ]; then
            kill -TERM "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -f "$bad_cache" "$bad2_cache" "$good_cache" \
        "$bad_short_cache" "$bad2_short_cache"
}
trap cleanup EXIT INT TERM

ports="$(python3 - <<'PY'
import socket
sockets = []
try:
    for _ in range(3):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sockets.append(sock)
    values = sorted(sock.getsockname()[1] for sock in sockets)
    print(values[0], values[1], values[2])
finally:
    for sock in sockets:
        sock.close()
PY
)"
set -- $ports
[ "$#" -eq 3 ]
bad_endpoint="127.0.0.1:$1"
bad2_endpoint="127.0.0.1:$2"
good_endpoint="127.0.0.1:$3"

# The first two resolvers receive DNS packets but never answer.
python3 - "$1" >"$bad_log" 2>&1 <<'PY' &
import socket
import sys
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", int(sys.argv[1])))
print("READY", flush=True)
while True:
    sock.recvfrom(4096)
    print("QUERY", flush=True)
PY
bad_pid=$!

python3 - "$2" >"$bad2_log" 2>&1 <<'PY' &
import socket
import sys
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", int(sys.argv[1])))
print("READY", flush=True)
while True:
    sock.recvfrom(4096)
    print("QUERY", flush=True)
PY
bad2_pid=$!

for log in "$bad_log" "$bad2_log"; do
    tries=0
    while [ "$tries" -lt 50 ]; do
        grep -q '^READY$' "$log" && break
        sleep 0.1
        tries=$((tries + 1))
    done
    grep -q '^READY$' "$log" || { cat "$log"; exit 1; }
done

(cd tests && go build -trimpath -o ../build/enginea_noise_probe_server ./enginea_noise_probe_server.go)
./build/enginea_noise_probe_server -listen "$good_endpoint" >"$good_log" 2>&1 &
good_pid=$!

tries=0
while [ "$tries" -lt 100 ]; do
    grep -q '^READY ' "$good_log" && break
    kill -0 "$good_pid" 2>/dev/null || { cat "$good_log"; exit 1; }
    sleep 0.1
    tries=$((tries + 1))
done
ready="$(awk '/^READY / { print $2 " " $3; exit }' "$good_log")"
[ -n "$ready" ] || { cat "$good_log"; exit 1; }
set -- $ready
reported_endpoint=$1
pubkey=$2
[ "$reported_endpoint" = "$good_endpoint" ]
expected_pubkey=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
[ "$pubkey" = "$expected_pubkey" ]

# The same exact-key profile evidence gives all endpoints the same score.
# Resolver-string tie-breaking puts the blackhole endpoint ahead of the
# working endpoint, so the production supervisor must fall through to it.
./build/test_enginea_cache --seed-resolver "$bad_cache" "$bad_endpoint" 5000 "$pubkey"
./build/test_enginea_cache --seed-resolver "$good_cache" "$good_endpoint" 5000 "$pubkey"
./build/test_enginea_cache --seed-resolver "$bad2_cache" "$bad2_endpoint" 5000 "$pubkey"

./build/slowdns \
    -resolver-cache "$bad_endpoint" "$bad_cache" \
    -resolver-cache "$good_endpoint" "$good_cache" \
    -pubkey "$pubkey" -noise-timeout 5s \
    ns.test.example.com 127.0.0.1:0 >"$client_log" 2>&1 &
client_pid=$!

tries=0
while [ "$tries" -lt 180 ]; do
    if grep -q "resolver preflight PASS: $good_endpoint" "$client_log"; then
        break
    fi
    if ! kill -0 "$client_pid" 2>/dev/null; then
        cat "$client_log"
        cat "$good_log"
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done

grep -q "resolver order 1: $bad_endpoint " "$client_log" || {
    cat "$client_log"
    echo "blackhole resolver was not ranked first" >&2
    exit 1
}
grep -q "resolver preflight FAIL: $bad_endpoint " "$client_log" || {
    cat "$client_log"
    echo "highest-ranked blackhole resolver did not fail fresh preflight" >&2
    exit 1
}
grep -q "resolver preflight PASS: $good_endpoint " "$client_log" || {
    cat "$client_log"
    cat "$good_log"
    echo "second resolver did not pass authenticated Noise NK + matching KCP PUSH" >&2
    exit 1
}
grep -q '^PROBE_HANDSHAKE_OK$' "$good_log" || {
    cat "$good_log"
    echo "independent responder did not confirm Noise NK" >&2
    exit 1
}

bad_line="$(grep -n "resolver preflight FAIL: $bad_endpoint " "$client_log" | head -n 1 | cut -d: -f1)"
good_line="$(grep -n "resolver preflight PASS: $good_endpoint " "$client_log" | head -n 1 | cut -d: -f1)"
[ "$bad_line" -lt "$good_line" ] || {
    cat "$client_log"
    echo "resolver fallback order was not sequential" >&2
    exit 1
}

# Both endpoints are now blackholes. Short cache keys keep the controlled
# all-endpoints-failed path bounded while preserving exact timeout matching.
./build/test_enginea_cache --seed-resolver "$bad_short_cache" "$bad_endpoint" 1000 "$pubkey"
./build/test_enginea_cache --seed-resolver "$bad2_short_cache" "$bad2_endpoint" 1000 "$pubkey"

./build/slowdns \
    -resolver-cache "$bad_endpoint" "$bad_short_cache" \
    -resolver-cache "$bad2_endpoint" "$bad2_short_cache" \
    -pubkey "$pubkey" -noise-timeout 1s \
    ns.test.example.com 127.0.0.1:0 >"$all_failed_log" 2>&1 &
all_failed_pid=$!

tries=0
while [ "$tries" -lt 160 ]; do
    if grep -q 'connection attempt failed for all eligible endpoints' "$all_failed_log"; then
        break
    fi
    if ! kill -0 "$all_failed_pid" 2>/dev/null; then
        cat "$all_failed_log"
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done
grep -q "resolver preflight FAIL: $bad_endpoint " "$all_failed_log" || {
    cat "$all_failed_log"
    echo "first blackhole was not rejected in the all-failed case" >&2
    exit 1
}
grep -q "resolver preflight FAIL: $bad2_endpoint " "$all_failed_log" || {
    cat "$all_failed_log"
    echo "second blackhole was not rejected in the all-failed case" >&2
    exit 1
}
grep -q 'connection attempt failed for all eligible endpoints' "$all_failed_log" || {
    cat "$all_failed_log"
    echo "supervisor did not report the all-endpoints-failed result" >&2
    exit 1
}
kill -TERM "$all_failed_pid" 2>/dev/null || true
wait "$all_failed_pid" || true
all_failed_pid=
grep -q 'SlowDNS C stopped' "$all_failed_log" || {
    cat "$all_failed_log"
    echo "supervisor did not stop cleanly after all-endpoints-failed" >&2
    exit 1
}

# Verify cancellation while a real DNS/KCP preflight is waiting on a blackhole.
./build/slowdns \
    -resolver-cache "$bad_endpoint" "$bad_cache" \
    -resolver-cache "$bad2_endpoint" "$bad2_cache" \
    -pubkey "$pubkey" -noise-timeout 5s \
    ns.test.example.com 127.0.0.1:0 >"$cancel_log" 2>&1 &
cancel_pid=$!
queries_before="$(grep -c '^QUERY$' "$bad_log" || true)"
tries=0
while [ "$tries" -lt 50 ]; do
    queries_now="$(grep -c '^QUERY$' "$bad_log" || true)"
    if [ "$queries_now" -gt "$queries_before" ]; then
        break
    fi
    kill -0 "$cancel_pid" 2>/dev/null || { cat "$cancel_log"; exit 1; }
    sleep 0.1
    tries=$((tries + 1))
done
queries_now="$(grep -c '^QUERY$' "$bad_log" || true)"
[ "$queries_now" -gt "$queries_before" ] || {
    cat "$cancel_log"
    echo "cancellation test did not enter the first resolver preflight" >&2
    exit 1
}
cancel_started="$(date +%s)"
kill -TERM "$cancel_pid" 2>/dev/null || true
wait "$cancel_pid" || true
cancel_pid=
cancel_finished="$(date +%s)"
cancel_elapsed=$((cancel_finished - cancel_started))
grep -q 'SlowDNS C stopped' "$cancel_log" || {
    cat "$cancel_log"
    echo "SIGTERM was not handled during resolver preflight" >&2
    exit 1
}
[ "$cancel_elapsed" -le 4 ] || {
    cat "$cancel_log"
    echo "resolver preflight cancellation exceeded the expected bound: ${cancel_elapsed}s" >&2
    exit 1
}

cat "$client_log"
cat "$all_failed_log"
cat "$cancel_log"
cat "$good_log"
echo "Engine A resolver failover integration: PASS (preflight fallback, all-endpoints-failed, in-flight cancellation)"
