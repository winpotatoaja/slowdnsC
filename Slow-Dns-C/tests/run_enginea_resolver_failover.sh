#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build

bad_cache="$(mktemp /tmp/enginea-failover-bad.XXXXXX)"
good_cache="$(mktemp /tmp/enginea-failover-good.XXXXXX)"
bad_log=build/enginea-failover-blackhole.log
good_log=build/enginea-failover-responder.log
client_log=build/enginea-failover-client.log
bad_pid=
good_pid=
client_pid=

cleanup() {
    for pid in "$client_pid" "$good_pid" "$bad_pid"; do
        if [ -n "$pid" ]; then
            kill -TERM "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -f "$bad_cache" "$good_cache"
}
trap cleanup EXIT INT TERM

ports="$(python3 - <<'PY'
import socket
sockets = []
try:
    for _ in range(2):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sockets.append(sock)
    values = sorted(sock.getsockname()[1] for sock in sockets)
    print(values[0], values[1])
finally:
    for sock in sockets:
        sock.close()
PY
)"
set -- $ports
[ "$#" -eq 2 ]
bad_endpoint="127.0.0.1:$1"
good_endpoint="127.0.0.1:$2"

# The first resolver receives the client's DNS packets but never answers.
python3 - "$1" >"$bad_log" 2>&1 <<'PY' &
import socket
import sys
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", int(sys.argv[1])))
print("READY", flush=True)
while True:
    sock.recvfrom(4096)
PY
bad_pid=$!

tries=0
while [ "$tries" -lt 50 ]; do
    grep -q '^READY$' "$bad_log" && break
    kill -0 "$bad_pid" 2>/dev/null || { cat "$bad_log"; exit 1; }
    sleep 0.1
    tries=$((tries + 1))
done
grep -q '^READY$' "$bad_log"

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
reported_endpoint="${ready%% *}"
pubkey="${ready#* }"
[ "$reported_endpoint" = "$good_endpoint" ]
expected_pubkey=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
[ "$pubkey" = "$expected_pubkey" ]

# Identical authenticated cache evidence makes the endpoint-string tie-break
# place the blackhole endpoint first. Only its fresh preflight should fail.
./build/test_enginea_cache --seed-resolver "$bad_cache" "$bad_endpoint" 5000
./build/test_enginea_cache --seed-resolver "$good_cache" "$good_endpoint" 5000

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

# Stop immediately after the successful fallback preflight; the fixture is
# intentionally an NK responder, not a full remote smux application server.
kill -TERM "$client_pid" 2>/dev/null || true
wait "$client_pid" || true
client_pid=
cat "$client_log"
cat "$good_log"
echo "Engine A resolver preflight failover: PASS (first endpoint rejected, second endpoint authenticated)"
