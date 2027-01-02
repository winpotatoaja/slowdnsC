#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build

bad_cache="$(mktemp /tmp/enginea-failover-bad.XXXXXX)"
bad2_cache="$(mktemp /tmp/enginea-failover-bad2.XXXXXX)"
good_cache="$(mktemp /tmp/enginea-failover-good.XXXXXX)"
bad_short_cache="$(mktemp /tmp/enginea-failover-bad-short.XXXXXX)"
bad2_short_cache="$(mktemp /tmp/enginea-failover-bad2-short.XXXXXX)"
session_fail_cache="$(mktemp /tmp/enginea-failover-session-fail.XXXXXX)"
session_good_cache="$(mktemp /tmp/enginea-failover-session-good.XXXXXX)"
active_a_cache="$(mktemp /tmp/enginea-cache-active-a.XXXXXX)"
active_b_cache="$(mktemp /tmp/enginea-cache-active-b.XXXXXX)"
expiry_a_cache="$(mktemp /tmp/enginea-cache-expiry-a.XXXXXX)"
expiry_b_cache="$(mktemp /tmp/enginea-cache-expiry-b.XXXXXX)"
bad_log=build/enginea-failover-blackhole.log
bad2_log=build/enginea-failover-blackhole2.log
good_log=build/enginea-failover-responder.log
client_log=build/enginea-failover-client.log
all_failed_log=build/enginea-failover-all-failed.log
cancel_log=build/enginea-failover-cancel.log
session_fail_log=build/enginea-failover-session-fail.log
session_good_log=build/enginea-failover-session-good.log
session_client_log=build/enginea-failover-session-client.log
active_a_log=build/enginea-cache-active-a.log
active_b_log=build/enginea-cache-active-b.log
active_client_log=build/enginea-cache-active-client.log
expiry_a_log=build/enginea-cache-expiry-a.log
expiry_b_log=build/enginea-cache-expiry-b.log
expiry_client_log=build/enginea-cache-expiry-client.log
bad_pid=
bad2_pid=
good_pid=
client_pid=
all_failed_pid=
cancel_pid=
session_fail_pid=
session_good_loop_pid=
session_client_pid=
active_a_loop_pid=
active_b_loop_pid=
active_client_pid=
expiry_a_loop_pid=
expiry_b_loop_pid=
expiry_client_pid=

cleanup() {
    for pid in "$expiry_client_pid" "$expiry_a_loop_pid" "$expiry_b_loop_pid" "$active_client_pid" "$active_a_loop_pid" "$active_b_loop_pid" "$session_client_pid" "$session_good_loop_pid" "$session_fail_pid" "$client_pid" "$all_failed_pid" "$cancel_pid" "$good_pid" "$bad2_pid" "$bad_pid"; do
        if [ -n "$pid" ]; then
            kill -TERM "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -f "$bad_cache" "$bad2_cache" "$good_cache" \
        "$bad_short_cache" "$bad2_short_cache" \
        "$session_fail_cache" "$session_good_cache" \
        "$active_a_cache" "$active_b_cache" \
        "$expiry_a_cache" "$expiry_b_cache"
}
trap cleanup EXIT INT TERM

ports="$(python3 - <<'PY'
import socket
udp_sockets = []
tcp_sockets = []
try:
    for _ in range(7):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        udp_sockets.append(sock)
    for _ in range(2):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        tcp_sockets.append(sock)
    values = sorted(sock.getsockname()[1] for sock in udp_sockets)
    values += [sock.getsockname()[1] for sock in tcp_sockets]
    print(*values)
finally:
    for sock in udp_sockets + tcp_sockets:
        sock.close()
PY
)"
set -- $ports
[ "$#" -eq 9 ]
bad_endpoint="127.0.0.1:$1"
bad2_endpoint="127.0.0.1:$2"
good_endpoint="127.0.0.1:$3"
session_fail_endpoint="127.0.0.1:$4"
session_good_endpoint="127.0.0.1:$5"
active_a_endpoint="127.0.0.1:$6"
active_b_endpoint="127.0.0.1:$7"
local_tcp_port=$8
active_tcp_port=$9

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
# X25519 public key corresponding to the deterministic private key bytes 0x01..0x20.
expected_pubkey=07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c
if [ "$pubkey" != "$expected_pubkey" ]; then
    echo "independent responder public key mismatch: expected=$expected_pubkey actual=$pubkey" >&2
    cat "$good_log" >&2
    exit 1
fi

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

# A one-shot resolver proves that a fresh NK preflight can succeed while
# the subsequent real session open fails. The next resolver is restarted
# after its probe-only KCP conversation, then completes smux v2 and a TCP echo.
./build/enginea_noise_probe_server -listen "$session_fail_endpoint" \
    -mode exit-after-handshake >"$session_fail_log" 2>&1 &
session_fail_pid=$!

(
    child=
    stop_servers() {
        trap - EXIT INT TERM
        if [ -n "$child" ]; then
            kill -TERM "$child" 2>/dev/null || true
            wait "$child" 2>/dev/null || true
        fi
        exit 0
    }
    trap stop_servers EXIT INT TERM
    while :; do
        ./build/enginea_noise_probe_server -listen "$session_good_endpoint" \
            -mode smux-echo -stream-timeout 2s &
        child=$!
        wait "$child" || true
        child=
        sleep 0.1
    done
) >"$session_good_log" 2>&1 &
session_good_loop_pid=$!

for log in "$session_fail_log" "$session_good_log"; do
    tries=0
    while [ "$tries" -lt 100 ]; do
        grep -q '^READY ' "$log" && break
        sleep 0.1
        tries=$((tries + 1))
    done
    grep -q '^READY ' "$log" || { cat "$log"; exit 1; }
done

./build/test_enginea_cache --seed-resolver "$session_fail_cache" \
    "$session_fail_endpoint" 10000 "$pubkey"
./build/test_enginea_cache --seed-resolver "$session_good_cache" \
    "$session_good_endpoint" 10000 "$pubkey"

./build/slowdns \
    -resolver-cache "$session_fail_endpoint" "$session_fail_cache" \
    -resolver-cache "$session_good_endpoint" "$session_good_cache" \
    -pubkey "$pubkey" -noise-timeout 10s \
    ns.test.example.com "127.0.0.1:$local_tcp_port" >"$session_client_log" 2>&1 &
session_client_pid=$!

tries=0
while [ "$tries" -lt 900 ]; do
    if grep -q "Noise NK and smux v2 session ready: resolver=$session_good_endpoint" "$session_client_log"; then
        break
    fi
    if ! kill -0 "$session_client_pid" 2>/dev/null; then
        cat "$session_client_log"
        cat "$session_fail_log"
        cat "$session_good_log"
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done

grep -q "resolver order 1: $session_fail_endpoint " "$session_client_log" || {
    cat "$session_client_log"
    echo "single-shot resolver was not ranked first" >&2
    exit 1
}
grep -q "resolver preflight PASS: $session_fail_endpoint " "$session_client_log" || {
    cat "$session_client_log"
    cat "$session_fail_log"
    echo "first resolver did not complete its authenticated preflight" >&2
    exit 1
}
grep -q "EXIT_AFTER_HANDSHAKE" "$session_fail_log" || {
    cat "$session_fail_log"
    echo "first resolver did not close after its successful preflight" >&2
    exit 1
}
grep -q "session open failed after successful preflight: resolver=$session_fail_endpoint" "$session_client_log" || {
    cat "$session_client_log"
    echo "production supervisor did not fall through after real session open failed" >&2
    exit 1
}
grep -q "resolver preflight PASS: $session_good_endpoint " "$session_client_log" || {
    cat "$session_client_log"
    cat "$session_good_log"
    echo "second resolver did not pass authenticated NK + KCP PUSH preflight" >&2
    exit 1
}
grep -q "Noise NK and smux v2 session ready: resolver=$session_good_endpoint" "$session_client_log" || {
    cat "$session_client_log"
    cat "$session_good_log"
    echo "second resolver did not establish the production smux session" >&2
    exit 1
}

python3 - "$local_tcp_port" <<'PY'
import socket
import sys
port = int(sys.argv[1])
payload = b"enginea-resolver-failover-smux-e2e"
expected = b"ENGINEA-ECHO:" + payload
sock = socket.create_connection(("127.0.0.1", port), timeout=10)
try:
    sock.settimeout(15)
    sock.sendall(payload)
    sock.shutdown(socket.SHUT_WR)
    chunks = []
    while True:
        block = sock.recv(4096)
        if not block:
            break
        chunks.append(block)
    received = b"".join(chunks)
    if received != expected:
        raise SystemExit(
            f"local TCP bridge echo mismatch: expected={expected!r} received={received!r}"
        )
finally:
    sock.close()
print("local TCP -> DNS/KCP/Noise NK/smux v2 -> local TCP echo: PASS")
PY

tries=0
while [ "$tries" -lt 100 ]; do
    grep -q '^SMUX_ECHO_OK ' "$session_good_log" && break
    sleep 0.1
    tries=$((tries + 1))
done
grep -q '^SMUX_ECHO_OK ' "$session_good_log" || {
    cat "$session_good_log"
    echo "independent Go smux server did not verify the TCP payload" >&2
    exit 1
}

kill -TERM "$session_client_pid" 2>/dev/null || true
wait "$session_client_pid" 2>/dev/null || true
session_client_pid=
grep -q 'SlowDNS C stopped' "$session_client_log" || {
    cat "$session_client_log"
    echo "production supervisor did not stop cleanly after smux echo" >&2
    exit 1
}

kill -TERM "$session_good_loop_pid" 2>/dev/null || true
wait "$session_good_loop_pid" 2>/dev/null || true
session_good_loop_pid=

# Cache refresh is allowed to affect the next session only. The active
# resolver A is initially ranked above B. Both caches are then atomically
# replaced while a two-stream smux session is live, reversing the ranking.
# The second stream must still use A; after the fixture explicitly ends that
# session, the supervisor must reload the new scores and reconnect via B.
(
    child=
    stop_active_server() {
        trap - EXIT INT TERM
        if [ -n "$child" ]; then
            kill -TERM "$child" 2>/dev/null || true
            wait "$child" 2>/dev/null || true
        fi
        exit 0
    }
    trap stop_active_server EXIT INT TERM
    while :; do
        ./build/enginea_noise_probe_server -listen "$active_a_endpoint" \
            -mode smux-echo -stream-timeout 5s -max-streams 2 \
            -fail-after-streams &
        child=$!
        wait "$child" || true
        child=
        sleep 0.1
    done
) >"$active_a_log" 2>&1 &
active_a_loop_pid=$!

(
    child=
    stop_active_server() {
        trap - EXIT INT TERM
        if [ -n "$child" ]; then
            kill -TERM "$child" 2>/dev/null || true
            wait "$child" 2>/dev/null || true
        fi
        exit 0
    }
    trap stop_active_server EXIT INT TERM
    while :; do
        ./build/enginea_noise_probe_server -listen "$active_b_endpoint" \
            -mode smux-echo -stream-timeout 5s -max-streams 2 \
            -fail-after-streams &
        child=$!
        wait "$child" || true
        child=
        sleep 0.1
    done
) >"$active_b_log" 2>&1 &
active_b_loop_pid=$!

for log in "$active_a_log" "$active_b_log"; do
    tries=0
    while [ "$tries" -lt 100 ]; do
        grep -q '^READY ' "$log" && break
        sleep 0.1
        tries=$((tries + 1))
    done
    grep -q '^READY ' "$log" || { cat "$log"; exit 1; }
done

./build/test_enginea_cache --seed-resolver-score "$active_a_cache" \
    "$active_a_endpoint" 15000 "$pubkey" 800
./build/test_enginea_cache --seed-resolver-score "$active_b_cache" \
    "$active_b_endpoint" 15000 "$pubkey" 48

./build/slowdns \
    -resolver-cache "$active_a_endpoint" "$active_a_cache" \
    -resolver-cache "$active_b_endpoint" "$active_b_cache" \
    -pubkey "$pubkey" -noise-timeout 15s \
    ns.test.example.com "127.0.0.1:$active_tcp_port" >"$active_client_log" 2>&1 &
active_client_pid=$!

tries=0
while [ "$tries" -lt 1200 ]; do
    if grep -q "Noise NK and smux v2 session ready: resolver=$active_a_endpoint" "$active_client_log"; then
        break
    fi
    if ! kill -0 "$active_client_pid" 2>/dev/null; then
        cat "$active_client_log"
        cat "$active_a_log"
        cat "$active_b_log"
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done
grep -q "resolver order 1: $active_a_endpoint " "$active_client_log" || {
    cat "$active_client_log"
    echo "initial high-score resolver A was not ranked first" >&2
    exit 1
}
grep -q "Noise NK and smux v2 session ready: resolver=$active_a_endpoint" "$active_client_log" || {
    cat "$active_client_log"
    cat "$active_a_log"
    echo "initial active smux session did not use resolver A" >&2
    exit 1
}

send_active_echo() {
    python3 - "$active_tcp_port" "$1" <<'PY'
import socket
import sys
port = int(sys.argv[1])
payload = sys.argv[2].encode()
expected = b"ENGINEA-ECHO:" + payload
sock = socket.create_connection(("127.0.0.1", port), timeout=10)
try:
    sock.settimeout(20)
    sock.sendall(payload)
    sock.shutdown(socket.SHUT_WR)
    chunks = []
    while True:
        block = sock.recv(4096)
        if not block:
            break
        chunks.append(block)
    received = b"".join(chunks)
    if received != expected:
        raise SystemExit(
            f"active-cache echo mismatch: expected={expected!r} received={received!r}"
        )
finally:
    sock.close()
print(f"active-cache TCP echo {payload.decode()}: PASS")
PY
}

send_active_echo "active-session-before-cache-replace"

# Reverse the scores only after the first active stream has proved A works.
./build/test_enginea_cache --seed-resolver-score "$active_a_cache" \
    "$active_a_endpoint" 15000 "$pubkey" 48
./build/test_enginea_cache --seed-resolver-score "$active_b_cache" \
    "$active_b_endpoint" 15000 "$pubkey" 800

send_active_echo "active-session-after-cache-replace"
grep -q '^SMUX_ECHO_OK stream=2 ' "$active_a_log" || {
    cat "$active_a_log"
    cat "$active_client_log"
    echo "the existing session did not carry its second stream on resolver A after cache replacement" >&2
    exit 1
}
if grep -q '^SMUX_ECHO_OK ' "$active_b_log"; then
    cat "$active_b_log"
    echo "resolver B carried traffic before the active resolver A session ended" >&2
    exit 1
fi
if grep -F "trying resolver candidate $active_b_endpoint" "$active_client_log" >/dev/null; then
    cat "$active_client_log"
    echo "cache replacement caused resolver selection to run while the A session was still active" >&2
    exit 1
fi
grep -q '^SMUX_TEST_SESSION_END_SENT$' "$active_a_log" || {
    cat "$active_a_log"
    echo "resolver A fixture did not trigger controlled session close after two streams" >&2
    exit 1
}
# The server A fixture has closed the active smux session. Keep endpoint A
# offline so the existing round-robin cursor cannot accidentally reconnect
# to the old endpoint after the cache ordering is refreshed.
kill -TERM "$active_a_loop_pid" 2>/dev/null || true
wait "$active_a_loop_pid" 2>/dev/null || true
active_a_loop_pid=

tries=0
while [ "$tries" -lt 1200 ]; do
    if grep -q "Noise NK and smux v2 session ready: resolver=$active_b_endpoint" "$active_client_log"; then
        break
    fi
    if ! kill -0 "$active_client_pid" 2>/dev/null; then
        cat "$active_client_log"
        cat "$active_a_log"
        cat "$active_b_log"
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done
grep -q "resolver order 1: $active_b_endpoint " "$active_client_log" || {
    cat "$active_client_log"
    cat "$active_a_log"
    cat "$active_b_log"
    echo "next reconnect did not reload the reversed cache ranking and rank resolver B first" >&2
    exit 1
}
grep -q "resolver preflight FAIL: $active_a_endpoint " "$active_client_log" || {
    cat "$active_client_log"
    echo "the next reconnect did not reject the now-offline resolver A" >&2
    exit 1
}
grep -q "resolver preflight PASS: $active_b_endpoint " "$active_client_log" || {
    cat "$active_client_log"
    cat "$active_b_log"
    echo "the next reconnect did not fall through to resolver B after cache refresh" >&2
    exit 1
}
grep -q "Noise NK and smux v2 session ready: resolver=$active_b_endpoint" "$active_client_log" || {
    cat "$active_client_log"
    cat "$active_b_log"
    echo "the next real smux session did not establish on resolver B" >&2
    exit 1
}

send_active_echo "next-session-uses-replaced-cache"
grep -q '^SMUX_ECHO_OK stream=1 ' "$active_b_log" || {
    cat "$active_b_log"
    cat "$active_client_log"
    echo "the new session payload was not verified by resolver B" >&2
    exit 1
}

kill -TERM "$active_client_pid" 2>/dev/null || true
wait "$active_client_pid" 2>/dev/null || true
active_client_pid=
grep -q 'SlowDNS C stopped' "$active_client_log" || {
    cat "$active_client_log"
    echo "cache refresh supervisor did not stop cleanly" >&2
    exit 1
}
kill -TERM "$active_a_loop_pid" 2>/dev/null || true
wait "$active_a_loop_pid" 2>/dev/null || true
active_a_loop_pid=
kill -TERM "$active_b_loop_pid" 2>/dev/null || true
wait "$active_b_loop_pid" 2>/dev/null || true
active_b_loop_pid=

# Runtime cache expiry while the daemon is alive:
# 1) A starts as best resolver with a short TTL; B remains fresh.
# 2) The active A smux session carries a second stream after A's cache expires.
# 3) Once the fixture closes A, the supervisor must refuse to downgrade to
#    the single remaining fresh cache (B), without probing or opening B.
# 4) Refresh A with a lower score; the same supervisor must reload both caches,
#    reject the now-offline A, and establish a new real session on B.
(
    child=
    stop_active_server() {
        trap - EXIT INT TERM
        if [ -n "$child" ]; then
            kill -TERM "$child" 2>/dev/null || true
            wait "$child" 2>/dev/null || true
        fi
        exit 0
    }
    trap stop_active_server EXIT INT TERM
    while :; do
        ./build/enginea_noise_probe_server -listen "$active_a_endpoint" \
            -mode smux-echo -stream-timeout 5s -max-streams 2 \
            -fail-after-streams &
        child=$!
        wait "$child" || true
        child=
        sleep 0.1
    done
) >"$expiry_a_log" 2>&1 &
expiry_a_loop_pid=$!

(
    child=
    stop_active_server() {
        trap - EXIT INT TERM
        if [ -n "$child" ]; then
            kill -TERM "$child" 2>/dev/null || true
            wait "$child" 2>/dev/null || true
        fi
        exit 0
    }
    trap stop_active_server EXIT INT TERM
    while :; do
        ./build/enginea_noise_probe_server -listen "$active_b_endpoint" \
            -mode smux-echo -stream-timeout 5s -max-streams 2 \
            -fail-after-streams &
        child=$!
        wait "$child" || true
        child=
        sleep 0.1
    done
) >"$expiry_b_log" 2>&1 &
expiry_b_loop_pid=$!

for log in "$expiry_a_log" "$expiry_b_log"; do
    tries=0
    while [ "$tries" -lt 100 ]; do
        grep -q '^READY ' "$log" && break
        sleep 0.1
        tries=$((tries + 1))
    done
    grep -q '^READY ' "$log" || { cat "$log"; exit 1; }
done

./build/test_enginea_cache --seed-resolver-score-ttl "$expiry_a_cache" \
    "$active_a_endpoint" 15000 "$pubkey" 800 5
./build/test_enginea_cache --seed-resolver-score-ttl "$expiry_b_cache" \
    "$active_b_endpoint" 15000 "$pubkey" 48 900

./build/slowdns \
    -resolver-cache "$active_a_endpoint" "$expiry_a_cache" \
    -resolver-cache "$active_b_endpoint" "$expiry_b_cache" \
    -pubkey "$pubkey" -noise-timeout 15s \
    ns.test.example.com "127.0.0.1:$active_tcp_port" >"$expiry_client_log" 2>&1 &
expiry_client_pid=$!

tries=0
while [ "$tries" -lt 1200 ]; do
    if grep -q "Noise NK and smux v2 session ready: resolver=$active_a_endpoint" "$expiry_client_log"; then
        break
    fi
    if ! kill -0 "$expiry_client_pid" 2>/dev/null; then
        cat "$expiry_client_log"
        cat "$expiry_a_log"
        cat "$expiry_b_log"
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done
grep -q "resolver order 1: $active_a_endpoint " "$expiry_client_log" || {
    cat "$expiry_client_log"
    echo "short-lived cache resolver A was not ranked first initially" >&2
    exit 1
}
grep -q "Noise NK and smux v2 session ready: resolver=$active_a_endpoint" "$expiry_client_log" || {
    cat "$expiry_client_log"
    echo "initial short-lived cache session did not establish on resolver A" >&2
    exit 1
}

send_active_echo "runtime-cache-before-expiry"
sleep 6
send_active_echo "runtime-cache-expired-active-session"
grep -q '^SMUX_ECHO_OK stream=2 ' "$expiry_a_log" || {
    cat "$expiry_a_log"
    cat "$expiry_client_log"
    echo "active A session did not carry stream 2 after its cache TTL elapsed" >&2
    exit 1
}
grep -q '^SMUX_TEST_SESSION_END_SENT$' "$expiry_a_log" || {
    cat "$expiry_a_log"
    echo "short-TTL resolver A fixture did not close the test session" >&2
    exit 1
}
kill -TERM "$expiry_a_loop_pid" 2>/dev/null || true
wait "$expiry_a_loop_pid" 2>/dev/null || true
expiry_a_loop_pid=

tries=0
while [ "$tries" -lt 1200 ]; do
    if grep -q 'no fresh equivalent resolver cache set' "$expiry_client_log"; then
        break
    fi
    if ! kill -0 "$expiry_client_pid" 2>/dev/null; then
        cat "$expiry_client_log"
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done
grep -q 'no fresh equivalent resolver cache set' "$expiry_client_log" || {
    cat "$expiry_client_log"
    echo "runtime did not reject the one-cache set after resolver A expired" >&2
    exit 1
}
grep -q "resolver candidate excluded: $active_a_endpoint " "$expiry_client_log" || {
    cat "$expiry_client_log"
    echo "runtime did not exclude expired resolver A cache" >&2
    exit 1
}
grep -q "resolver cache loaded: $active_b_endpoint " "$expiry_client_log" || {
    cat "$expiry_client_log"
    echo "runtime did not retain fresh resolver B cache while rejecting the set" >&2
    exit 1
}
if grep -F "resolver preflight PASS: $active_b_endpoint" "$expiry_client_log" >/dev/null ||
   grep -F "Noise NK and smux v2 session ready: resolver=$active_b_endpoint" "$expiry_client_log" >/dev/null; then
    cat "$expiry_client_log"
    echo "runtime incorrectly downgraded to the single remaining fresh resolver B" >&2
    exit 1
fi
kill -0 "$expiry_client_pid" 2>/dev/null || {
    cat "$expiry_client_log"
    echo "supervisor exited instead of remaining alive while fewer than two fresh caches exist" >&2
    exit 1
}

# Refresh A with a deliberately lower score. The next cache reload must rank B
# first, reject the offline A, and establish a new bidirectional session on B.
./build/test_enginea_cache --seed-resolver-score-ttl "$expiry_a_cache" \
    "$active_a_endpoint" 15000 "$pubkey" 48 900
tries=0
while [ "$tries" -lt 1500 ]; do
    if grep -q "Noise NK and smux v2 session ready: resolver=$active_b_endpoint" "$expiry_client_log"; then
        break
    fi
    if ! kill -0 "$expiry_client_pid" 2>/dev/null; then
        cat "$expiry_client_log"
        cat "$expiry_b_log"
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done
grep -q "resolver order 1: $active_b_endpoint " "$expiry_client_log" || {
    cat "$expiry_client_log"
    echo "refreshed cache scores did not rank resolver B first" >&2
    exit 1
}
grep -q "resolver preflight FAIL: $active_a_endpoint " "$expiry_client_log" || {
    cat "$expiry_client_log"
    echo "refreshed next-session selection did not reject offline resolver A" >&2
    exit 1
}
grep -q "resolver preflight PASS: $active_b_endpoint " "$expiry_client_log" || {
    cat "$expiry_client_log"
    cat "$expiry_b_log"
    echo "refreshed next-session selection did not authenticate resolver B" >&2
    exit 1
}
grep -q "Noise NK and smux v2 session ready: resolver=$active_b_endpoint" "$expiry_client_log" || {
    cat "$expiry_client_log"
    cat "$expiry_b_log"
    echo "refreshed runtime cache did not establish the next smux session on B" >&2
    exit 1
}
send_active_echo "runtime-cache-recovered-on-B"
grep -q '^SMUX_ECHO_OK stream=1 ' "$expiry_b_log" || {
    cat "$expiry_b_log"
    cat "$expiry_client_log"
    echo "recovered resolver B did not verify the TCP payload" >&2
    exit 1
}

kill -TERM "$expiry_client_pid" 2>/dev/null || true
wait "$expiry_client_pid" 2>/dev/null || true
expiry_client_pid=
grep -q 'SlowDNS C stopped' "$expiry_client_log" || {
    cat "$expiry_client_log"
    echo "runtime cache expiry supervisor did not stop cleanly" >&2
    exit 1
}
kill -TERM "$expiry_a_loop_pid" 2>/dev/null || true
wait "$expiry_a_loop_pid" 2>/dev/null || true
expiry_a_loop_pid=
kill -TERM "$expiry_b_loop_pid" 2>/dev/null || true
wait "$expiry_b_loop_pid" 2>/dev/null || true
expiry_b_loop_pid=

cat "$client_log"
cat "$all_failed_log"
cat "$cancel_log"
cat "$good_log"
cat "$session_fail_log"
cat "$session_good_log"
cat "$session_client_log"
cat "$active_a_log"
cat "$active_b_log"
cat "$active_client_log"
echo "Engine A resolver failover integration: PASS (preflight fallback, real session-open fallback, smux TCP echo, active-cache replacement isolation, next-session reranking, all-endpoints-failed, in-flight cancellation)"
