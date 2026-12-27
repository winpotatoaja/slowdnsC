#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
mkdir -p build

(
    cd tests
    go build -mod=mod -trimpath -o ../build/engineb_xq_dns_smux_server \
        ./engineb_xq_dns_smux_server.go
)

SERVER_LOG="build/engineb_xq_dns_smux_server.log"
PROBE_LOG="build/engineb_xq_dns_smux_probe.log"
SERVER_ADDRESS="127.0.0.1:15353"
SERVER_PID=""

cleanup() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

./build/engineb_xq_dns_smux_server "$SERVER_ADDRESS" >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!

tries=0
while [ "$tries" -lt 100 ]; do
    if grep -q '^READY ' "$SERVER_LOG"; then
        break
    fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        cat "$SERVER_LOG"
        exit 21
    fi
    sleep 0.1
    tries=$((tries + 1))
done

server_pubkey="$(awk '/^READY / {print $3; exit}' "$SERVER_LOG")"
if [ -z "$server_pubkey" ]; then
    echo "Local Engine B DNS/Noise responder did not become ready."
    cat "$SERVER_LOG"
    exit 22
fi

set +e
timeout --signal=TERM --kill-after=3s 35s \
    env SD_XQ_TEST_DNS_PORT=15353 SC_XQ_TRACE=1 \
    ./build/engineb-xq-probe-test \
    127.0.0.1 ns.test.example.com "$server_pubkey" 1F \
    --paths 1 --dns-timeout-ms 1000 --noise-timeout-ms 12000 \
    >"$PROBE_LOG" 2>&1
probe_status=$?
set -e

if [ "$probe_status" -ne 0 ] ||
   ! grep -Fq "ENGINEB_XQ_SMUX_SSH_BANNER_OK" "$PROBE_LOG"; then
    echo "Local Engine B XQ/DNS/Noise/smux integration probe failed (status=$probe_status)."
    cat "$PROBE_LOG"
    cat "$SERVER_LOG"
    exit 23
fi

if ! wait "$SERVER_PID"; then
    SERVER_PID=""
    echo "Local responder did not complete its protocol checks."
    cat "$PROBE_LOG"
    cat "$SERVER_LOG"
    exit 24
fi
SERVER_PID=""

grep -Fq "XQ_SEQ1_LABELS=63+40 xq_data_len=48" "$SERVER_LOG" || {
    echo "Responder did not observe the expected 63+40 / 48-byte seq=1 packet."
    cat "$PROBE_LOG"
    cat "$SERVER_LOG"
    exit 25
}
grep -Fq "NOISE_NK_M1_AUTHENTICATED bytes=48" "$SERVER_LOG" || {
    cat "$PROBE_LOG"
    cat "$SERVER_LOG"
    exit 26
}
grep -Fq "NOISE_NK_M2_SENT bytes=48" "$SERVER_LOG" || {
    cat "$PROBE_LOG"
    cat "$SERVER_LOG"
    exit 27
}
grep -Fq "SMUX_SYN_RECEIVED stream_id=1" "$SERVER_LOG" || {
    cat "$PROBE_LOG"
    cat "$SERVER_LOG"
    exit 28
}
grep -Fq "SSH_CLIENT_IDENTIFICATION_OK" "$SERVER_LOG" || {
    cat "$PROBE_LOG"
    cat "$SERVER_LOG"
    exit 29
}
grep -Fq "LOCAL_INTEGRATION_SERVER_PASS" "$SERVER_LOG" || {
    cat "$PROBE_LOG"
    cat "$SERVER_LOG"
    exit 30
}

echo "ENGINEB_XQ_LOCAL_DNS_NOISE_SMUX_INTEGRATION_PASS"
cat "$PROBE_LOG"
cat "$SERVER_LOG"
