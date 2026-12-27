#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
mkdir -p build

(
    cd tests
    go build -mod=mod -trimpath -o ../build/engineb_xq_dns_smux_server \
        ./engineb_xq_dns_smux_server.go
)

SERVER_ADDRESS="127.0.0.1:15353"
CLIENT_KEY_FILE="build/engineb-xq-test-client-static.key"
SERVER_PID=""

cleanup() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -f "$CLIENT_KEY_FILE"
}
trap cleanup EXIT INT TERM

run_case() {
    mode="$1"
    SERVER_LOG="build/engineb_xq_$mode"_server.log
    PROBE_LOG="build/engineb_xq_$mode"_probe.log
    rm -f "$CLIENT_KEY_FILE"

    if [ "$mode" = "kk" ]; then
        ./build/engineb_xq_dns_smux_server "$SERVER_ADDRESS" kk \
            "$CLIENT_KEY_FILE" >"$SERVER_LOG" 2>&1 &
    else
        ./build/engineb_xq_dns_smux_server "$SERVER_ADDRESS" nk \
            >"$SERVER_LOG" 2>&1 &
    fi
    SERVER_PID=$!

    tries=0
    while [ "$tries" -lt 100 ]; do
        if grep -q '^READY ' "$SERVER_LOG"; then
            break
        fi
        if ! kill -0 "$SERVER_PID" 2>/dev/null; then
            cat "$SERVER_LOG"
            return 31
        fi
        sleep 0.1
        tries=$((tries + 1))
    done

    server_pubkey="$(awk '/^READY / {print $3; exit}' "$SERVER_LOG")"
    if [ -z "$server_pubkey" ]; then
        echo "Local Engine B $mode responder did not become ready."
        cat "$SERVER_LOG"
        return 32
    fi

    set +e
    if [ "$mode" = "kk" ]; then
        timeout --signal=TERM --kill-after=3s 35s \
            env SD_XQ_TEST_DNS_PORT=15353 SC_XQ_TRACE=1 \
            ./build/engineb-xq-probe-test \
            127.0.0.1 ns.test.example.com "$server_pubkey" 1F \
            --noise-mode kk --client-static-key-file "$CLIENT_KEY_FILE" \
            --paths 1 --dns-timeout-ms 1000 --noise-timeout-ms 12000 \
            >"$PROBE_LOG" 2>&1
    else
        timeout --signal=TERM --kill-after=3s 35s \
            env SD_XQ_TEST_DNS_PORT=15353 SC_XQ_TRACE=1 \
            ./build/engineb-xq-probe-test \
            127.0.0.1 ns.test.example.com "$server_pubkey" 1F \
            --noise-mode nk --paths 1 --dns-timeout-ms 1000 \
            --noise-timeout-ms 12000 >"$PROBE_LOG" 2>&1
    fi
    probe_status=$?
    set -e

    if [ "$probe_status" -ne 0 ] ||
       ! grep -Fq "ENGINEB_XQ_SMUX_SSH_BANNER_OK" "$PROBE_LOG"; then
        echo "Local Engine B $mode XQ/DNS/Noise/smux probe failed (status=$probe_status)."
        cat "$PROBE_LOG"
        cat "$SERVER_LOG"
        return 33
    fi

    if ! wait "$SERVER_PID"; then
        SERVER_PID=""
        echo "Local Engine B $mode responder did not complete its protocol checks."
        cat "$PROBE_LOG"
        cat "$SERVER_LOG"
        return 34
    fi
    SERVER_PID=""

    grep -Fq "XQ_SEQ1_LABELS=63+40 xq_data_len=48" "$SERVER_LOG" || {
        echo "$mode responder did not observe the expected 63+40 / 48-byte seq=1 packet."
        cat "$PROBE_LOG"
        cat "$SERVER_LOG"
        return 35
    }
    mode_upper="$(printf '%s' "$mode" | tr '[:lower:]' '[:upper:]')"
    expected_m1="NOISE_$mode_upper""_M1_AUTHENTICATED bytes=48"
    grep -Fq "$expected_m1" "$SERVER_LOG" || {
        cat "$PROBE_LOG"
        cat "$SERVER_LOG"
        return 36
    }
    expected_m2="NOISE_$mode_upper""_M2_SENT bytes=48"
    grep -Fq "$expected_m2" "$SERVER_LOG" || {
        cat "$PROBE_LOG"
        cat "$SERVER_LOG"
        return 37
    }
    grep -Fq "SMUX_SYN_RECEIVED stream_id=1" "$SERVER_LOG" || {
        cat "$PROBE_LOG"
        cat "$SERVER_LOG"
        return 38
    }
    grep -Fq "SSH_CLIENT_IDENTIFICATION_OK" "$SERVER_LOG" || {
        cat "$PROBE_LOG"
        cat "$SERVER_LOG"
        return 39
    }
    grep -Fq "LOCAL_INTEGRATION_SERVER_PASS" "$SERVER_LOG" || {
        cat "$PROBE_LOG"
        cat "$SERVER_LOG"
        return 40
    }

    echo "ENGINEB_XQ_LOCAL_$mode_upper""_DNS_NOISE_SMUX_PASS"
    cat "$PROBE_LOG"
    cat "$SERVER_LOG"
    rm -f "$CLIENT_KEY_FILE"
}

run_case nk
run_case kk

echo "ENGINEB_XQ_LOCAL_NK_AND_KK_DNS_NOISE_SMUX_INTEGRATION_PASS"
