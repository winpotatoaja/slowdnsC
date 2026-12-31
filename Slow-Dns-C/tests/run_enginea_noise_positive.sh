#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build

(cd tests && go build -trimpath -o ../build/enginea_noise_probe_server ./enginea_noise_probe_server.go)

ENGINEA_PROBE_ONLY=1 ./build/enginea_noise_probe_server > build/enginea_noise_probe_server.log 2>&1 &
server_pid=$!
cleanup() {
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

tries=0
while [ "$tries" -lt 100 ]; do
    if grep -q '^READY ' build/enginea_noise_probe_server.log; then break; fi
    if ! kill -0 "$server_pid" 2>/dev/null; then
        cat build/enginea_noise_probe_server.log
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done
ready="$(awk '/^READY / {print $2 " " $3; exit}' build/enginea_noise_probe_server.log)"
[ -n "$ready" ] || { cat build/enginea_noise_probe_server.log; exit 1; }
endpoint="${ready%% *}"
pubkey="${ready#* }"

if ! ./build/test_enginea_probe_positive "$endpoint" "$pubkey"; then
    cat build/enginea_noise_probe_server.log
    exit 1
fi

tries=0
while [ "$tries" -lt 50 ]; do
    if grep -q '^PROBE_HANDSHAKE_OK$' build/enginea_noise_probe_server.log; then break; fi
    if ! kill -0 "$server_pid" 2>/dev/null; then break; fi
    sleep 0.1
    tries=$((tries + 1))
done
grep -q '^PROBE_HANDSHAKE_OK$' build/enginea_noise_probe_server.log || {
    cat build/enginea_noise_probe_server.log
    exit 1
}
# Both peers have confirmed the NK handshake. Stop the long-lived fixture;
# its signal-based exit status is not part of the protocol result.
cat build/enginea_noise_probe_server.log
kill "$server_pid" 2>/dev/null || true
wait "$server_pid" 2>/dev/null || true
echo "Engine A positive Noise NK reference-server interoperability: PASS"
