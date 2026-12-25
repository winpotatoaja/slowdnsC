#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
(cd tests/smuxref && go mod tidy && go build -trimpath -o ../../build/smux_server .)
./build/smux_server > build/smux_server.log 2>&1 &
server_pid=$!
cleanup() {
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM
tries=0
while [ "$tries" -lt 50 ]; do
    if grep -q '^READY ' build/smux_server.log; then
        break
    fi
    if ! kill -0 "$server_pid" 2>/dev/null; then
        cat build/smux_server.log
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done
port="$(cut -d' ' -f2 build/smux_server.log | head -n 1)"
case "$port" in
    ''|*[!0-9]*)
        cat build/smux_server.log
        exit 1
        ;;
esac
SMUX_TEST_PORT="$port" ./build/test_smux
wait "$server_pid"
