#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
mkdir -p build

(
  cd tests
  go build -mod=mod -trimpath -o ../build/noise_kk_server ./noise_kk_server.go
)

./build/noise_kk_server > build/noise_kk_server.log 2>&1 &
server_pid=$!
cleanup() {
  kill "$server_pid" 2>/dev/null || true
  wait "$server_pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

tries=0
while [ "$tries" -lt 100 ]; do
  grep -q '^READY ' build/noise_kk_server.log && break
  kill -0 "$server_pid" 2>/dev/null || {
    cat build/noise_kk_server.log
    exit 1
  }
  sleep 0.1
  tries=$((tries + 1))
done

pubkey="$(awk '/^READY / {print $2;exit}' build/noise_kk_server.log)"
[ -n "$pubkey" ] || {
  cat build/noise_kk_server.log
  exit 1
}

./build/test_noise_kk "$pubkey"
if ! wait "$server_pid"; then
  cat build/noise_kk_server.log
  exit 1
fi
server_pid=
cat build/noise_kk_server.log
