#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
mkdir -p build

(
  cd tests
  go build -mod=mod -trimpath -o ../build/noise_pattern_reference_server ./noise_pattern_reference_server.go
)

server_pid=
cleanup() {
  if [ -n "$server_pid" ]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

run_pattern() {
  pattern="$1"
  port="$2"
  log_file="build/noise_python_${pattern}_oracle.log"

  ./build/noise_pattern_reference_server "$pattern" "$port" > "$log_file" 2>&1 &
  server_pid=$!

  tries=0
  while [ "$tries" -lt 100 ]; do
    grep -q '^READY ' "$log_file" && break
    kill -0 "$server_pid" 2>/dev/null || {
      cat "$log_file"
      return 1
    }
    sleep 0.1
    tries=$((tries + 1))
  done

  pubkey="$(awk '/^READY / {print $2;exit}' "$log_file")"
  [ -n "$pubkey" ] || {
    cat "$log_file"
    return 1
  }

  # The script lives at repository-root/.github/scripts, not under Slow-Dns-C.
  python3 ../.github/scripts/engineb_python_noise_oracle_interop.py \
    --pattern "$pattern" --port "$port" --server-pubkey "$pubkey"

  if ! wait "$server_pid"; then
    cat "$log_file"
    server_pid=
    return 1
  fi
  server_pid=
  cat "$log_file"
}

run_pattern NK 39283
run_pattern IK 39284
