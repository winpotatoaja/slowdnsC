#!/usr/bin/env bash
# Import the exact Engine B profile and capture the first DNS/XQ/Noise exchange.
# SSH authentication/CONNECTED is deliberately not an M2 prerequisite.
set -Eeuo pipefail

# macOS ships shasum; use GNU sha256sum when available, otherwise the
# built-in Perl SHA-256 utility. This keeps diagnostics independent of Homebrew.
sha256sum() {
  if command -v sha256sum >/dev/null 2>&1; then
    command sha256sum "$@"
  else
    shasum -a 256 "$@"
  fi
}
OUT_DIR="$RUNNER_TEMP/engineb-android-emulator"
CONFIG_REL="Slow-Dns-C/slowdns-vipreem.my.id.1ftnl"
CONFIG_PATH="$GITHUB_WORKSPACE/$CONFIG_REL"
CONFIG_NAME="slowdns-vipreem.my.id.1ftnl"
CONFIG_LABEL="slowdns-vipreem.my.id"
SLOWDNS_NS="ns-id.vipreem.my.id"
ANDROID_CONFIG=""
OUT_CONFIG_URI=""
APP_DATA_DIR=""
CAPTURE_PID=""
LOGCAT_RAW="$RUNNER_TEMP/engineb-logcat.raw"
LOGCAT_DUMPED=false
APP_LOG_RAW="$RUNNER_TEMP/engineb-app-internal.raw"
SERIAL=""
PROCESS_MONITOR_PID=""
NOISE_INSTRUMENT_PID=""
NOISE_MODE_INSTRUMENT="${ENGINEB_NOISE_MODE_INSTRUMENT:-false}"
NOISE_MODE_SKIP_REASON=""
FRIDA_SERVER_REMOTE="/data/local/tmp/frida-server"
POSTMORTEM_COLLECTED=false
SSH_AUTH_FAILURE_AFTER_TRANSPORT=false
mkdir -p "$OUT_DIR"

adb_bounded() {
  local seconds="$1"
  shift
  python3 -c '
import subprocess, sys
timeout = int(sys.argv[1])
command = sys.argv[2:]
try:
    result = subprocess.run(command, timeout=timeout)
except subprocess.TimeoutExpired:
    print("adb_command_timeout={}s command={}".format(timeout, " ".join(command)), file=sys.stderr)
    raise SystemExit(124)
raise SystemExit(result.returncode)
  ' "$seconds" adb -s "$SERIAL" "$@"
}

stop_process_monitor() {
  if [[ -n "$PROCESS_MONITOR_PID" ]]; then
    adb_bounded 8 shell touch /data/local/tmp/engineb-native-monitor.stop >/dev/null 2>&1 || true
    for attempt in $(seq 1 12); do
      kill -0 "$PROCESS_MONITOR_PID" 2>/dev/null || break
      sleep 1
    done
    if kill -0 "$PROCESS_MONITOR_PID" 2>/dev/null; then
      echo "native_process_monitor_cleanup=timed_out"
      kill -TERM "$PROCESS_MONITOR_PID" 2>/dev/null || true
    fi
    wait "$PROCESS_MONITOR_PID" 2>/dev/null || true
    PROCESS_MONITOR_PID=""
    adb_bounded 8 shell rm -f /data/local/tmp/engineb-native-monitor.stop >/dev/null 2>&1 || true
  fi
}


stop_noise_mode_observer() {
  if [[ -n "$NOISE_INSTRUMENT_PID" ]]; then
    kill -TERM "$NOISE_INSTRUMENT_PID" 2>/dev/null || true
    for attempt in $(seq 1 12); do
      kill -0 "$NOISE_INSTRUMENT_PID" 2>/dev/null || break
      sleep 1
    done
    if kill -0 "$NOISE_INSTRUMENT_PID" 2>/dev/null; then
      echo "noise_mode_observer_cleanup=timed_out"
      kill -KILL "$NOISE_INSTRUMENT_PID" 2>/dev/null || true
    fi
    wait "$NOISE_INSTRUMENT_PID" 2>/dev/null || true
    NOISE_INSTRUMENT_PID=""
  fi
}

stop_noise_mode_instrumentation() {
  stop_noise_mode_observer
  if [[ "$NOISE_MODE_INSTRUMENT" == "true" && -n "$SERIAL" ]]; then
    # Preserve the root Frida server diagnostics before terminating it. This
    # lets a failed attach be diagnosed without leaving the server running.
    adb_bounded 8 shell cat /data/local/tmp/frida-server.log \
      > "$OUT_DIR/frida-server-runtime.log" 2>&1 || true

    local target_pid remote_pid
    target_pid="$(awk -F= '$1 == "target_process_pid" { value=$2 } END { print value }' \
      "$OUT_DIR/noise-mode-instrumentation-status.txt" 2>/dev/null || true)"
    if [[ "$target_pid" =~ ^[0-9]+$ ]]; then
      adb_bounded 8 shell "grep -E '^(Name|State|Tgid|Pid|PPid|Uid|Gid|Threads|TracerPid):' /proc/$target_pid/status" \
        > "$OUT_DIR/noise-target-process-status.txt" 2>&1 || true
    fi

    adb_bounded 8 forward --remove tcp:27042 >/dev/null 2>&1 || true
    remote_pid="$(adb_bounded 8 shell pidof frida-server 2>/dev/null | tr -d '\r' | awk '{print $1}' || true)"
    if [[ "$remote_pid" =~ ^[0-9]+$ ]]; then
      adb_bounded 8 shell kill "$remote_pid" >/dev/null 2>&1 || true
    fi
    adb_bounded 8 shell rm -f "$FRIDA_SERVER_REMOTE" /data/local/tmp/frida-server.log >/dev/null 2>&1 || true
    echo "noise_mode_frida_server_cleanup=complete"
  fi
}

start_noise_mode_instrumentation() {
  [[ "$NOISE_MODE_INSTRUMENT" == "true" ]] || return 0
  if [[ ! -x "${FRIDA_SERVER_PATH:-}" || ! -x "${FRIDA_PYTHON_PATH:-}" ]]; then
    echo "::warning::Frida server or Python environment is unavailable; skipping the optional Noise observer."
    return 1
  fi

  local local_digest remote_pid
  if ! local_digest="$(sha256sum "$OUT_DIR/libdnstt-arm64.so" | awk '{print $1}')"; then
    echo "::warning::Could not calculate the runtime libdnstt.so checksum; skipping Noise observer."
    return 1
  fi
  if [[ "$local_digest" != "d4159e146a04cf8a9f1efa06efdcb41b6194effa30b1c8ecfb0e0db62c6c6527" ]]; then
    echo "::warning::Runtime libdnstt.so checksum differs from the inspected build; skipping Noise observer."
    return 1
  fi
  echo "noise_mode_target_library_sha256=$local_digest"

  if ! adb_bounded 20 push "$FRIDA_SERVER_PATH" "$FRIDA_SERVER_REMOTE" > "$OUT_DIR/frida-server-push.txt" 2>&1; then
    cat "$OUT_DIR/frida-server-push.txt" >&2 || true
    echo "::warning::Could not stage Frida server on Android; skipping Noise observer."
    return 1
  fi
  if ! adb_bounded 10 shell chmod 755 "$FRIDA_SERVER_REMOTE"; then
    echo "::warning::Could not set Frida server permissions; skipping Noise observer."
    return 1
  fi
  if ! adb_bounded 10 shell "nohup $FRIDA_SERVER_REMOTE -l 127.0.0.1:27042 >/data/local/tmp/frida-server.log 2>&1 </dev/null &"; then
    echo "::warning::Could not launch Frida server; skipping Noise observer."
    return 1
  fi
  remote_pid=""
  for attempt in $(seq 1 20); do
    remote_pid="$(adb_bounded 6 shell pidof frida-server 2>/dev/null | tr -d '\r' | awk '{print $1}' || true)"
    if [[ "$remote_pid" =~ ^[0-9]+$ ]]; then
      break
    fi
    sleep 1
  done
  if [[ ! "$remote_pid" =~ ^[0-9]+$ ]]; then
    adb_bounded 8 shell cat /data/local/tmp/frida-server.log > "$OUT_DIR/frida-server-startup.log" 2>&1 || true
    echo "::warning::Frida server did not start within 20 seconds; skipping Noise observer."
    return 1
  fi
  if ! adb_bounded 10 forward tcp:27042 tcp:27042; then
    echo "::warning::Could not forward the Frida endpoint; skipping Noise observer."
    return 1
  fi
  echo "noise_mode_frida_server_started=true"
  echo "noise_mode_frida_endpoint=127.0.0.1:27042"
}

start_noise_mode_observer() {
  [[ "$NOISE_MODE_INSTRUMENT" == "true" ]] || return 0
  local status_file="$OUT_DIR/noise-mode-instrumentation-status.txt"
  local host_log="$OUT_DIR/noise-mode-instrumentation-host.log"
  local events_file="$OUT_DIR/noise-mode-observation.jsonl"
  local parent_pid
  # libdnstt.so is loaded inside this Android app process. Give Frida its PID
  # before Connect so the ModuleObserver can catch the later native dlopen.
  parent_pid="$(adb_bounded 10 shell pidof com.oneftunnel.app 2>/dev/null | tr -d '\r' | awk '{print $1}' || true)"
  if [[ ! "$parent_pid" =~ ^[0-9]+$ ]]; then
    echo "::warning::Could not resolve the live 1FTunnel PID for the Noise observer."
    return 1
  fi
  echo "noise_mode_parent_app_pid=$parent_pid"

  if ! : > "$status_file"; then
    echo "::warning::Could not create Noise observer status file; skipping observer."
    return 1
  fi
  "$FRIDA_PYTHON_PATH" .github/scripts/engineb-noise-mode-instrument.py \
    --endpoint 127.0.0.1:27042 \
    --parent-pid "$parent_pid" \
    --js-path .github/scripts/engineb-noise-mode-hook.js \
    --library-file "$OUT_DIR/libdnstt-arm64.so" \
    --output "$events_file" \
    --status "$status_file" \
    --timeout-seconds 240 > "$host_log" 2>&1 &
  NOISE_INSTRUMENT_PID=$!
  echo "noise_mode_observer_pid=$NOISE_INSTRUMENT_PID"

  for attempt in $(seq 1 30); do
    if grep -Fq "instrumentation_ready=true" "$status_file" 2>/dev/null; then
      echo "noise_mode_observer_ready=true"
      return 0
    fi
    if ! kill -0 "$NOISE_INSTRUMENT_PID" 2>/dev/null; then
      cat "$host_log" >&2 || true
      cat "$status_file" >&2 || true
      echo "::warning::Frida observer exited before becoming ready; skipping observer."
      return 1
    fi
    sleep 1
  done
  cat "$host_log" >&2 || true
  cat "$status_file" >&2 || true
  echo "::warning::Frida observer did not become ready within 30 seconds; skipping observer."
  return 1
}
stop_capture() {
  stop_noise_mode_instrumentation
  stop_process_monitor
  if [[ -n "$CAPTURE_PID" ]]; then
    # sudo may keep a supervisor PID while tcpdump runs as its child. Signal
    # the exact tcpdump command for this PCAP, not only the sudo launcher.
    local capture_output="$OUT_DIR/engineb-android-qemu-dns.pcap"
    local capture_targets=""
    local capture_stopped=false
    capture_targets="$(ps -Ao pid=,comm=,command= 2>/dev/null |
      awk -v capture_path="$capture_output" '$2 ~ /tcpdump/ && index($0, capture_path) { print $1 }' || true)"
    if [[ -n "$capture_targets" ]]; then
      while IFS= read -r target_pid; do
        [[ "$target_pid" =~ ^[0-9]+$ ]] || continue
        sudo -n kill -INT "$target_pid" 2>/dev/null || true
      done <<< "$capture_targets"
    else
      sudo -n kill -INT "$CAPTURE_PID" 2>/dev/null || true
    fi

    # Never let a missing tcpdump shutdown signal hold the whole Actions job.
    for attempt in $(seq 1 40); do
      capture_targets="$(ps -Ao pid=,comm=,command= 2>/dev/null |
        awk -v capture_path="$capture_output" '$2 ~ /tcpdump/ && index($0, capture_path) { print $1 }' || true)"
      if [[ -z "$capture_targets" ]]; then
        capture_stopped=true
        break
      fi
      sleep 0.25
    done
    if [[ "$capture_stopped" != "true" ]]; then
      echo "packet_capture_stop=term_fallback" >&2
      while IFS= read -r target_pid; do
        [[ "$target_pid" =~ ^[0-9]+$ ]] || continue
        sudo -n kill -TERM "$target_pid" 2>/dev/null || true
      done <<< "$capture_targets"
      sleep 1
      capture_targets="$(ps -Ao pid=,comm=,command= 2>/dev/null |
        awk -v capture_path="$capture_output" '$2 ~ /tcpdump/ && index($0, capture_path) { print $1 }' || true)"
      if [[ -n "$capture_targets" ]]; then
        echo "packet_capture_stop=kill_fallback" >&2
        while IFS= read -r target_pid; do
          [[ "$target_pid" =~ ^[0-9]+$ ]] || continue
          sudo -n kill -KILL "$target_pid" 2>/dev/null || true
        done <<< "$capture_targets"
      fi
    fi

    # Reap the background sudo job only after its tcpdump child has stopped.
    for attempt in $(seq 1 20); do
      kill -0 "$CAPTURE_PID" 2>/dev/null || break
      sleep 0.25
    done
    if kill -0 "$CAPTURE_PID" 2>/dev/null; then
      echo "packet_capture_supervisor_stop=kill_fallback" >&2
      sudo -n kill -TERM "$CAPTURE_PID" 2>/dev/null || true
      sleep 0.5
      sudo -n kill -KILL "$CAPTURE_PID" 2>/dev/null || true
    fi
    wait "$CAPTURE_PID" 2>/dev/null || true
    CAPTURE_PID=""
    echo "packet_capture_stop=$([[ "$capture_stopped" == "true" ]] && echo graceful || echo forced)"
  fi
  if [[ -n "$SERIAL" ]]; then
    if [[ "$LOGCAT_DUMPED" != "true" ]]; then
      adb_bounded 10 wait-for-device >/dev/null 2>&1 || true
      if adb_bounded 25 shell logcat -b all -d -v threadtime > "$LOGCAT_RAW" 2> "$OUT_DIR/logcat-dump.stderr"; then
        echo "android_logcat_dump=success"
      else
        echo "android_logcat_dump=failed_or_timed_out"
        cat "$OUT_DIR/logcat-dump.stderr" >&2 || true
      fi
      LOGCAT_DUMPED=true
    fi
    adb_bounded 8 shell rm -f "$ANDROID_CONFIG" >/dev/null 2>&1 || true
  fi
}
trap 'stop_capture; if [[ -f "$LOGCAT_RAW" || -f "$APP_LOG_RAW" ]]; then finalize_diagnostics; fi' EXIT

ui_snapshot() {
  local tag="$1" remote="/sdcard/engineb-ui-$1.xml" raw="$RUNNER_TEMP/engineb-ui-$1.raw.xml"
  rm -f "$raw" "$OUT_DIR/$tag.xml"
  if ! adb_bounded 30 shell uiautomator dump "$remote" > "$OUT_DIR/$tag-dump.txt" 2>&1; then
    echo "ui_snapshot_dump_failed tag=$tag"
    return 1
  fi
  # A successful adb exit does not mean that UiAutomation produced a hierarchy.
  # On this ARM64 TCG guest, a System UI ANR returned exit 0 with:
  # "ERROR: null root node returned by UiTestAutomationBridge."
  # Detect that condition before trying pull/exec-out so it is not mislabeled
  # as an ADB transport failure.
  if grep -Fq 'ERROR: null root node returned by UiTestAutomationBridge.' "$OUT_DIR/$tag-dump.txt"; then
    echo "ui_snapshot_hierarchy_unavailable=ui_test_automation_null_root tag=$tag"
    # Preserve bounded Android UI diagnostics: the null root can accompany a
    # System UI/input-dispatch ANR, and must not be confused with tunnel failure.
    adb_bounded 10 shell dumpsys activity lastanr \
      > "$OUT_DIR/$tag-lastanr.txt" 2>&1 || true
    adb_bounded 10 shell dumpsys window windows \
      > "$OUT_DIR/$tag-window-state.txt" 2>&1 || true
    echo "ui_snapshot_failure_diagnostics=captured tag=$tag"
    return 1
  fi
  if ! adb_bounded 10 shell test -s "$remote" > "$OUT_DIR/$tag-remote-file-check.txt" 2>&1; then
    echo "ui_snapshot_remote_xml_missing tag=$tag"
    cat "$OUT_DIR/$tag-dump.txt" 2>/dev/null || true
    adb_bounded 10 shell ls -l "$remote" > "$OUT_DIR/$tag-remote-file.txt" 2>&1 || true
    return 1
  fi
  if ! adb_bounded 30 pull "$remote" "$raw" > "$OUT_DIR/$tag-pull.txt" 2>&1; then
    echo "ui_snapshot_pull_failed tag=$tag"
    rm -f "$raw"
  fi
  # The ADB sync pull can fail on a slow or freshly restarted ARM64 guest even
  # when uiautomator successfully wrote the hierarchy. Read that same file via
  # exec-out as a transport fallback; do not lose the onboarding/import screen.
  if [[ ! -s "$raw" ]]; then
    if adb_bounded 30 exec-out cat "$remote" > "$raw" 2> "$OUT_DIR/$tag-exec-out.txt" &&
       [[ -s "$raw" ]]; then
      echo "ui_snapshot_transport_fallback=exec_out tag=$tag"
    else
      echo "ui_snapshot_exec_out_failed tag=$tag"
      adb_bounded 10 shell ls -l "$remote" > "$OUT_DIR/$tag-remote-file.txt" 2>&1 || true
      cat "$OUT_DIR/$tag-exec-out.txt" 2>/dev/null || true
      return 1
    fi
  fi
  if [[ ! -s "$raw" ]]; then
    echo "ui_snapshot_raw_xml_missing tag=$tag"
    cat "$OUT_DIR/$tag-dump.txt" 2>/dev/null || true
    cat "$OUT_DIR/$tag-pull.txt" 2>/dev/null || true
    return 1
  fi
  if ! python3 - "$raw" "$OUT_DIR/$tag.xml" <<'PY'
import re, sys, xml.etree.ElementTree as ET
src, dst = sys.argv[1:]
try:
    tree = ET.parse(src)
except (OSError, ET.ParseError) as exc:
    print(f"ui_snapshot_xml_parse_failed={type(exc).__name__}: {exc}", file=sys.stderr)
    raise SystemExit(1)
for node in tree.getroot().iter("node"):
    a = node.attrib
    for key in ("text", "content-desc"):
        v = a.get(key, "")
        if not v: continue
        if a.get("password") == "true" or "EditText" in a.get("class", ""):
            a[key] = "[REDACTED]"
        elif "ssh://" in v or "slowdnskey=" in v or "1FTnl." in v:
            a[key] = "[REDACTED]"
        elif re.search(r"(?i)(password|passwd|private.?key)\s*[:=]", v):
            a[key] = "[REDACTED]"
tree.write(dst, encoding="utf-8", xml_declaration=True)
PY
  then
    rm -f "$OUT_DIR/$tag.xml"
    rm -f "$raw"
    echo "ui_snapshot_normalize_failed tag=$tag"
    return 1
  fi
  rm -f "$raw"
  [[ -s "$OUT_DIR/$tag.xml" ]] || { echo "ui_snapshot_output_missing tag=$tag"; return 1; }
}

ui_find_center() {
  local mode="$1" needle="$2" tag="$3"
  [[ -s "$OUT_DIR/$tag.xml" ]] || {
    echo "ui_find_snapshot_missing tag=$tag mode=$mode target=$needle" >&2
    return 1
  }
  python3 - "$OUT_DIR/$tag.xml" "$mode" "$needle" <<'PY'
import re, sys, xml.etree.ElementTree as ET
path, mode, needle = sys.argv[1:]
root = ET.parse(path).getroot()
nodes = list(root.iter("node"))
parents = {c:p for p in nodes for c in list(p)}
want = needle.strip().casefold()
found = []
for n in nodes:
    a = n.attrib
    if mode == "id":
        resource_id = a.get("resource-id", "")
        # Compare the exact final Android resource-id segment. endswith()
        # incorrectly matched reconnectButton when asked for connectButton.
        wanted_id = needle.rsplit("/", 1)[-1]
        actual_id = resource_id.rsplit("/", 1)[-1]
        ok = actual_id == wanted_id
    elif mode == "label":
        ok = a.get("text", "").strip().casefold() == want or a.get("content-desc", "").strip().casefold() == want
    elif mode == "contains":
        ok = want in a.get("text", "").casefold() or want in a.get("content-desc", "").casefold()
    else:
        ok = False
    if not ok: continue
    target = n
    while target is not None and (target.attrib.get("clickable") != "true" or target.attrib.get("enabled") != "true"):
        target = parents.get(target)
    if target is None:
        continue
    q = list(map(int, re.findall(r"\d+", target.attrib.get("bounds", ""))))
    if len(q) == 4 and q[2] > q[0] and q[3] > q[1]:
        found.append(((q[2]-q[0])*(q[3]-q[1]), (q[0]+q[2])//2, (q[1]+q[3])//2))
if not found: raise SystemExit(1)
found.sort()
print(found[0][1], found[0][2])
PY
}

ui_tap() {
  local xy
  xy="$(ui_find_center "$1" "$2" "$3")" || { echo "ui_click_failed mode=$1 target=$2 snapshot=$3"; return 1; }
  read -r UI_X UI_Y <<< "$xy"
  adb -s "$SERIAL" shell input tap "$UI_X" "$UI_Y"
  echo "ui_click_ok mode=$1 target=$2"
}

# DocumentsUI list/root rows often expose their TextView as non-clickable even
# though tapping the row is the supported selection gesture. This helper taps
# the center of the exact visible text node instead of requiring a clickable
# accessibility ancestor.
ui_tap_text_node() {
  local needle="$1" tag="$2" xy
  [[ -s "$OUT_DIR/$tag.xml" ]] || {
    echo "ui_text_tap_snapshot_missing tag=$tag target=$needle" >&2
    return 1
  }
  xy="$(python3 - "$OUT_DIR/$tag.xml" "$needle" <<'PY'
import sys, re, xml.etree.ElementTree as ET
path, needle = sys.argv[1:]
root = ET.parse(path).getroot()
want = needle.strip().casefold()
matches = []
for node in root.iter("node"):
    a = node.attrib
    value = (a.get("text", "") or a.get("content-desc", "")).strip()
    if value.casefold() != want:
        continue
    bounds = list(map(int, re.findall(r"\d+", a.get("bounds", ""))))
    if len(bounds) != 4 or bounds[2] <= bounds[0] or bounds[3] <= bounds[1]:
        continue
    matches.append(((bounds[2]-bounds[0])*(bounds[3]-bounds[1]),
                    (bounds[0]+bounds[2])//2,
                    (bounds[1]+bounds[3])//2))
if not matches:
    raise SystemExit(1)
# If the label occurs more than once, tap the smallest exact visible text node.
matches.sort()
print(matches[0][1], matches[0][2])
PY
)" || { echo "ui_text_tap_failed target=$needle snapshot=$tag"; return 1; }
  read -r UI_X UI_Y <<< "$xy"
  adb -s "$SERIAL" shell input tap "$UI_X" "$UI_Y"
  echo "ui_text_tap_ok target=$needle snapshot=$tag x=$UI_X y=$UI_Y"
}

capture_internal_log() {
  local tag="$1"
  ui_snapshot "$tag" || return 0
  python3 - "$OUT_DIR/$tag.xml" "$APP_LOG_RAW" "$tag" <<'PY'
import sys, xml.etree.ElementTree as ET
src, dst, tag = sys.argv[1:]
root = ET.parse(src).getroot()
for node in root.iter("node"):
    if node.attrib.get("resource-id", "").endswith("/logText"):
        value = node.attrib.get("text", "")
        if value.strip():
            with open(dst, "a", encoding="utf-8") as out:
                out.write(f"===== {tag} =====\n{value}\n")
        break
PY
}

enable_verbose_app_logs() {
  if ! ui_tap id logsMenuButton "$1"; then
    echo "app_log_options=button_not_found"
    return 0
  fi
  sleep 1
  ui_snapshot log-options-menu || return 0

  # The Indonesian UI uses "Semua log". The label is a child of a
  # clickable LinearLayout, so ui_tap resolves the parent and taps it.
  if ui_tap label "Semua log" log-options-menu; then
    echo "app_log_option_selected=Semua log"
    sleep 2
    ui_snapshot log-options-selected || true
  else
    # Android can return a null accessibility root while the app's separate
    # PopupWindow is focused. Still dismiss that native window; do not return
    # before the common verification/recovery path below.
    echo "app_log_options=all_logs_not_selectable"
    ui_snapshot log-options-unavailable || true
  fi

  # The log filter is a separate PopupWindow. First send BACK, then verify
  # the underlying Home controls are visible in a fresh hierarchy snapshot.
  adb_bounded 8 shell input keyevent 4 >/dev/null 2>&1 || true
  sleep 1
  ui_snapshot log-options-dismissed || true
  if ! grep -Fq 'connectButton' "$OUT_DIR/log-options-dismissed.xml" 2>/dev/null; then
    # Run #92 measured the popup at x=109..509 on a 720px-wide display.
    # Tap outside its right edge in an inert note area to dismiss it.
    adb_bounded 8 shell input tap 650 800 >/dev/null 2>&1 || true
    sleep 1
    ui_snapshot log-options-dismissed-outside-tap || true
    if grep -Fq 'connectButton' "$OUT_DIR/log-options-dismissed-outside-tap.xml" 2>/dev/null; then
      cp "$OUT_DIR/log-options-dismissed-outside-tap.xml" "$OUT_DIR/log-options-dismissed.xml"
    fi
  fi
  if grep -Fq 'connectButton' "$OUT_DIR/log-options-dismissed.xml" 2>/dev/null; then
    echo "app_log_options_dismissal=verified"
  else
    echo "app_log_options_dismissal=not_verified"
  fi
  capture_internal_log log-options-selected || true
}
capture_runtime_metadata() {
  {
    echo "package=com.oneftunnel.app"
    echo "app_uid=$APP_UID"
    echo "android_release=$(adb -s "$SERIAL" shell getprop ro.build.version.release | tr -d '\r')"
    echo "sdk=$(adb -s "$SERIAL" shell getprop ro.build.version.sdk | tr -d '\r')"
    echo "build_fingerprint=$(adb -s "$SERIAL" shell getprop ro.build.fingerprint | tr -d '\r')"
    echo "abi_list=$(adb -s "$SERIAL" shell getprop ro.product.cpu.abilist | tr -d '\r')"
    echo "native_bridge=$(adb -s "$SERIAL" shell getprop ro.dalvik.vm.native.bridge | tr -d '\r')"
    echo "native_bridge_exec=$(adb -s "$SERIAL" shell getprop ro.enable.native.bridge.exec | tr -d '\r')"
    echo "arm64_isa=$(adb -s "$SERIAL" shell getprop ro.dalvik.vm.isa.arm64 | tr -d '\r')"
    echo "selinux=$(adb -s "$SERIAL" shell getenforce 2>&1 | tr -d '\r')"
    echo
    echo "== pm path =="
    adb -s "$SERIAL" shell pm path com.oneftunnel.app 2>&1 | tr -d '\r'
    echo
    echo "== selected package ABI and native library directory =="
    adb -s "$SERIAL" shell dumpsys package com.oneftunnel.app 2>&1 |
      grep -E 'primaryCpuAbi=|secondaryCpuAbi=|nativeLibraryDir=|legacyNativeLibraryDir=|dataDir=|extractNativeLibs=' || true
  } > "$OUT_DIR/native-runtime-info.txt" 2>&1

  NATIVE_LIB_DIR="$(adb -s "$SERIAL" shell dumpsys package com.oneftunnel.app 2>/dev/null |
    sed -n -E 's/.*(nativeLibraryDir|legacyNativeLibraryDir)=([^ ]+).*/\2/p' | head -n 1 | tr -d '\r')"
  if [[ -n "$NATIVE_LIB_DIR" ]]; then
    {
      echo "native_library_dir=$NATIVE_LIB_DIR"
      adb -s "$SERIAL" shell ls -la "$NATIVE_LIB_DIR" 2>&1 | tr -d '\r'
    } >> "$OUT_DIR/native-runtime-info.txt" || true

    # Keep the exact ARM64 payload selected by PackageManager. This is necessary
    # to map the translated PC back to a libdnstt.so instruction and symbol.
    NATIVE_LIB_PATH="$(adb -s "$SERIAL" shell find "$NATIVE_LIB_DIR" -type f -name libdnstt.so -print -quit 2>/dev/null | tr -d '\r')"
    if [[ -n "$NATIVE_LIB_PATH" ]]; then
      if adb -s "$SERIAL" pull "$NATIVE_LIB_PATH" "$OUT_DIR/libdnstt-arm64.so" > "$OUT_DIR/libdnstt-pull.txt" 2>&1; then
        {
          echo "native_libdnstt_path=$NATIVE_LIB_PATH"
          echo "native_libdnstt_capture=success"
          sha256sum "$OUT_DIR/libdnstt-arm64.so"
        } >> "$OUT_DIR/native-runtime-info.txt"
      else
        echo "native_libdnstt_capture=failed" >> "$OUT_DIR/native-runtime-info.txt"
      fi
    else
      echo "native_libdnstt_capture=not_found_under_nativeLibraryDir" >> "$OUT_DIR/native-runtime-info.txt"
    fi
  else
    echo "native_library_dir=not_resolved" >> "$OUT_DIR/native-runtime-info.txt"
  fi

  if [[ -s "$OUT_DIR/libdnstt-arm64.so" ]]; then
    file "$OUT_DIR/libdnstt-arm64.so" > "$OUT_DIR/libdnstt-elf-header.txt" 2>&1 || true
    if command -v llvm-readobj >/dev/null 2>&1; then
      llvm-readobj --file-headers --sections "$OUT_DIR/libdnstt-arm64.so" >> "$OUT_DIR/libdnstt-elf-header.txt" 2>&1 || true
      llvm-readobj --symbols "$OUT_DIR/libdnstt-arm64.so" > "$OUT_DIR/libdnstt-symbols.txt" 2>&1 || true
    else
      echo "Optional llvm-readobj unavailable; ELF identification is recorded by file(1)." > "$OUT_DIR/libdnstt-symbols.txt"
    fi
    {
      echo "=== file/VMA neighborhood 0x477a00 ==="
      if command -v llvm-objdump >/dev/null 2>&1; then
        llvm-objdump -d --demangle --start-address=0x477a00 --stop-address=0x477b30 "$OUT_DIR/libdnstt-arm64.so" 2>&1 || true
        echo "=== load-bias-adjusted neighborhood 0x47ba00 ==="
        llvm-objdump -d --demangle --start-address=0x47ba00 --stop-address=0x47bb30 "$OUT_DIR/libdnstt-arm64.so" 2>&1 || true
      else
        echo "Optional llvm-objdump unavailable; disassembly skipped."
      fi
    } > "$OUT_DIR/libdnstt-fault-disassembly.txt"
  fi
}

start_native_process_monitor() {
  adb -s "$SERIAL" shell rm -f /data/local/tmp/engineb-native-monitor.stop /data/local/tmp/engineb-native-process-snapshot.txt /data/local/tmp/engineb-native-pubkey.raw >/dev/null 2>&1 || true
  # Pass one shell script directly to adb. Avoid nested "sh -c", whose
  # quoting was broken by adb shell and produced "requires an argument".
  adb -s "$SERIAL" shell '
i=0
seen=" "
while [ "$i" -lt 700 ] && [ ! -e /data/local/tmp/engineb-native-monitor.stop ]; do
  ps -A -o PID,PPID,UID,NAME 2>/dev/null |
    grep -E "oneftunnel\\.app|libdnstt\\.so|ndk_translation" \
    > /data/local/tmp/engineb-native-process-snapshot.txt || true
  while read pid ppid uid name; do
    [ -n "$pid" ] || continue
    printf "PROC pid=%s ppid=%s uid=%s name=%s\n" "$pid" "$ppid" "$uid" "$name"
    case "$seen" in
      *" $pid "*) ;;
      *)
        seen="$seen$pid "
        d="/proc/$pid"
        echo "PROCESS_DETAILS_BEGIN pid=$pid"
        grep -E "^(Name|Pid|PPid|Uid):" "$d/status" 2>/dev/null || true
        cat "$d/attr/current" 2>/dev/null || true
        readlink "$d/exe" 2>/dev/null || true
        # Record only argument option names and executable basename. All
        # positional values and option values (which may include keys,
        # credentials, domains or tokens) are deliberately redacted.
        # Capture the actual -pubkey argument for an in-workflow ARM64 probe.
        # The raw value stays in private runner temp storage and is never uploaded/logged.
        if [ "$name" = "libdnstt.so" ] && [ ! -s /data/local/tmp/engineb-native-pubkey.raw ] && [ -r "$d/cmdline" ]; then
          tr "\\000" "\\n" < "$d/cmdline" 2>/dev/null |
            sed -n "/^-pubkey$/ { n; p; q; }" > /data/local/tmp/engineb-native-pubkey.raw
          chmod 600 /data/local/tmp/engineb-native-pubkey.raw 2>/dev/null || true
        fi
        echo "ARGV_BEGIN pid=$pid"
        if [ -r "$d/cmdline" ]; then
          tr "\000" "\n" < "$d/cmdline" 2>/dev/null |
          awk "
            NR == 1 {
              n=\$0
              sub(/^.*\//, \"\", n)
              printf \"ARGV_EXEC=%s\n\", n
              next
            }
            /^-/ {
              option=\$0
              sub(/=.*/, \"\", option)
              printf \"ARGV_OPTION=%s\n\", option
              next
            }
            {
              printf \"ARGV_VALUE=<REDACTED> length=%d\n\", length(\$0)
            }
          " || true
        else
          echo "ARGV_CAPTURE=unavailable"
        fi
        echo "ARGV_END pid=$pid"
        # Environment variable names can reveal which runtime context is
        # active; never capture any environment values.
        echo "ENV_KEYS_BEGIN pid=$pid"
        if [ -r "$d/environ" ]; then
          tr "\000" "\n" < "$d/environ" 2>/dev/null |
            sed "s/=.*//" | sort -u || true
        else
          echo "ENV_KEYS_CAPTURE=unavailable"
        fi
        echo "ENV_KEYS_END pid=$pid"
        echo "MAPS_BEGIN pid=$pid"
        grep -E "libdnstt\\.so|ndk_translation|memfd:exec|linker64|libc\\.so|libdl\\.so|liblog\\.so" "$d/maps" 2>/dev/null | head -n 32 || true
        echo "MAPS_END pid=$pid"
        echo "PROCESS_DETAILS_END pid=$pid"
        ;;
    esac
  done < /data/local/tmp/engineb-native-process-snapshot.txt
  sleep 0.1
  i=$((i + 1))
done
rm -f /data/local/tmp/engineb-native-process-snapshot.txt
' > "$OUT_DIR/native-process-monitor.txt" 2>&1 &
  PROCESS_MONITOR_PID=$!
  sleep 1
  if ! kill -0 "$PROCESS_MONITOR_PID" 2>/dev/null; then
    echo "native_process_monitor=failed_to_start" | tee "$OUT_DIR/native-process-monitor-status.txt"
    PROCESS_MONITOR_PID=""
  else
    echo "native_process_monitor=running" | tee "$OUT_DIR/native-process-monitor-status.txt"
  fi
}
collect_postmortem() {
  [[ "$POSTMORTEM_COLLECTED" == "true" ]] && return 0
  POSTMORTEM_COLLECTED=true
  local raw_dir="$RUNNER_TEMP/engineb-tombstones-raw"
  mkdir -p "$raw_dir"

  adb -s "$SERIAL" wait-for-device >/dev/null 2>&1 || true
  adb -s "$SERIAL" shell dumpsys activity exit-info com.oneftunnel.app \
    > "$OUT_DIR/app-exit-info.raw.txt" 2>&1 || true
  adb -s "$SERIAL" shell ls -la /data/tombstones \
    > "$OUT_DIR/tombstones-list.txt" 2>&1 || true
  adb -s "$SERIAL" shell 'ls -1t /data/tombstones/tombstone_[0-9]* 2>/dev/null | head -n 12' \
    > "$RUNNER_TEMP/engineb-tombstone-paths.txt" 2> "$OUT_DIR/tombstone-list.stderr" || true

  while IFS= read -r remote_path; do
    [[ -n "$remote_path" ]] || continue
    local base_name="$(basename "$remote_path")"
    local local_path="$raw_dir/$base_name"
    if adb -s "$SERIAL" exec-out cat "$remote_path" > "$local_path" 2> "$OUT_DIR/tombstone-pull.stderr"; then
      echo "tombstone_capture=exec_out:$base_name" >> "$OUT_DIR/tombstone-capture-status.txt"
    else
      rm -f "$local_path"
      if adb -s "$SERIAL" shell cat "$remote_path" > "$local_path" 2>> "$OUT_DIR/tombstone-pull.stderr"; then
        echo "tombstone_capture=shell_cat:$base_name" >> "$OUT_DIR/tombstone-capture-status.txt"
      else
        rm -f "$local_path"
        echo "tombstone_capture=failed:$base_name" >> "$OUT_DIR/tombstone-capture-status.txt"
      fi
    fi
  done < "$RUNNER_TEMP/engineb-tombstone-paths.txt"

  adb -s "$SERIAL" shell logcat -b crash -d -v threadtime \
    > "$RUNNER_TEMP/engineb-crash-buffer.raw.txt" 2> "$OUT_DIR/crash-buffer.stderr" || true

  python3 - "$OUT_DIR/app-exit-info.raw.txt" "$RUNNER_TEMP/engineb-crash-buffer.raw.txt" "$raw_dir" "$OUT_DIR" "$OUT_DIR/logcat-redacted.txt" <<'PY'
import os, re, sys
exit_src, crash_src, tomb_dir, out_dir, logcat_src = sys.argv[1:]
patterns = [
    (re.compile(r'(?i)(ssh|slowdns)://[^\s"<>]+'), '[REDACTED_URI]'),
    (re.compile(r'(?i)(-pubkey\s+)\S+'), r'\1[REDACTED]'),
    (re.compile(r'(?i)(slowdnskey|password|passwd|username|user_name|private[_ -]?key|authorization|access[_ -]?token|secret|credential|api[_ -]?key|public[_ -]?key)(["\' ]?\s*[:=]\s*["\' ]?)[^\s,;}\"\']+'), r'\1\2[REDACTED]'),
    (re.compile(r'1FTnl\.[A-Za-z0-9_=.\\-]+'), '[REDACTED_1FTNL_BACKUP]'),
]
def sanitize(value):
    for pattern, replacement in patterns:
        value = pattern.sub(replacement, value)
    return value

for src, dst in (
    (exit_src, os.path.join(out_dir, 'app-exit-info-redacted.txt')),
    (crash_src, os.path.join(out_dir, 'crash-buffer-redacted.txt')),
):
    if os.path.exists(src):
        with open(src, encoding='utf-8', errors='replace') as f:
            data = f.read()
        with open(dst, 'w', encoding='utf-8') as f:
            f.write(sanitize(data))
        os.remove(src)

summaries = []
if os.path.isdir(tomb_dir):
    for name in sorted(os.listdir(tomb_dir)):
        path = os.path.join(tomb_dir, name)
        if not os.path.isfile(path):
            continue
        with open(path, encoding='utf-8', errors='replace') as f:
            lines = f.read().splitlines()
        whole = '\n'.join(lines)
        if not re.search(r'libdnstt\.so|ndk_translation|com\.oneftunnel\.app|memfd:exec', whole, re.I):
            continue
        # Preserve a complete text tombstone for symbol/ABI analysis, but redact profile data.
        # Binary protobuf companions are intentionally excluded; the readable tombstone is enough.
        if not name.endswith('.pb'):
            full = whole
            full_patterns = [
                (re.compile(r'(?i)(ssh|slowdns)://[^\s"<>]+'), '[REDACTED_URI]'),
                (re.compile(r'(?i)(-pubkey\s+)\S+'), r'\1[REDACTED]'),
                (re.compile(r'(?i)([a-z][a-z0-9+.-]*://)[^/@\s:]+:[^/@\s]+@'), r'\1[REDACTED]@'),
                (re.compile(r'(?i)(slowdnskey|password|passwd|username|user_name|private[_ -]?key|authorization|access[_ -]?token|secret|credential|api[_ -]?key|public[_ -]?key)(["\' ]?\s*[:=]\s*["\' ]?)[^\s,;}"\']+'), r'\1\2[REDACTED]'),
                (re.compile(r'1FTnl\.[A-Za-z0-9_=.\\-]+'), '[REDACTED_1FTNL_BACKUP]'),
            ]
            for pattern, replacement in full_patterns:
                full = pattern.sub(replacement, full)
            full_dir = os.path.join(out_dir, 'tombstones')
            os.makedirs(full_dir, exist_ok=True)
            with open(os.path.join(full_dir, name + '.redacted.txt'), 'w', encoding='utf-8') as f:
                f.write(full + '\n')
        selected = [f'===== {name} =====']
        for line in lines:
            if re.match(r'^\s*(?:\*\*\*|Build fingerprint:|Revision:|ABI:|Timestamp:|Process uptime:|pid:|uid:|signal\s|Cause:|Abort message:)', line, re.I):
                selected.append(line)
            elif re.match(r'^\s*Cmdline:', line, re.I):
                selected.append('Cmdline: [omitted]')
        for i, line in enumerate(lines):
            if re.match(r'^\s*backtrace:', line, re.I):
                selected.append(line)
                for frame in lines[i + 1:]:
                    if re.match(r'^\s*#\d+\s+pc\s+', frame):
                        selected.append(frame)
                    else:
                        break
                break
        for line in lines:
            if re.search(r'libdnstt\.so|ndk_translation|memfd:exec|/system/bin/linker64|libc\.so|libdl\.so|liblog\.so', line, re.I) and re.match(r'^\s*[0-9a-f]+-[0-9a-f]+\s', line):
                selected.append('MAP ' + line.strip())
        summaries.extend(sanitize(x) for x in selected)

if not summaries and os.path.exists(logcat_src):
    with open(logcat_src, encoding='utf-8', errors='replace') as f:
        lines = f.read().splitlines()
    for line in lines:
        if re.search(r'libdnstt\.so|Fatal signal|SIGSEGV|SEGV_MAPERR|Cause: null pointer|F DEBUG|Tombstone written|avc:.*ro.debuggable', line, re.I):
            summaries.append(sanitize(line))

if not summaries:
    summaries = ['No matching native tombstone or crash signature was found.']
with open(os.path.join(out_dir, 'tombstone-summary.txt'), 'w', encoding='utf-8') as f:
    f.write('\n'.join(summaries) + '\n')
print('postmortem_tombstones=' + str(sum(1 for x in summaries if x.startswith('===== '))))
print('native_crash_summary_lines=' + str(len(summaries)))
PY
  rm -rf "$raw_dir" "$RUNNER_TEMP/engineb-tombstone-paths.txt"
  echo "postmortem_capture=completed"
}
finalize_diagnostics() {
  python3 - "$LOGCAT_RAW" "$APP_LOG_RAW" "$OUT_DIR" <<'PY'
import os, re, sys
logcat_raw, app_raw, out_dir = sys.argv[1:]
patterns = [
    (re.compile(r"""(?i)(ssh|slowdns)://[^\s"'<>]+"""), r"\1://[REDACTED]"),
    (re.compile(r"""(?i)([a-z][a-z0-9+.-]*://)[^/@\s:]+:[^/@\s]+@"""), r"\1[REDACTED]@"),
    (re.compile(r"""(?i)(slowdnskey|password|passwd|username|user_name|private[_ -]?key|authorization|access[_ -]?token|secret|credential|api[_ -]?key|public[_ -]?key)(["']?\s*[:=]\s*["']?)[^\s,;}"']+"""), r"\1\2[REDACTED]"),
    (re.compile(r"""1FTnl\.[A-Za-z0-9_=.\-]+"""), '[REDACTED_1FTNL_BACKUP]'),
]
def sanitize(text):
    for pattern, replacement in patterns:
        text = pattern.sub(replacement, text)
    return text
anr_raw = os.path.join(out_dir,"android-last-anr.raw.txt")
for src, dst in ((logcat_raw, os.path.join(out_dir,"logcat-redacted.txt")),
                 (app_raw, os.path.join(out_dir,"app-internal-log-redacted.txt")),
                 (anr_raw, os.path.join(out_dir,"android-last-anr-redacted.txt"))):
    if os.path.exists(src):
        with open(src,"r",encoding="utf-8",errors="replace") as f: content=f.read()
        with open(dst,"w",encoding="utf-8") as f: f.write(sanitize(content))
        os.remove(src)
print("logcat_redacted=" + str(os.path.exists(os.path.join(out_dir,"logcat-redacted.txt"))).lower())
print("app_internal_log_redacted=" + str(os.path.exists(os.path.join(out_dir,"app-internal-log-redacted.txt"))).lower())
PY
  if [[ "$SSH_AUTH_FAILURE_AFTER_TRANSPORT" == "true" ]]; then
    echo "app_services_capture=skipped_after_ssh_authentication"
    echo "connectivity_capture=skipped_after_ssh_authentication"
    : > "$RUNNER_TEMP/connectivity.raw"
  else
    adb_bounded 12 shell dumpsys activity services com.oneftunnel.app 2>&1 |
      python3 -c 'import re,sys; s=sys.stdin.read(); s=re.sub(r"(?i)(password|passwd|slowdnskey|authorization|access[_ -]?token)(\s*[:=]\s*)[^\s,;]+",r"\1\2[REDACTED]",s); sys.stdout.write(s)' > "$OUT_DIR/app-services-redacted.txt" || true
    adb_bounded 12 shell dumpsys connectivity > "$RUNNER_TEMP/connectivity.raw" 2>&1 || true
  fi
  python3 - "$RUNNER_TEMP/connectivity.raw" "$OUT_DIR/connectivity-redacted.txt" <<'PY'
import re,sys
s=open(sys.argv[1],encoding="utf-8",errors="replace").read()
s=re.sub(r'(?i)(password|passwd|slowdnskey|authorization|access[_ -]?token)(\s*[:=]\s*)[^\s,;]+',r'\1\2[REDACTED]',s)
open(sys.argv[2],"w",encoding="utf-8").write(s)
PY
  rm -f "$RUNNER_TEMP/connectivity.raw"
  if [[ "$SSH_AUTH_FAILURE_AFTER_TRANSPORT" == "true" ]]; then
    echo "postmortem_capture=skipped_after_ssh_authentication"
  else
    collect_postmortem
  fi
}
collect_import_ui_diagnostics() {
  {
    echo "== focused window =="
    adb_bounded 20 shell dumpsys window windows 2>&1 |
      grep -E 'mCurrentFocus|mFocusedApp|Window #[0-9]+' || true
    echo
    echo "== resumed activity =="
    adb_bounded 20 shell dumpsys activity activities 2>&1 |
      grep -E 'mResumedActivity|topResumedActivity|ResumedActivity' || true
    echo
    echo "== last ANR =="
    adb_bounded 20 shell dumpsys activity lastanr 2>&1 || true
    echo
    echo "== 1FTunnel process =="
    adb_bounded 10 shell pidof com.oneftunnel.app 2>&1 || true
    echo
    echo "== staged native backup metadata only =="
    adb_bounded 10 shell ls -lZ "$ANDROID_CONFIG" 2>&1 || true
    adb_bounded 10 shell sha256sum "$ANDROID_CONFIG" 2>&1 || true
    echo
    echo "== import intent result =="
    cat "$OUT_DIR/native-backup-import-intent.txt" 2>/dev/null || true
    echo
    echo "== recent application/import errors =="
    adb_bounded 30 shell logcat -b all -d -t 5000 -v threadtime 2>&1 |
      grep -Ei 'com\.oneftunnel\.app|FileUri|Permission Denial|SecurityException|AndroidRuntime|ANR|ActivityTaskManager|ActivityManager|1FTunnel|import|backup' |
      tail -n 1200 || true
  } > "$OUT_DIR/native-import-ui-diagnostics.txt" 2>&1
  echo "native_import_ui_diagnostics_captured=true"
}
ANR_RECOVERY_COUNT=0
dismiss_android_anr() {
  ui_snapshot anr-check || return 0
  if ! grep -Eq 'android:id/aerr_(wait|close)' "$OUT_DIR/anr-check.xml"; then
    return 0
  fi

  ANR_RECOVERY_COUNT=$((ANR_RECOVERY_COUNT + 1))
  echo "android_anr_dialog_detected=true"
  echo "android_anr_recovery_attempt=$ANR_RECOVERY_COUNT"
  ANR_TITLE="$(python3 - "$OUT_DIR/anr-check.xml" <<'PY'
import sys, xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
for node in root.iter("node"):
    if node.attrib.get("resource-id") == "android:id/alertTitle":
        print(node.attrib.get("text", "").strip())
        break
PY
)"
  echo "android_anr_dialog_title=${ANR_TITLE:-unknown}"
  adb -s "$SERIAL" shell dumpsys window windows 2>&1 |
    grep -E 'mCurrentFocus|mFocusedApp|Window #[0-9]+' > "$OUT_DIR/anr-window-focus.txt" || true
  adb -s "$SERIAL" shell dumpsys activity lastanr > "$OUT_DIR/android-last-anr.raw.txt" 2>&1 || true

  # The dialog can belong to System UI, the launcher, or 1FTunnel. Never tap
  # "Close app" by a generic resource ID: that can kill a critical Android
  # process and create a restart/ANR loop. Wait preserves the unidentified
  # process and lets it recover; if Wait is unavailable, stop safely.
  if ! grep -Fq 'android:id/aerr_wait' "$OUT_DIR/anr-check.xml"; then
    collect_import_ui_diagnostics
    echo "::error::Android ANR dialog has no safe Wait action; refusing to close an unidentified process."
    return 1
  fi
  if ! ui_tap id 'android:id/aerr_wait' anr-check; then
    collect_import_ui_diagnostics
    echo "::error::Could not select Wait on the Android ANR dialog; refusing to close an unidentified process."
    return 1
  fi
  echo "android_anr_recovery_action=wait"

  # Give the stalled process time to recover, then verify that UiAutomation
  # can again inspect the foreground window. Retry Wait only if the same ANR
  # dialog is still visible; never force-stop or relaunch another package.
  for attempt in $(seq 1 3); do
    sleep 5
    local retry_tag="after-anr-wait-$attempt"
    if ! ui_snapshot "$retry_tag"; then
      echo "android_anr_ui_snapshot_retry=$attempt"
      continue
    fi
    if grep -Eq 'android:id/aerr_(wait|close)' "$OUT_DIR/$retry_tag.xml"; then
      if grep -Fq 'android:id/aerr_wait' "$OUT_DIR/$retry_tag.xml"; then
        ui_tap id 'android:id/aerr_wait' "$retry_tag" || break
        echo "android_anr_recovery_action=wait_retry"
        continue
      fi
      break
    fi
    echo "android_anr_ui_recovered=true"
    return 0
  done

  collect_import_ui_diagnostics
  echo "::error::Android ANR did not recover after bounded Wait attempts; preserving the app and system state."
  return 1
}

# Use only the checked-out repository copy. Never print or upload backup bytes.
if [[ ! -s "$CONFIG_PATH" ]]; then echo "::error::Native backup missing at $CONFIG_REL."; exit 2; fi
if [[ "$(head -c 6 "$CONFIG_PATH")" != "1FTnl." ]]; then echo "::error::Invalid 1FTnl backup header."; exit 3; fi
echo "native_backup_present=true"
echo "native_backup_header_valid=true"
echo "native_backup_size_bytes=$(wc -c < "$CONFIG_PATH" | tr -d ' ')"

SERIAL="$(adb devices | awk '$1 ~ /^emulator-[0-9]+$/ && $2 == "device" {print $1; exit}')"
if [[ -z "$SERIAL" ]]; then echo "::error::No booted Android emulator found."; adb devices -l; exit 4; fi
adb -s "$SERIAL" wait-for-device
BOOTED=""
for attempt in $(seq 1 90); do
  BOOTED="$(adb -s "$SERIAL" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')"
  [[ "$BOOTED" == "1" ]] && break
  sleep 2
done
if [[ "$BOOTED" != "1" ]]; then echo "::error::Android emulator did not finish booting."; exit 5; fi
# Fallback for a slow settings-provider startup; workflow writes this as soon as
# ADB appears so the setting is stored before the first system_server Watchdog.
WATCHDOG_TIMEOUT_MS=300000
WATCHDOG_TIMEOUT_VALUE="$(adb_bounded 15 shell settings get global system_server_watchdog_timeout_ms 2>/dev/null | tr -d '\r' || true)"
if [[ "$WATCHDOG_TIMEOUT_VALUE" != "$WATCHDOG_TIMEOUT_MS" ]]; then
  adb_bounded 15 shell settings put global system_server_watchdog_timeout_ms "$WATCHDOG_TIMEOUT_MS" > "$OUT_DIR/watchdog-timeout-setting-script.txt" 2>&1 || true
  WATCHDOG_TIMEOUT_VALUE="$(adb_bounded 15 shell settings get global system_server_watchdog_timeout_ms 2>/dev/null | tr -d '\r' || true)"
fi
echo "android_watchdog_timeout_ms=$WATCHDOG_TIMEOUT_VALUE"
if [[ "$WATCHDOG_TIMEOUT_VALUE" == "$WATCHDOG_TIMEOUT_MS" ]]; then
  echo "android_watchdog_timeout_setting_verified=true"
else
  echo "::warning::Could not verify the extended system-server Watchdog timeout from the capture script."
fi
adb_bounded 20 shell logcat -b all -d -v brief -s Watchdog:I > "$OUT_DIR/watchdog-timeout-runtime-log.txt" 2>&1 || true
if grep -Fq "Watchdog timeout updated to $WATCHDOG_TIMEOUT_MS millis" "$OUT_DIR/watchdog-timeout-runtime-log.txt"; then
  echo "android_watchdog_timeout_runtime_applied=true"
else
  echo "android_watchdog_timeout_runtime_applied=not_observed"
  echo "::warning::The stored Watchdog timeout was not confirmed in Watchdog's own update log."
fi

# Match Run #90's verified Android default path without forcing the radio service.
# Run #112 had both WIFI and MOBILE[HSPA] connected, with WIFI selected as the
# default. Wait for Android's cellular network to exist naturally while Wi-Fi
# remains available; only then disable Wi-Fi and verify MOBILE becomes default.
MOBILE_PREFLIGHT_RAW="$RUNNER_TEMP/mobile-network-connectivity.raw"
MOBILE_AVAILABLE=false
for attempt in $(seq 1 180); do
  if adb_bounded 15 shell dumpsys connectivity > "$MOBILE_PREFLIGHT_RAW" 2> "$OUT_DIR/mobile-network-connectivity.stderr"; then
    if python3 - "$MOBILE_PREFLIGHT_RAW" "$OUT_DIR/mobile-network-availability.txt" <<'PY' >/dev/null
import re
import sys

raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
mobile_line = next(
    (line for line in raw.splitlines()
     if re.search(r"ni\{MOBILE\[[^]]+\] CONNECTED", line)),
    None,
)
if mobile_line is None:
    raise SystemExit(1)

network_id = re.search(r"NetworkAgentInfo\{network\{(\d+)\}", mobile_line)
mobile_info = re.search(r"ni\{(MOBILE\[[^]]+\] CONNECTED[^}]*)\}", mobile_line)
factory_present = "TelephonyNetworkFactory[0]" in raw
with open(sys.argv[2], "w", encoding="utf-8") as output:
    output.write("mobile_network_available=true\n")
    output.write("mobile_network_state=CONNECTED\n")
    output.write(f"mobile_network_id={network_id.group(1) if network_id else 'unknown'}\n")
    output.write(f"mobile_network_info={mobile_info.group(1) if mobile_info else 'unknown'}\n")
    output.write(f"telephony_network_factory_present={str(factory_present).lower()}\n")
PY
    then
      MOBILE_AVAILABLE=true
      echo "mobile_network_available=true attempt=$attempt"
      break
    fi
  fi
  if (( attempt % 12 == 0 )); then
    echo "mobile_network_wait_attempt=$attempt"
    adb_bounded 8 shell service check phone > "$OUT_DIR/mobile-phone-service-check.txt" 2>&1 || true
    adb_bounded 8 shell pidof com.android.phone > "$OUT_DIR/mobile-phone-process-pid.txt" 2>&1 || true
  fi
  sleep 5
done

if [[ "$MOBILE_AVAILABLE" != "true" ]]; then
  adb_bounded 10 shell service check phone > "$OUT_DIR/mobile-phone-service-check-final.txt" 2>&1 || true
  adb_bounded 10 shell pidof com.android.phone > "$OUT_DIR/mobile-phone-process-pid-final.txt" 2>&1 || true
  python3 - "$MOBILE_PREFLIGHT_RAW" "$OUT_DIR/mobile-network-preflight.txt" <<'PY'
import re
import sys

try:
    raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
except OSError:
    raw = ""
lines = raw.splitlines()
selected = []
for line in lines:
    if (
        "Active default network:" in line
        or "TelephonyNetworkFactory" in line
        or re.search(r"NetworkAgentInfo\{.*ni\{(MOBILE|WIFI)", line)
    ):
        selected.append(line.strip())
with open(sys.argv[2], "w", encoding="utf-8") as output:
    output.write("mobile_network_available=false\n")
    output.write("reason=cellular_network_not_connected_before_deadline\n")
    for line in selected:
        output.write(line + "\n")
PY
  echo "mobile_network_available=false"
  echo "default_network_preflight_failed=cellular_network_not_connected"
  echo "::error::Android did not expose a connected MOBILE network before the preflight deadline."
  exit 18
fi

if ! adb_bounded 12 shell svc wifi disable > "$OUT_DIR/mobile-network-wifi-disable.txt" 2>&1; then
  echo "::error::Could not disable Android Wi-Fi after confirming MOBILE was connected."
  exit 19
fi

MOBILE_DEFAULT_VERIFIED=false
for attempt in $(seq 1 60); do
  if adb_bounded 15 shell dumpsys connectivity > "$MOBILE_PREFLIGHT_RAW" 2> "$OUT_DIR/mobile-network-connectivity.stderr"; then
    if python3 - "$MOBILE_PREFLIGHT_RAW" "$OUT_DIR/mobile-network-preflight.txt" <<'PY' >/dev/null
import re
import sys

raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
active = re.search(r"Active default network:\s*(\d+)", raw)
if not active:
    raise SystemExit(1)

network_id = active.group(1)
mobile_line = None
for line in raw.splitlines():
    if re.search(rf"NetworkAgentInfo\{{network\{{{re.escape(network_id)}\}}", line):
        mobile_line = line
        break

if mobile_line is None or not re.search(r"ni\{MOBILE\[[^]]+\] CONNECTED", mobile_line):
    raise SystemExit(1)
if any(re.search(r"ni\{WIFI CONNECTED", line) for line in raw.splitlines()):
    raise SystemExit(1)

mobile_info = re.search(r"ni\{(MOBILE\[[^]]+\] CONNECTED[^}]*)\}", mobile_line)
with open(sys.argv[2], "w", encoding="utf-8") as output:
    output.write("mobile_default_network_verified=true\n")
    output.write(f"active_default_network={network_id}\n")
    output.write("default_network_transport=MOBILE\n")
    output.write("default_network_state=CONNECTED\n")
    output.write("wifi_connected=false\n")
    if mobile_info:
        output.write("default_network_info=" + mobile_info.group(1) + "\n")
PY
    then
      MOBILE_DEFAULT_VERIFIED=true
      echo "mobile_default_network_verified=true attempt=$attempt"
      break
    fi
  fi
  if (( attempt % 12 == 0 )); then
    echo "mobile_default_network_wait_attempt=$attempt"
  fi
  sleep 3
done

if [[ "$MOBILE_DEFAULT_VERIFIED" != "true" ]]; then
  python3 - "$MOBILE_PREFLIGHT_RAW" "$OUT_DIR/mobile-network-preflight.txt" <<'PY'
import re
import sys

try:
    raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
except OSError:
    raw = ""
selected = [
    line.strip() for line in raw.splitlines()
    if "Active default network:" in line
    or re.search(r"NetworkAgentInfo\{.*ni\{(MOBILE|WIFI)", line)
]
with open(sys.argv[2], "w", encoding="utf-8") as output:
    output.write("mobile_default_network_verified=false\n")
    output.write("reason=MOBILE_not_selected_as_default_after_wifi_disable\n")
    for line in selected:
        output.write(line + "\n")
PY
  echo "mobile_default_network_verified=false"
  echo "default_network_preflight_failed=mobile_not_default_after_wifi_disable"
  echo "::error::Android did not select MOBILE as the default network after Wi-Fi was disabled."
  exit 20
fi
echo "mobile_default_network_verified=true"

{
  echo "serial=$SERIAL"
  echo "android_release=$(adb -s "$SERIAL" shell getprop ro.build.version.release | tr -d '\r')"
  echo "sdk=$(adb -s "$SERIAL" shell getprop ro.build.version.sdk | tr -d '\r')"
  echo "abi_list=$(adb -s "$SERIAL" shell getprop ro.product.cpu.abilist | tr -d '\r')"
  echo "device=$(adb -s "$SERIAL" shell getprop ro.product.device | tr -d '\r')"
} | tee "$OUT_DIR/emulator-info.txt"

# Run #90 proved that this workflow's direct arm64-v8a system image can boot
# and run the official app. Accept that native guest without requiring an
# x86_64 compatibility layer. Keep the older x86_64 + ARM64 native-bridge path
# as an explicit alternative, but do not apply its requirements to ARM64 guests.
GUEST_PRIMARY_ABI="$(adb -s "$SERIAL" shell getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r' || true)"
GUEST_ABIS="$(adb -s "$SERIAL" shell getprop ro.product.cpu.abilist 2>/dev/null | tr -d '\r' || true)"
GUEST_NATIVE_BRIDGE="$(adb -s "$SERIAL" shell getprop ro.dalvik.vm.native.bridge 2>/dev/null | tr -d '\r' || true)"
GUEST_ARM64_ISA="$(adb -s "$SERIAL" shell getprop ro.dalvik.vm.isa.arm64 2>/dev/null | tr -d '\r' || true)"
GUEST_NATIVE_BRIDGE_EXEC="$(adb -s "$SERIAL" shell getprop ro.enable.native.bridge.exec 2>/dev/null | tr -d '\r' || true)"
GUEST_BRIDGE_LIBRARY="$(adb -s "$SERIAL" shell '
for candidate in \
  /system/lib64/libndk_translation.so \
  /system/lib/libndk_translation.so \
  /vendor/lib64/libndk_translation.so \
  /vendor/lib/libndk_translation.so; do
  if [ -r "$candidate" ]; then
    printf "%s\\n" "$candidate"
    exit 0
  fi
done
exit 1
' 2>/dev/null | tr -d '\r' || true)"
{
  echo "guest_primary_abi=$GUEST_PRIMARY_ABI"
  echo "guest_abi_list=$GUEST_ABIS"
  echo "guest_native_bridge=$GUEST_NATIVE_BRIDGE"
  echo "guest_arm64_isa=$GUEST_ARM64_ISA"
  echo "guest_native_bridge_exec=$GUEST_NATIVE_BRIDGE_EXEC"
  echo "guest_native_bridge_library=$GUEST_BRIDGE_LIBRARY"
  echo "guest_native_bridge_probe=explicit_library_paths"
} | tee "$OUT_DIR/guest-abi-check.txt"

if [[ "$GUEST_PRIMARY_ABI" == "arm64-v8a" && "$GUEST_ABIS" == *arm64-v8a* ]]; then
  echo "guest_execution_mode=direct_arm64"
  echo "direct_arm64_guest_verified=true"
  echo "arm64_native_bridge_required=false"
elif [[ "$GUEST_PRIMARY_ABI" == "x86_64" &&
        "$GUEST_ABIS" == *x86_64* &&
        "$GUEST_ABIS" == *arm64-v8a* &&
        "$GUEST_NATIVE_BRIDGE" == "libndk_translation.so" &&
        "$GUEST_ARM64_ISA" == "x86_64" &&
        "$GUEST_NATIVE_BRIDGE_EXEC" == "1" &&
        -n "$GUEST_BRIDGE_LIBRARY" ]]; then
  echo "guest_execution_mode=x86_64_with_arm64_native_bridge"
  echo "x86_64_hvf_guest_with_arm64_native_bridge_verified=true"
else
  echo "::error::Unsupported Android ABI configuration for the ARM64 Engine B observer."
  echo "Expected either a direct arm64-v8a guest or x86_64 with a verified ARM64 native bridge."
  echo "Observed primary ABI: ${GUEST_PRIMARY_ABI:-unset}; ABI list: ${GUEST_ABIS:-unset}"
  exit 21
fi

adb -s "$SERIAL" shell settings put global window_animation_scale 0 >/dev/null 2>&1 || true
adb -s "$SERIAL" shell settings put global transition_animation_scale 0 >/dev/null 2>&1 || true
adb -s "$SERIAL" shell settings put global animator_duration_scale 0 >/dev/null 2>&1 || true

if [[ "$(uname -s)" == "Darwin" ]]; then
  CAPTURE_INTERFACE="$(route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}')"
  if [[ -z "$CAPTURE_INTERFACE" ]]; then
    echo "::error::Could not resolve the macOS runner's default network interface."
    exit 6
  fi
  echo "packet_capture_backend=macos_host_interface:$CAPTURE_INTERFACE"
else
  CAPTURE_INTERFACE="any"
  echo "packet_capture_backend=linux_any"
fi
sudo tcpdump -ni "$CAPTURE_INTERFACE" -s0 -B 4096 -U -w "$OUT_DIR/engineb-android-qemu-dns.pcap" '(udp port 53 or tcp port 53)' > "$OUT_DIR/tcpdump.log" 2>&1 &
CAPTURE_PID=$!
sleep 2
if ! kill -0 "$CAPTURE_PID" 2>/dev/null; then cat "$OUT_DIR/tcpdump.log"; echo "::error::tcpdump did not start."; exit 6; fi

case "$ENGINEB_APK_URL" in https://*) ;; *) echo "::error::APK URL must use HTTPS."; exit 7 ;; esac
curl --fail --location --retry 2 --connect-timeout 20 --output "$OUT_DIR/Engine-B.apk" "$ENGINEB_APK_URL"
ACTUAL_SHA256="$(sha256sum "$OUT_DIR/Engine-B.apk" | awk '{print $1}')"
EXPECTED_SHA256="518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819"
if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then echo "::error::APK SHA-256 mismatch."; exit 8; fi
echo "official_apk_sha256_verified=true"

# The native app's own sandbox guard accepts the app only from an adopted
# private-storage path (/mnt/expand/...). Use only Android's built-in vold
# virtual disk supplied by AOSP vold. Do not attach an external -sdcard image.
# The virtual disk is already kAdoptable; do NOT set-force-adoptable, because
# that forces every reported disk (including read-only placeholders) adoptable
# and queues an additional StorageManager reset before virtual-disk creation.
#
# sm resolves IStorageManager from the Binder service named "mount". Wait for
# that exact service rather than treating sys.boot_completed as proof that
# StorageManagerService is registered and ready.
MOUNT_SERVICE_READY=false
for attempt in $(seq 1 45); do
  if adb_bounded 10 shell service check mount 2>&1 | tr -d '\r' > "$OUT_DIR/adoptable-storage-mount-service.txt" &&
    grep -Eqi '^Service mount:[[:space:]]+found$' "$OUT_DIR/adoptable-storage-mount-service.txt"; then
    MOUNT_SERVICE_READY=true
    break
  fi
  if (( attempt % 5 == 0 )); then
    echo "adoptable_storage_mount_service_wait_attempt=$attempt"
    cat "$OUT_DIR/adoptable-storage-mount-service.txt" 2>/dev/null || true
  fi
  sleep 2
done
if [[ "$MOUNT_SERVICE_READY" != "true" ]]; then
  {
    echo "== Binder mount service check =="
    adb_bounded 10 shell service check mount 2>&1 || true
    echo
    echo "== registered mount/storage services =="
    adb_bounded 15 shell service list 2>&1 | grep -Ei '(^|[[:space:]])(mount|vold|storage)' || true
    adb_bounded 15 shell dumpsys -l 2>&1 | grep -Ei 'mount|vold|storage' || true
    echo
    echo "== storage/system service processes =="
    adb_bounded 12 shell ps -A 2>&1 | grep -E 'system_server|vold' || true
    echo "init_svc_vold=$(adb_bounded 10 shell getprop init.svc.vold 2>&1 | tr -d '\r' || true)"
    echo "sys_boot_completed=$(adb_bounded 10 shell getprop sys.boot_completed 2>&1 | tr -d '\r' || true)"
    echo
    echo "== StorageManager and vold logcat =="
    adb_bounded 25 shell logcat -b all -d -v threadtime 2>&1 |
      grep -Ei 'StorageManagerService|SystemServer|mount service|vold|FATAL EXCEPTION|Fatal signal|system_server' |
      tail -n 600 || true
  } > "$OUT_DIR/adoptable-storage-mount-service-diagnostics.txt" 2>&1
  echo "adoptable_storage_mount_service_ready=false"
  echo "adoptable_storage_mount_service_diagnostics=$OUT_DIR/adoptable-storage-mount-service-diagnostics.txt"
  echo "::error::Android Binder service 'mount' is not registered; cannot call sm set-virtual-disk."
  exit 17
fi
echo "adoptable_storage_mount_service_ready=true"



# Set virtual disk once. The framework queues its vold reset asynchronously;
# do not issue set-virtual-disk false or another storage debug-flag reset.
# A timed-out ADB client is not proof the framework operation did not run:
# require both the property and the actual loop-backed disk identity below.
if adb_bounded 180 shell sm set-virtual-disk true > "$OUT_DIR/adoptable-storage-virtual-disk.txt" 2>&1; then
  VIRTUAL_DISK_COMMAND_RESULT="completed"
else
  VIRTUAL_DISK_COMMAND_RESULT="timed_out_or_failed"
fi
echo "adoptable_storage_virtual_disk_command=$VIRTUAL_DISK_COMMAND_RESULT"
cat "$OUT_DIR/adoptable-storage-virtual-disk.txt" 2>/dev/null || true
VIRTUAL_DISK_PROPERTY="$(adb_bounded 20 shell getprop persist.sys.virtual_disk 2>&1 | tr -d '\r' || true)"
echo "adoptable_storage_virtual_disk_property=$VIRTUAL_DISK_PROPERTY"
if [[ "$VIRTUAL_DISK_PROPERTY" != "true" ]]; then
  {
    echo "== virtual disk command =="
    cat "$OUT_DIR/adoptable-storage-virtual-disk.txt" 2>/dev/null || true
    echo
    echo "== mount service after set-virtual-disk =="
    adb_bounded 10 shell service check mount 2>&1 || true
    adb_bounded 15 shell service list 2>&1 | grep -Ei 'mount|vold|storage' || true
    echo
    echo "== storage properties =="
    adb_bounded 10 shell getprop persist.sys.virtual_disk 2>&1 || true
    adb_bounded 10 shell getprop init.svc.vold 2>&1 || true
    echo
    echo "== relevant logcat =="
    adb_bounded 25 shell logcat -b all -d -v threadtime 2>&1 |
      grep -Ei 'StorageManagerService|SystemServer|mount service|vold|FATAL EXCEPTION|Fatal signal|system_server' |
      tail -n 600 || true
  } > "$OUT_DIR/adoptable-storage-virtual-disk-diagnostics.txt" 2>&1
  echo "adoptable_storage_virtual_disk_diagnostics=$OUT_DIR/adoptable-storage-virtual-disk-diagnostics.txt"
  echo "::error::Android did not enable persist.sys.virtual_disk; the mount service or StorageManager operation failed."
  exit 17
fi

# The remaining storage checks inspect /sys/block/dm-* and may need to read
# SELinux labels that the emulator may deny to the regular adb shell UID (2000).
# This userdebug emulator already requires adb root later to stage the backup
# inside the app sandbox, so enable it once before touching adoptable storage.
if ! adb_bounded 30 root > "$OUT_DIR/adb-root-adoptable.txt" 2>&1; then
  cat "$OUT_DIR/adb-root-adoptable.txt" >&2 || true
  echo "::error::Android emulator does not allow adb root for adopted-storage verification."
  exit 17
fi
cat "$OUT_DIR/adb-root-adoptable.txt"
if ! adb_bounded 60 wait-for-device > "$OUT_DIR/adb-root-adoptable-wait.txt" 2>&1; then
  cat "$OUT_DIR/adb-root-adoptable-wait.txt" >&2 || true
  echo "::error::ADB did not reconnect after restarting adbd as root."
  exit 17
fi
ROOT_UID=""
ADB_ROOT_READY=false
for attempt in $(seq 1 30); do
  ROOT_UID="$(adb_bounded 10 shell id -u 2>/dev/null | tr -d '\r' || true)"
  if [[ "$ROOT_UID" == "0" ]]; then
    ADB_ROOT_READY=true
    break
  fi
  sleep 1
done
if [[ "$ADB_ROOT_READY" != "true" ]]; then
  echo "adb_root_uid=$ROOT_UID"
  echo "::error::adbd restarted but adb shell did not become uid 0 before storage verification."
  exit 17
fi
ROOT_SELINUX_CONTEXT="$(adb_bounded 10 shell id -Z 2>/dev/null | tr -d '\r' || true)"
ROOT_SELINUX_MODE="$(adb_bounded 10 shell getenforce 2>/dev/null | tr -d '\r' || true)"
echo "adb_root_selinux_context=$ROOT_SELINUX_CONTEXT"
echo "android_selinux_mode=$ROOT_SELINUX_MODE"
if [[ "$ROOT_SELINUX_CONTEXT" != *"u:r:su:s0"* ]]; then
  echo "::error::adb root did not enter the expected userdebug su SELinux domain; refusing sysfs inspection."
  exit 17
fi
echo "android_adb_root_ready=true"

# Validate the AOSP emulator virtual disk through Android's storage framework.
# vold creates this disk with Loop::create(), then publishes it as a synthetic
# DiskInfo with sysPath=/sys/virtual, label=Virtual, ADOPTABLE|SD and size 512 MiB.
# Emulator SELinux policy may deny unprivileged adb shell access to sysfs_loop and
# /data/misc/vold, so reading loop/backing_file or the image path from shell is
# not a valid health check. StorageManager's DiskInfo plus sm's adoptable list
# are the supported, observable identity for this emulator-only virtual disk.
find_adoptable_disk() {
  local attempt="$1" candidate candidate_major candidate_minor
  if ! adb_bounded 20 shell sm has-adoptable > "$OUT_DIR/adoptable-storage-has-adoptable.txt" 2>&1; then
    return 1
  fi
  tr -d '\r' < "$OUT_DIR/adoptable-storage-has-adoptable.txt" |
    grep -Fxq "true" || return 1

  if ! adb_bounded 20 shell sm list-disks adoptable > "$OUT_DIR/adoptable-storage-disks-adoptable.txt" 2>&1; then
    return 1
  fi
  if ! adb_bounded 25 shell dumpsys mount 2>&1 | tr -d '\r' > "$OUT_DIR/adoptable-storage-framework-disk-info.txt"; then
    return 1
  fi

  while IFS= read -r candidate; do
    candidate="$(printf '%s' "$candidate" | tr -d '\r')"
    [[ "$candidate" =~ ^disk:([0-9]+),([0-9]+)$ ]] || continue
    candidate_major="${BASH_REMATCH[1]}"
    candidate_minor="${BASH_REMATCH[2]}"
    # AOSP Loop::create() exposes the virtual disk through the loop block major.
    [[ "$candidate_major" == "7" ]] || continue

    if awk -v disk="$candidate" '
      index($0, "DiskInfo{" disk "}:") { in_disk=1; found=1; next }
      in_disk && /^[[:space:]]*DiskInfo\{/ { in_disk=0 }
      in_disk && /^[[:space:]]*Volumes:/ { in_disk=0 }
      in_disk && /flags=ADOPTABLE[|]SD/ &&
        /size=536870912/ && /label=Virtual/ { metadata=1 }
      in_disk && /sysPath=\/sys\/virtual([[:space:]]|$)/ { virtual_path=1 }
      END { exit !(found && metadata && virtual_path) }
    ' "$OUT_DIR/adoptable-storage-framework-disk-info.txt"; then
      ADOPT_DISK="$candidate"
      ADOPT_MAJOR="$candidate_major"
      ADOPT_MINOR="$candidate_minor"
      ADOPT_SYSFS_DEVICE="/sys/virtual"
      echo "adoptable_storage_disk_detected_at_attempt=$attempt"
      return 0
    fi
  done < "$OUT_DIR/adoptable-storage-disks-adoptable.txt"
  return 1
}

ADOPT_DISK=""
DISK_QUERY_FAILURES=0
for attempt in $(seq 1 90); do
  if find_adoptable_disk "$attempt"; then
    break
  fi
  if [[ -s "$OUT_DIR/adoptable-storage-disks-adoptable.txt" ]] &&
    grep -Eqi 'timeout|timed out|adb_command_timeout|offline|closed' "$OUT_DIR/adoptable-storage-disks-adoptable.txt"; then
    DISK_QUERY_FAILURES=$((DISK_QUERY_FAILURES + 1))
  else
    DISK_QUERY_FAILURES=0
  fi
  if (( DISK_QUERY_FAILURES >= 8 )); then
    echo "adoptable_storage_disk_query_consecutive_failures=$DISK_QUERY_FAILURES"
    break
  fi
  sleep 1
done

collect_adoptable_disk_diagnostics() {
  {
    echo "== adoptable control commands =="
    for diagnostic_file in adoptable-storage-mount-service.txt adoptable-storage-virtual-disk.txt adoptable-storage-has-adoptable.txt; do
      echo "--- $diagnostic_file ---"
      cat "$OUT_DIR/$diagnostic_file" 2>/dev/null || true
    done
    echo
    echo "== storage properties =="
    for property in persist.sys.virtual_disk persist.sys.adoptable vold.has_adoptable ro.boot.qemu ro.kernel.qemu ro.hardware ro.product.cpu.abi; do
      printf "%s=" "$property"
      adb_bounded 12 shell getprop "$property" 2>&1 | tr -d '\r' || true
    done
    echo
    echo "== adoptable disk and volume lists =="
    adb_bounded 12 shell sm has-adoptable 2>&1 || true
    adb_bounded 12 shell sm list-disks 2>&1 || true
    adb_bounded 12 shell sm list-disks adoptable 2>&1 || true
    adb_bounded 12 shell sm list-volumes all 2>&1 || true
    echo
    echo "== StorageManager disk identity =="
    adb_bounded 25 shell dumpsys mount 2>&1 || true
    echo
    echo "== relevant storage and vold logcat =="
    adb_bounded 25 shell logcat -b all -d -v threadtime 2>&1 |
      grep -Ei 'PrivateVolume|DM_DEV_REMOVE|Cannot remove dm device|failed to (create|format|read metadata|setup metadata|mount)|VolumeManager|StorageManagerService|PackageManager|installd|vold|device mapper|device or resource busy|adopt' |
      tail -n 1000 || true
    echo
    echo "== kernel and SELinux messages are captured in emulator-startup.log =="
  } > "$OUT_DIR/adoptable-storage-diagnostics.txt" 2>&1
}

if [[ -z "$ADOPT_DISK" ]]; then
  collect_adoptable_disk_diagnostics
  echo "adoptable_storage_result=no_adoptable_disk"
  echo "adoptable_storage_diagnostics=$OUT_DIR/adoptable-storage-diagnostics.txt"
  echo "::error::The AOSP vold virtual disk did not appear as an adoptable disk; see adoptable-storage-diagnostics.txt."
  exit 17
fi
echo "adoptable_storage_disk_detected=true"
echo "$ADOPT_DISK" > "$OUT_DIR/adoptable-storage-disk-id.txt"
echo "adoptable_storage_disk_major=$ADOPT_MAJOR"
echo "adoptable_storage_disk_minor=$ADOPT_MINOR"
echo "adoptable_storage_disk_framework_path=$ADOPT_SYSFS_DEVICE"
echo "adoptable_storage_disk_size_bytes=536870912"
echo "adoptable_storage_disk_backend=aosp_vold_virtual_disk_framework_verified"

# Wait for ExternalStorageService/FUSE to settle before creating a private
# adopted volume. One observation of emulated;0=mounted is not enough under TCG.
wait_for_emulated_stable() {
  local tag="$1" max_attempts="$2" attempt stable_streak=0
  local mount_service_check=""
  local volumes_file="$OUT_DIR/$tag-volumes.txt"
  local clean_file="$OUT_DIR/$tag-volumes.clean.txt"

  for attempt in $(seq 1 "$max_attempts"); do
    mount_service_check="$(adb_bounded 15 shell service check mount 2>&1 | tr -d '\r' || true)"
    if grep -Eqi '^Service mount:[[:space:]]+found$' <<< "$mount_service_check" &&
       adb_bounded 20 shell sm list-volumes all > "$volumes_file" 2>&1; then
      tr -d '\r' < "$volumes_file" > "$clean_file"
      if grep -Eqi '^emulated;0[[:space:]]+mounted([[:space:]]|$)' "$clean_file"; then
        stable_streak=$((stable_streak + 1))
      else
        stable_streak=0
      fi
    else
      stable_streak=0
    fi

    if (( stable_streak >= 3 )); then
      echo "adoptable_storage_emulated_stable=true tag=$tag checks=$stable_streak"
      return 0
    fi

    if (( attempt % 15 == 0 )); then
      echo "adoptable_storage_emulated_stability_wait=$tag attempt=$attempt streak=$stable_streak"
      echo "adoptable_storage_mount_service=$mount_service_check"
      cat "$clean_file" 2>/dev/null || true
    fi
    sleep 2
  done

  echo "adoptable_storage_emulated_stable=false tag=$tag streak=$stable_streak"
  echo "adoptable_storage_mount_service=$mount_service_check"
  cat "$clean_file" 2>/dev/null || true
  return 1
}

# Require three consecutive mounted observations, then leave an additional
# quiet period for MediaProvider / ExternalStorageService to finish settling.
if ! wait_for_emulated_stable "adoptable-storage-prepartition" 90; then
  echo "adoptable_storage_prepartition_volumes_ready=false"
  collect_adoptable_disk_diagnostics
  echo "::error::Android mount service or emulated storage was not stably mounted before private partitioning."
  exit 17
fi
echo "adoptable_storage_prepartition_volumes_ready=true"
echo "adoptable_storage_prepartition_stable_streak=3"
sleep 10
# Android may perform one delayed vold/FUSE reset after boot; allow
# the service to recover and produce three consecutive mounted observations.
if ! wait_for_emulated_stable "adoptable-storage-prepartition-after-settle" 45; then
  echo "adoptable_storage_prepartition_quiet_period_verified=false"
  collect_adoptable_disk_diagnostics
  echo "::error::emulated;0 did not remain mounted after the pre-partition quiet period."
  exit 17
fi
echo "adoptable_storage_prepartition_quiet_period_verified=true"

# system_server can restart while TCG is overloaded. Retry only Binder/service
# failures, and check for an already-created private volume before partitioning
# again so a lost Binder reply cannot cause a destructive second partition.
PARTITION_OK=false
for partition_attempt in $(seq 1 3); do
  PRIVATE_VOLUMES_OUTPUT=""
  if adb_bounded 20 shell sm list-volumes private > "$OUT_DIR/adoptable-storage-private-volumes-before-partition.txt" 2>&1; then
    PRIVATE_VOLUMES_OUTPUT="$(tr -d '\r' < "$OUT_DIR/adoptable-storage-private-volumes-before-partition.txt")"
  fi
  if grep -Eq "^private:$ADOPT_MAJOR," <<< "$PRIVATE_VOLUMES_OUTPUT"; then
    echo "adoptable_storage_partition_already_created=true"
    PARTITION_OK=true
    break
  fi

  MOUNT_SERVICE_CHECK="$(adb_bounded 15 shell service check mount 2>&1 | tr -d '\r' || true)"
  if grep -Eqi '^Service mount:[[:space:]]+found$' <<< "$MOUNT_SERVICE_CHECK" &&
     adb_bounded 300 shell sm partition "$ADOPT_DISK" private > "$OUT_DIR/adoptable-storage-partition.txt" 2>&1 &&
     ! grep -Eqi '^(Error:|Exception|java\.lang\.)' "$OUT_DIR/adoptable-storage-partition.txt"; then
    PARTITION_OK=true
    echo "adoptable_storage_partition_attempt=$partition_attempt success"
    break
  fi

  echo "adoptable_storage_partition_attempt=$partition_attempt failed"
  cat "$OUT_DIR/adoptable-storage-partition.txt" >&2 2>/dev/null || true

  if adb_bounded 20 shell sm list-volumes private > "$OUT_DIR/adoptable-storage-private-volumes-after-partition-error.txt" 2>&1; then
    PRIVATE_VOLUMES_OUTPUT="$(tr -d '\r' < "$OUT_DIR/adoptable-storage-private-volumes-after-partition-error.txt")"
    if grep -Eq "^private:$ADOPT_MAJOR," <<< "$PRIVATE_VOLUMES_OUTPUT"; then
      echo "adoptable_storage_partition_created_despite_reply_error=true"
      PARTITION_OK=true
      break
    fi
  fi

  if ! grep -Eqi 'Failed to find running mount service|DeadObjectException|service died|RemoteException|Binder transaction failed|adb_command_timeout' "$OUT_DIR/adoptable-storage-partition.txt" &&
     grep -Eqi '^Service mount:[[:space:]]+found$' <<< "$MOUNT_SERVICE_CHECK"; then
    break
  fi

  MOUNT_SERVICE_RECOVERED=false
  for wait_attempt in $(seq 1 90); do
    BOOT_PROP="$(adb_bounded 10 shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)"
    MOUNT_SERVICE_CHECK="$(adb_bounded 15 shell service check mount 2>&1 | tr -d '\r' || true)"
    if [[ "$BOOT_PROP" == "1" ]] &&
       grep -Eqi '^Service mount:[[:space:]]+found$' <<< "$MOUNT_SERVICE_CHECK" &&
       find_adoptable_disk "$wait_attempt" &&
       adb_bounded 20 shell sm list-volumes all > "$OUT_DIR/adoptable-storage-recovery-volumes.txt" 2>&1; then
      tr -d '\r' < "$OUT_DIR/adoptable-storage-recovery-volumes.txt" > "$OUT_DIR/adoptable-storage-recovery-volumes.clean.txt"
      if ! grep -Eqi '(^|[[:space:]])(checking|ejecting|unmountable)([[:space:]]|$)' "$OUT_DIR/adoptable-storage-recovery-volumes.clean.txt" &&
         grep -Eqi '^emulated;0[[:space:]]+mounted([[:space:]]|$)' "$OUT_DIR/adoptable-storage-recovery-volumes.clean.txt"; then
        MOUNT_SERVICE_RECOVERED=true
        echo "adoptable_storage_mount_service_recovered_after_partition_error=true"
        echo "adoptable_storage_emulated_volume_ready_after_recovery=true"
        break
      fi
    fi
    sleep 2
  done
  if [[ "$MOUNT_SERVICE_RECOVERED" != "true" ]]; then
    echo "adoptable_storage_mount_service_recovered_after_partition_error=false"
    break
  fi
done

if [[ "$PARTITION_OK" != "true" ]]; then
  cat "$OUT_DIR/adoptable-storage-partition.txt" >&2 2>/dev/null || true
  collect_adoptable_disk_diagnostics
  echo "::error::Could not partition the emulator's virtual storage as private adoptable storage after bounded Binder recovery attempts."
  exit 17
fi

ADOPT_UUID=""
ADOPT_VOLUME_ID=""
ADOPT_VOLUME_STATE=""
MOUNTED_STREAK=0
LAST_MOUNTED_VOLUME=""
LAST_MOUNTED_UUID=""
VOLUME_READY=false
VOLUME_QUERY_FAILURES=0
UNMOUNTABLE_STREAK=0
REPARTITION_TRIED=false

collect_unmountable_diagnostics() {
  local stage="$1"
  local diagnostics_file="$OUT_DIR/adoptable-storage-unmountable-$stage-diagnostics.txt"
  local logcat_file="$OUT_DIR/adoptable-storage-unmountable-$stage-logcat.txt"
  {
    echo "stage=$stage"
    echo "== private volume state =="
    adb_bounded 20 shell sm list-volumes private 2>&1 || true
    echo
    echo "== all volume state =="
    adb_bounded 20 shell sm list-volumes all 2>&1 || true
    echo
    echo "== StorageManager / vold dump =="
    adb_bounded 25 shell dumpsys mount 2>&1 || true
    adb_bounded 20 shell dumpsys vold 2>&1 || true
    echo
    echo "== relevant vold and filesystem logcat =="
    adb_bounded 40 shell logcat -b all -d -t 8000 -v threadtime 2>&1 |
      grep -Ei 'PrivateVolume|Disk::createPrivateVolume|createPrivateVolume|StorageManagerService|vold|f2fs|dm-6|expand|unmountable|failed to|Permission denied|avc:|fscrypt|restorecon|PrepareDir|device-mapper' |
      tail -n 250 | tee "$logcat_file" || true
    echo
    echo "== kernel device-mapper messages =="
    adb_bounded 25 shell dmesg 2>&1 |
      grep -Ei 'device-mapper|dm-6|loop50|F2FS-fs|I/O error|busy' | tail -n 150 || true
  } > "$diagnostics_file" 2>&1
  echo "adoptable_storage_unmountable_diagnostics=$diagnostics_file"
  echo "adoptable_storage_unmountable_logcat=$logcat_file"
  cat "$diagnostics_file"
}

# Android's Disk::createPrivateVolume() formats a new private volume as part
# of sm partition. Do not reformat it. A single forget/repartition recovery is
# allowed only after repeated unmountable states; preserve the vold log first.
for attempt in $(seq 1 180); do
  if ! adb_bounded 30 shell sm list-volumes private > "$OUT_DIR/adoptable-storage-volumes.txt" 2>&1; then
    echo "adoptable_storage_volume_query=failed attempt=$attempt"
    VOLUME_QUERY_FAILURES=$((VOLUME_QUERY_FAILURES + 1))
    UNMOUNTABLE_STREAK=0
    MOUNTED_STREAK=0
    LAST_MOUNTED_VOLUME=""
    LAST_MOUNTED_UUID=""
    if (( VOLUME_QUERY_FAILURES >= 8 )); then
      echo "adoptable_storage_volume_query_consecutive_failures=$VOLUME_QUERY_FAILURES"
      break
    fi
  else
    VOLUME_QUERY_FAILURES=0
    VOLUME_LIST="$(tr -d '\r' < "$OUT_DIR/adoptable-storage-volumes.txt")"
    MOUNTED_INFO="$(printf '%s\n' "$VOLUME_LIST" |
      awk -v major="$ADOPT_MAJOR" '$1 ~ ("^private:" major ",") && $2 == "mounted" && $3 != "" && $3 != "null" { print $1, $3; exit }')"
    if [[ -n "$MOUNTED_INFO" ]]; then
      UNMOUNTABLE_STREAK=0
      read -r CURRENT_VOLUME_ID CURRENT_UUID <<< "$MOUNTED_INFO"
      if [[ "$CURRENT_VOLUME_ID" == "$LAST_MOUNTED_VOLUME" &&
            "$CURRENT_UUID" == "$LAST_MOUNTED_UUID" ]]; then
        MOUNTED_STREAK=$((MOUNTED_STREAK + 1))
      else
        LAST_MOUNTED_VOLUME="$CURRENT_VOLUME_ID"
        LAST_MOUNTED_UUID="$CURRENT_UUID"
        MOUNTED_STREAK=1
      fi
      ADOPT_VOLUME_ID="$CURRENT_VOLUME_ID"
      ADOPT_UUID="$CURRENT_UUID"
      if (( MOUNTED_STREAK >= 3 )); then
        VOLUME_READY=true
        break
      fi
    else
      MOUNTED_STREAK=0
      LAST_MOUNTED_VOLUME=""
      LAST_MOUNTED_UUID=""
      UNMOUNTED_INFO="$(printf '%s\n' "$VOLUME_LIST" |
        awk '$1 ~ /^private:/ { print $1, $2; exit }')"
      ADOPT_VOLUME_ID=""
      ADOPT_VOLUME_STATE=""
      if [[ -n "$UNMOUNTED_INFO" ]]; then
        read -r ADOPT_VOLUME_ID ADOPT_VOLUME_STATE <<< "$UNMOUNTED_INFO"
      fi
      if [[ "$ADOPT_VOLUME_STATE" == "unmountable" ]]; then
        UNMOUNTABLE_STREAK=$((UNMOUNTABLE_STREAK + 1))
        if (( UNMOUNTABLE_STREAK == 1 )); then
          echo "adoptable_storage_private_volume_unmountable=true volume=$ADOPT_VOLUME_ID"
        fi
        # sm mount cannot reconstruct a PrivateVolume whose vold device-mapper
        # path was lost during reset. At most once, forget the stale partition
        # record and repartition only after emulated;0/FUSE has become stable.
        if [[ "$REPARTITION_TRIED" != "true" ]] && (( UNMOUNTABLE_STREAK >= 8 )); then
          echo "adoptable_storage_private_unmountable_streak=$UNMOUNTABLE_STREAK"
          collect_unmountable_diagnostics "before-forget-repartition"

          if ! wait_for_emulated_stable "adoptable-storage-before-repartition" 90; then
            echo "adoptable_storage_repartition_skipped=emulated_volume_not_stable"
            collect_unmountable_diagnostics "emulated-not-stable-before-repartition"
            break
          fi

          # Mark this before invoking forget: it schedules H_RESET asynchronously
          # in StorageManagerService, so a failed attempt must never loop again.
          REPARTITION_TRIED=true
          echo "adoptable_storage_private_unmountable_recovery=forget_all_and_repartition volume=$ADOPT_VOLUME_ID"

          if ! adb_bounded 45 shell sm forget all > "$OUT_DIR/adoptable-storage-forget-all.txt" 2>&1; then
            echo "adoptable_storage_forget_all=failed"
            cat "$OUT_DIR/adoptable-storage-forget-all.txt" >&2 2>/dev/null || true
            collect_unmountable_diagnostics "forget-all-failed"
            break
          fi
          echo "adoptable_storage_forget_all=command_accepted"
          cat "$OUT_DIR/adoptable-storage-forget-all.txt" 2>/dev/null || true
          sleep 5

          # forgetAllVolumes() queues a vold reset. Wait for the emulated/FUSE
          # path to finish remounting before asking vold to create the volume again.
          if ! wait_for_emulated_stable "adoptable-storage-after-forget-all" 90; then
            echo "adoptable_storage_repartition_skipped=forget_reset_did_not_stabilize"
            collect_unmountable_diagnostics "forget-reset-not-stable"
            break
          fi
          echo "adoptable_storage_forget_reset_emulated_stable=true"

          if ! adb_bounded 300 shell sm partition "$ADOPT_DISK" private \
              > "$OUT_DIR/adoptable-storage-repartition.txt" 2>&1; then
            echo "adoptable_storage_repartition=command_failed"
            cat "$OUT_DIR/adoptable-storage-repartition.txt" >&2 2>/dev/null || true
            collect_unmountable_diagnostics "repartition-command-failed"
            break
          fi
          if grep -Eiq '^(Error:|Exception|java\.lang\.)' "$OUT_DIR/adoptable-storage-repartition.txt"; then
            echo "adoptable_storage_repartition=reported_failure"
            cat "$OUT_DIR/adoptable-storage-repartition.txt" >&2 2>/dev/null || true
            collect_unmountable_diagnostics "repartition-reported-failure"
            break
          fi

          echo "adoptable_storage_repartition=command_accepted"
          cat "$OUT_DIR/adoptable-storage-repartition.txt" 2>/dev/null || true
          UNMOUNTABLE_STREAK=0
          MOUNTED_STREAK=0
          LAST_MOUNTED_VOLUME=""
          LAST_MOUNTED_UUID=""
          sleep 5
          continue
        fi

        if [[ "$REPARTITION_TRIED" == "true" ]] && (( UNMOUNTABLE_STREAK >= 15 )); then
          echo "adoptable_storage_unmountable_streak=$UNMOUNTABLE_STREAK"
          collect_unmountable_diagnostics "stuck-after-forget-repartition"
          break
        fi
        if [[ "$REPARTITION_TRIED" != "true" ]] && (( UNMOUNTABLE_STREAK >= 15 )); then
          echo "adoptable_storage_unmountable_streak=$UNMOUNTABLE_STREAK"
          collect_unmountable_diagnostics "stuck-before-repartition"
          break
        fi
      else
        UNMOUNTABLE_STREAK=0
      fi
    fi
  fi

  if (( attempt % 15 == 0 )); then
    echo "adoptable_storage_volume_wait_attempt=$attempt"
    cat "$OUT_DIR/adoptable-storage-volumes.txt" 2>/dev/null || true
    echo "adoptable_storage_last_private_state=${ADOPT_VOLUME_STATE:-unknown}"
    echo "adoptable_storage_mounted_streak=$MOUNTED_STREAK"
  fi
  sleep 2
done

if [[ "$VOLUME_READY" == "true" ]]; then
  # CTS also waits until PackageManager includes the adopted volume in its
  # volume registry before attempting a force-UUID PackageInstaller session.
  PACKAGE_VOLUME_READY=false
  for attempt in $(seq 1 60); do
    if adb_bounded 15 shell dumpsys package volumes > "$OUT_DIR/package-volumes.txt" 2>&1 &&
      grep -Fq "$ADOPT_VOLUME_ID" "$OUT_DIR/package-volumes.txt"; then
      PACKAGE_VOLUME_READY=true
      break
    fi
    sleep 1
  done
  if [[ "$PACKAGE_VOLUME_READY" != "true" ]]; then
    echo "adoptable_storage_package_volume_ready=false"
    VOLUME_READY=false
  else
    echo "adoptable_storage_package_volume_ready=true"
  fi
fi

if [[ "$VOLUME_READY" != "true" ]]; then
  {
    echo "storage_has_adoptable=$(adb_bounded 15 shell sm has-adoptable 2>&1 | tr -d '\r')"
    echo "storage_virtual_disk_property=$(adb_bounded 15 shell getprop persist.sys.virtual_disk | tr -d '\r')"
    echo "storage_adoptable_property=$(adb_bounded 15 shell getprop persist.sys.adoptable | tr -d '\r')"
    echo "storage_disk_list:"
    adb_bounded 15 shell sm list-disks adoptable 2>&1 || true
    echo "storage_private_volume_list:"
    adb_bounded 15 shell sm list-volumes private 2>&1 || true
    echo "storage_all_volume_list:"
    adb_bounded 15 shell sm list-volumes all 2>&1 || true
    echo "storage_dumpsys_mount:"
    adb_bounded 20 shell dumpsys mount 2>&1 || true
    echo "storage_dumpsys_vold:"
    adb_bounded 20 shell dumpsys vold 2>&1 || true
    echo "storage_dumpsys_package_volumes:"
    adb_bounded 20 shell dumpsys package volumes 2>&1 || true
    echo "storage_expand_mountpoint:"
    adb_bounded 15 shell ls -la /mnt/expand 2>&1 || true
    echo "storage_partition_command:"
    cat "$OUT_DIR/adoptable-storage-partition.txt" 2>/dev/null || true
    echo "storage_package_volume_snapshot:"
    cat "$OUT_DIR/package-volumes.txt" 2>/dev/null || true
    echo "storage_device_mapper:"
    adb_bounded 15 shell dmsetup ls --tree 2>&1 || true
    echo "storage_dm_sysfs_holders:"
    adb_bounded 45 shell 'for d in /sys/block/dm-*; do
      [ -e "$d" ] || continue
      echo "DEVICE=$d"
      cat "$d/dm/name" 2>/dev/null || true
      for h in "$d"/holders/*; do [ -e "$h" ] && echo "HOLDER=$h"; done
      for s in "$d"/slaves/*; do [ -e "$s" ] && echo "SLAVE=$s"; done
    done' 2>&1 || true
    echo "storage_loop_sysfs_holders:"
    adb_bounded 45 shell 'for d in /sys/block/loop*; do
      [ -e "$d" ] || continue
      echo "DEVICE=$d"
      cat "$d/loop/backing_file" 2>/dev/null || true
      for h in "$d"/holders/*; do [ -e "$h" ] && echo "HOLDER=$h"; done
    done' 2>&1 || true
    echo "storage_partition_and_vold_errors:"
    adb_bounded 25 shell logcat -b all -d -v threadtime 2>&1 |
      grep -Ei 'PrivateVolume|DM_DEV_REMOVE|Cannot remove dm device|failed to (create|format|read metadata|setup metadata|mount)|VolumeManager|StorageManagerService|PackageManager|installd|vold|device mapper|device or resource busy|adopt' |
      tail -n 1000 || true
    echo "storage_kernel_dm_errors:"
    adb_bounded 20 shell dmesg 2>&1 |
      grep -Ei 'device-mapper|dm-[0-9]+|loop|I/O error|busy' | tail -n 300 || true
  } > "$OUT_DIR/adoptable-storage-diagnostics.txt" 2>&1
  echo "adoptable_storage_result=private_volume_not_stably_mounted"
  echo "adoptable_storage_format_method=android_vold_partition_private_autoformat"
  echo "adoptable_storage_manual_format=disabled"
  echo "adoptable_storage_manual_mount=disabled"
  echo "adoptable_storage_mounted_streak=$MOUNTED_STREAK"
  echo "adoptable_storage_diagnostics=$OUT_DIR/adoptable-storage-diagnostics.txt"
  echo "::error::The private adopted volume did not become stably mounted after Android's native partition/autoformat flow; see adoptable-storage-diagnostics.txt."
  exit 17
fi
echo "adoptable_storage_private_volume_mounted=true"
echo "adoptable_storage_volume_id=$ADOPT_VOLUME_ID"
echo "adoptable_storage_volume_uuid=$ADOPT_UUID"

# Verify the mounted filesystem really is the expected ~496 MiB private
# volume and that its dm mapping is backed by this exact loop partition.
MOUNT_POINT="/mnt/expand/$ADOPT_UUID"
MOUNT_TABLE="$(adb_bounded 15 shell mount 2>&1 | tr -d '\r' || true)"
MOUNT_LINE="$(printf '%s\n' "$MOUNT_TABLE" | grep -F "$MOUNT_POINT" | head -n 1 || true)"
if [[ -z "$MOUNT_LINE" ]]; then
  echo "adoptable_storage_expand_mount_verified=false"
  collect_adoptable_disk_diagnostics
  echo "::error::The adopted UUID is mounted in VolumeManager but no matching /mnt/expand mount exists."
  exit 17
fi
MOUNT_SOURCE="${MOUNT_LINE%% on *}"
MOUNT_DM_NAME="${MOUNT_SOURCE##*/}"
if [[ ! "$MOUNT_DM_NAME" =~ ^dm-[0-9]+$ ]]; then
  echo "adoptable_storage_mount_source=$MOUNT_SOURCE"
  collect_adoptable_disk_diagnostics
  echo "::error::The /mnt/expand mount source is not a device-mapper volume; cannot verify its loop backing."
  exit 17
fi
IFS=':,' read -r _ ADOPT_VOLUME_MAJOR ADOPT_VOLUME_MINOR <<< "$ADOPT_VOLUME_ID"
MOUNT_DM_SLAVES="$(adb_bounded 15 shell "for slave in /sys/block/$MOUNT_DM_NAME/slaves/*; do [ -e \"\$slave\" ] || continue; dev=\$(cat \"\$slave/dev\" 2>/dev/null || true); target=\$(readlink -f \"\$slave\" 2>/dev/null || true); echo \"SLAVE dev=\$dev path=\$target\"; done" 2>&1 | tr -d '\r' || true)"
if ! grep -Fq "dev=$ADOPT_VOLUME_MAJOR:$ADOPT_VOLUME_MINOR" <<< "$MOUNT_DM_SLAVES"; then
  echo "adoptable_storage_mount_dm_slave_verified=false"
  echo "adoptable_storage_mount_source=$MOUNT_SOURCE"
  echo "$MOUNT_DM_SLAVES"
  collect_adoptable_disk_diagnostics
  echo "::error::The mounted dm device does not directly reference the expected private loop partition."
  exit 17
fi

DF_OUTPUT="$(adb_bounded 15 shell df -k "$MOUNT_POINT" 2>&1 | tr -d '\r' || true)"
DF_ROW="$(printf '%s\n' "$DF_OUTPUT" | awk -v src="$MOUNT_SOURCE" -v target="$MOUNT_POINT" '($1 == src || $NF == target) && $2 ~ /^[0-9]+$/ { print; exit }')"
DF_SIZE_KB="$(awk '{print $2}' <<< "$DF_ROW")"
if [[ -z "$DF_SIZE_KB" ]] || (( DF_SIZE_KB < 470000 || DF_SIZE_KB > 550000 )); then
  echo "adoptable_storage_expected_size_kb=${DF_SIZE_KB:-unknown}"
  echo "$DF_OUTPUT"
  collect_adoptable_disk_diagnostics
  echo "::error::The adopted filesystem size is not consistent with the 512 MiB AOSP virtual disk."
  exit 17
fi
echo "adoptable_storage_expand_mount_verified=true"
echo "adoptable_storage_mount_source=$MOUNT_SOURCE"
echo "adoptable_storage_mount_dm_slave_verified=true"
echo "adoptable_storage_filesystem_size_kb=$DF_SIZE_KB"


# Install directly onto the adopted private volume. adb install -s only requests
# generic external storage; it does not select this adopted volume UUID. AOSP's
# PackageInstaller session --force-uuid option targets the exact private UUID and
# avoids a second PackageManager move operation after an internal install.
APK_SIZE_BYTES="$(python3 -c 'import os,sys; print(os.path.getsize(sys.argv[1]))' "$OUT_DIR/Engine-B.apk")"
DEVICE_APK="/data/local/tmp/engineb-official.apk"
if ! adb -s "$SERIAL" push "$OUT_DIR/Engine-B.apk" "$DEVICE_APK" > "$OUT_DIR/apk-stage-for-install.txt" 2>&1; then
  echo "apk_stage_for_install=failed"
  cat "$OUT_DIR/apk-stage-for-install.txt" >&2 || true
  exit 18
fi
adb -s "$SERIAL" shell chmod 0644 "$DEVICE_APK" > "$OUT_DIR/apk-stage-permissions.txt" 2>&1 || true

collect_adoptable_install_diagnostics() {
  {
    echo "adoptable_target_uuid=$ADOPT_UUID"
    echo "apk_size_bytes=$APK_SIZE_BYTES"
    echo
    echo "== package installer session outputs =="
    for diagnostic_file in apk-install-create.txt apk-install-write.txt apk-install-commit.txt; do
      echo "--- $diagnostic_file ---"
      cat "$OUT_DIR/$diagnostic_file" 2>/dev/null || true
    done
    echo
    echo "== installed package path =="
    adb_bounded 12 shell pm path com.oneftunnel.app 2>&1 || true
    echo
    echo "== package storage state =="
    adb_bounded 12 shell dumpsys package com.oneftunnel.app 2>&1 |
      grep -E 'codePath=|resourcePath=|volumeUuid=|primaryCpuAbi=|secondaryCpuAbi=|nativeLibraryDir=|dataDir=|pkgFlags=|installSource=' || true
    echo
    echo "== adopted volumes =="
    adb_bounded 12 shell sm list-volumes all 2>&1 || true
    echo
    echo "== mount table and capacity =="
    adb_bounded 12 shell mount 2>&1 | grep -E '/mnt/expand|/data' || true
    adb_bounded 12 shell df -k "/mnt/expand/$ADOPT_UUID" 2>&1 || true
    adb_bounded 12 shell ls -la /mnt/expand 2>&1 || true
    adb_bounded 12 shell ls -la "/mnt/expand/$ADOPT_UUID" 2>&1 || true
    echo
    echo "== PackageManager, installd and vold logs =="
    adb_bounded 20 shell logcat -b all -d -v threadtime 2>&1 |
      grep -Ei 'PackageManager|PackageInstaller|installd|vold|StorageManager|oneftunnel|INSTALL_FAILED|Failure|volume|expand' |
      tail -n 800 || true
  } > "$OUT_DIR/apk-adoptable-install-diagnostics.txt" 2>&1
  rm -f "$OUT_DIR/Engine-B.apk"
  adb_bounded 12 shell rm -f "$DEVICE_APK" >/dev/null 2>&1 || true
}

if ! INSTALL_CREATE_OUTPUT="$(adb -s "$SERIAL" shell cmd package install-create \
    -r --user 0 --force-uuid "$ADOPT_UUID" -S "$APK_SIZE_BYTES" 2>&1 | tr -d '\r')"; then
  printf '%s\n' "$INSTALL_CREATE_OUTPUT" > "$OUT_DIR/apk-install-create.txt"
  echo "apk_install_session_create=failed"
  collect_adoptable_install_diagnostics
  echo "::error::PackageInstaller could not create a session on the adopted private volume; see apk-adoptable-install-diagnostics.txt."
  exit 18
fi
printf '%s\n' "$INSTALL_CREATE_OUTPUT" > "$OUT_DIR/apk-install-create.txt"
INSTALL_SESSION_ID="$(printf '%s\n' "$INSTALL_CREATE_OUTPUT" |
  sed -nE 's/.*\[([0-9]+)\].*/\1/p' | tail -n 1)"
if [[ -z "$INSTALL_SESSION_ID" ]]; then
  echo "apk_install_session_create=missing_session_id"
  collect_adoptable_install_diagnostics
  echo "::error::PackageInstaller did not return an install session ID; see apk-adoptable-install-diagnostics.txt."
  exit 18
fi
echo "apk_install_session_created=true"
echo "apk_install_target=adopted_private_uuid"

if ! adb -s "$SERIAL" shell cmd package install-write -S "$APK_SIZE_BYTES" \
    "$INSTALL_SESSION_ID" base "$DEVICE_APK" > "$OUT_DIR/apk-install-write.txt" 2>&1; then
  echo "apk_install_session_write=failed"
  collect_adoptable_install_diagnostics
  echo "::error::PackageInstaller could not stream the official APK into the adopted-volume session; see apk-adoptable-install-diagnostics.txt."
  exit 18
fi
echo "apk_install_session_write=success"

if ! adb -s "$SERIAL" shell cmd package install-commit "$INSTALL_SESSION_ID" \
    > "$OUT_DIR/apk-install-commit.txt" 2>&1; then
  echo "apk_install_session_commit=failed"
  collect_adoptable_install_diagnostics
  echo "===== PackageManager install-commit rejection ====="
  cat "$OUT_DIR/apk-install-commit.txt" 2>/dev/null || true
  echo "===== Adoptable install diagnostic summary ====="
  grep -Ei 'Failure|INSTALL_FAILED|Error|Exception|error:|failed|not found|denied|unsupported' "$OUT_DIR/apk-adoptable-install-diagnostics.txt" 2>/dev/null | tail -n 120 || true
  echo "===== End install diagnostics ====="
  echo "::error::PackageManager rejected the adopted-volume install session; see apk-adoptable-install-diagnostics.txt."
  exit 18
fi
if grep -Eiq '(^|[[:space:]])Failure([[:space:]]|\[)|^Error' "$OUT_DIR/apk-install-commit.txt"; then
  echo "apk_install_session_commit=reported_failure"
  collect_adoptable_install_diagnostics
  echo "::error::PackageManager reported failure while committing the adopted-volume install session; see apk-adoptable-install-diagnostics.txt."
  exit 18
fi
echo "apk_install_session_commit=success"
rm -f "$OUT_DIR/Engine-B.apk"
adb -s "$SERIAL" shell rm -f "$DEVICE_APK" >/dev/null 2>&1 || true

PACKAGE_APK_PATH="$(adb -s "$SERIAL" shell pm path com.oneftunnel.app |
  tr -d '\r' | sed -n 's/^package://p' | head -n 1)"
EXPECTED_PACKAGE_PATH_PREFIX="/mnt/expand/$ADOPT_UUID/app/"
if [[ "$PACKAGE_APK_PATH" != "$EXPECTED_PACKAGE_PATH_PREFIX"* ]]; then
  echo "apk_adoptable_path_verified=false"
  printf 'reported_package_path=%s\n' "$PACKAGE_APK_PATH" > "$OUT_DIR/apk-package-path.txt"
  collect_adoptable_install_diagnostics
  echo "::error::The official app did not land under /mnt/expand after a forced-UUID install; see apk-adoptable-install-diagnostics.txt."
  exit 18
fi
printf 'reported_package_path=%s\n' "$PACKAGE_APK_PATH" > "$OUT_DIR/apk-package-path.txt"
echo "apk_adoptable_path_verified=true"

: > "$OUT_DIR/android-permissions.txt"
for permission in android.permission.POST_NOTIFICATIONS android.permission.CAMERA; do
  adb -s "$SERIAL" shell pm grant com.oneftunnel.app "$permission" >> "$OUT_DIR/android-permissions.txt" 2>&1 || true
done
adb -s "$SERIAL" shell cmd appops set com.oneftunnel.app ACTIVATE_VPN allow >> "$OUT_DIR/android-permissions.txt" 2>&1 || true
adb -s "$SERIAL" shell cmd appops get com.oneftunnel.app ACTIVATE_VPN | tr -d '\r' >> "$OUT_DIR/android-permissions.txt" || true
adb -s "$SERIAL" shell cmd deviceidle whitelist +com.oneftunnel.app >> "$OUT_DIR/android-permissions.txt" 2>&1 || true


# Start 1FTunnel only after Android launcher/system services are responsive.
# If the ANR dialog cannot be recovered, stop here; do not carry a dead
# SystemUI/Settings state into import and create secondary UI errors.
if ! adb -s "$SERIAL" shell am start -W -n com.oneftunnel.app/.MainActivity > "$OUT_DIR/app-first-launch.txt" 2>&1; then
  if ! dismiss_android_anr; then
    collect_import_ui_diagnostics
    echo "::error::Android was not responsive enough to launch 1FTunnel; stopping before profile import."
    exit 9
  fi
  if ! adb -s "$SERIAL" shell am start -W -n com.oneftunnel.app/.MainActivity > "$OUT_DIR/app-first-launch-retry.txt" 2>&1; then
    collect_import_ui_diagnostics
    echo "::error::Could not launch 1FTunnel MainActivity after bounded Android recovery."
    exit 9
  fi
fi
sleep 5
if ! dismiss_android_anr; then
  collect_import_ui_diagnostics
  echo "::error::Android ANR remains after first launch; refusing to continue to backup import."
  exit 9
fi

# Complete the same first-run language screen that run #18 handled before
# sending ACTION_VIEW. If its hierarchy cannot be read, do not send an import
# intent into an uninitialized MainActivity and then discard it during ANR recovery.
FIRST_LAUNCH_READY=false
FIRST_LAUNCH_TAG=""
for attempt in $(seq 1 3); do
  TAG="first-launch-window-$attempt"
  if ui_snapshot "$TAG"; then
    FIRST_LAUNCH_TAG="$TAG"
    FIRST_LAUNCH_READY=true
    break
  fi
  sleep 3
done
if [[ "$FIRST_LAUNCH_READY" != "true" ]]; then
  collect_import_ui_diagnostics
  echo "::error::Could not inspect 1FTunnel's first-run UI; refusing to send the native backup intent before onboarding is resolved."
  exit 9
fi

if grep -Fq 'languageIndonesianButton' "$OUT_DIR/$FIRST_LAUNCH_TAG.xml"; then
  echo "android_language_selection_visible=true"
  ui_tap id languageIndonesianButton "$FIRST_LAUNCH_TAG" || {
    collect_import_ui_diagnostics
    echo "::error::Could not select Indonesian on the first-run screen."
    exit 9
  }
  sleep 4
  LANGUAGE_SELECTION_CLEARED=false
  for attempt in $(seq 1 3); do
    if ui_snapshot after-language-selection; then
      if ! grep -Fq 'languageIndonesianButton' "$OUT_DIR/after-language-selection.xml" &&
         grep -Fq 'com.oneftunnel.app:id/mainRoot' "$OUT_DIR/after-language-selection.xml"; then
        LANGUAGE_SELECTION_CLEARED=true
        break
      fi
    fi
    sleep 3
  done
  if [[ "$LANGUAGE_SELECTION_CLEARED" != "true" ]]; then
    collect_import_ui_diagnostics
    echo "::error::1FTunnel's first-run language screen did not transition to its main UI."
    exit 9
  fi
  echo "android_first_run_onboarding_completed=true"
elif ! grep -Fq 'com.oneftunnel.app:id/mainRoot' "$OUT_DIR/$FIRST_LAUNCH_TAG.xml"; then
  collect_import_ui_diagnostics
  echo "::error::1FTunnel first-run UI is neither the language screen nor the main screen; refusing to send the backup intent."
  exit 9
else
  echo "android_first_run_onboarding_completed=already_done"
fi

# Stage the native backup inside 1FTunnel's private app sandbox, not shared Downloads.
# This is only an import staging file; 1FTunnel must parse it and persist the profile itself.
ROOT_UID="$(adb_bounded 10 shell id -u 2>/dev/null | tr -d '\r' || true)"
if [[ "$ROOT_UID" != "0" ]]; then
  echo "app_import_adb_root_uid=$ROOT_UID"
  echo "::error::ADB root was lost before staging the backup inside the app-private directory."
  exit 10
fi
echo "android_adb_root_reused_for_profile_import=true"
APP_UID="$(adb -s "$SERIAL" shell cmd package list packages -U | awk '$1 == "package:com.oneftunnel.app" { sub(/^uid:/, "", $2); print $2; exit }' | tr -d '\r')"
if [[ -z "$APP_UID" ]]; then echo "::error::Could not resolve 1FTunnel application UID."; exit 10; fi
capture_runtime_metadata
echo "android_package_runtime_metadata=captured"
if [[ "$NOISE_MODE_INSTRUMENT" == "true" ]]; then
  if ! start_noise_mode_instrumentation; then
    NOISE_MODE_SKIP_REASON="frida_setup_failed"
    stop_noise_mode_instrumentation
    NOISE_MODE_INSTRUMENT=false
    echo "noise_mode_instrumentation_skipped=true reason=$NOISE_MODE_SKIP_REASON"
  fi
fi
# Reproduce the import path that reached profile_persisted_and_selectable in
# Android QEMU run #18: stage under the app's private files/import directory,
# then launch MainActivity with the official backup MIME type and EXTRA_STREAM.
# Resolve dataDir from PackageManager because this run installs 1FTunnel on an
# adopted private volume; never hardcode /data/user/0 for the adopted install.
PACKAGE_DUMP="$(adb_bounded 20 shell dumpsys package com.oneftunnel.app 2>&1 | tr -d '\r')"
APP_DATA_DIR="$(printf '%s\n' "$PACKAGE_DUMP" |
  sed -n -E 's/.*dataDir=([^ ]+).*/\1/p' | head -n 1 | tr -d '\r')"
if [[ -z "$APP_DATA_DIR" || "$APP_DATA_DIR" != /* || "${APP_DATA_DIR##*/}" != "com.oneftunnel.app" ]]; then
  printf '%s\n' "$PACKAGE_DUMP" |
    grep -E 'dataDir=|volumeUuid=|codePath=' > "$OUT_DIR/app-data-dir-resolution.txt" || true
  echo "app_data_dir_resolution=failed"
  echo "::error::PackageManager did not expose a valid 1FTunnel dataDir; refusing to guess the private import path."
  exit 10
fi
APP_DATA_DIR_REAL="$(adb_bounded 10 shell readlink -f "$APP_DATA_DIR" 2>/dev/null | tr -d '\r' || true)"
if [[ -z "$APP_DATA_DIR_REAL" ]] ||
   ! adb_bounded 10 shell test -d "$APP_DATA_DIR" >/dev/null 2>&1; then
  {
    echo "package_data_dir=$APP_DATA_DIR"
    echo "resolved_data_dir=${APP_DATA_DIR_REAL:-unavailable}"
  } > "$OUT_DIR/app-data-dir-resolution.txt"
  echo "app_data_dir_resolution=directory_not_accessible"
  echo "::error::The PackageManager-reported 1FTunnel dataDir is not accessible after the adopted-volume install."
  exit 10
fi
{
  echo "package_data_dir=$APP_DATA_DIR"
  echo "resolved_data_dir=$APP_DATA_DIR_REAL"
  echo "adopted_volume_uuid=$ADOPT_UUID"
} > "$OUT_DIR/app-data-dir-resolution.txt"
echo "app_data_dir_resolved=true"

ANDROID_CONFIG="$APP_DATA_DIR/files/import/$CONFIG_NAME"
OUT_CONFIG_URI="file://$ANDROID_CONFIG"
adb_bounded 12 shell mkdir -p "$(dirname "$ANDROID_CONFIG")"
adb_bounded 12 shell chown "$APP_UID:$APP_UID" "$(dirname "$ANDROID_CONFIG")"
adb_bounded 12 shell chmod 700 "$(dirname "$ANDROID_CONFIG")"
adb -s "$SERIAL" push "$CONFIG_PATH" "$ANDROID_CONFIG" > "$OUT_DIR/config-push.txt"
adb_bounded 12 shell chown "$APP_UID:$APP_UID" "$ANDROID_CONFIG"
adb_bounded 12 shell chmod 600 "$ANDROID_CONFIG"
LOCAL_CONFIG_SHA="$(sha256sum "$CONFIG_PATH" | awk '{print $1}')"
REMOTE_CONFIG_SHA="$(adb_bounded 12 shell sha256sum "$ANDROID_CONFIG" | awk '{print $1}' | tr -d '\r')"
if [[ "$LOCAL_CONFIG_SHA" != "$REMOTE_CONFIG_SHA" ]]; then
  echo "::error::App-private staging file checksum mismatch."
  exit 10
fi
echo "native_backup_staged_in_app_private_storage=true"
echo "native_backup_private_file_sha256_verified=true"

# Configure and clear Android ring buffers after adb root has restarted adbd.
# Dump them only after the connect attempt, avoiding a long-lived adb/logcat pipe.
adb_bounded 12 wait-for-device
ADB_READY=false
for attempt in $(seq 1 30); do
  if adb_bounded 10 shell getprop sys.boot_completed 2>/dev/null |
      tr -d '\r' | grep -qx "1"; then
    ADB_READY=true
    break
  fi
  sleep 1
done
if [[ "$ADB_READY" != "true" ]]; then echo "::error::adb shell did not recover after adb root."; exit 16; fi
adb_bounded 10 shell id -u > "$OUT_DIR/adb-shell-ready.txt" 2>&1 || {
  echo "::error::adb shell is not ready after root."
  exit 16
}
adb_bounded 12 shell logcat -G 16M > "$OUT_DIR/logcat-buffer-size.txt" 2>&1 || true
adb_bounded 12 shell logcat -b all -c > "$OUT_DIR/logcat-clear.txt" 2>&1 || {
  echo "::error::Could not clear Android log buffers."
  exit 16
}
LOGCAT_DUMPED=false
echo "android_logcat_capture=all_buffers_ringbuffer_16m"
adb_bounded 10 shell pidof com.oneftunnel.app > "$OUT_DIR/engineb-app-pid.txt" 2>/dev/null || true

# Start the ACTION_VIEW import from a stopped app process. The app was
# previously opened for first-run language selection and logging; sending
# ACTION_VIEW while that MainActivity remains alive creates a second instance.
# A clean process avoids carrying a possibly blocked activity into the import.
adb_bounded 10 shell am force-stop com.oneftunnel.app
APP_PID_AFTER_FORCE_STOP=""
for attempt in $(seq 1 10); do
  APP_PID_AFTER_FORCE_STOP="$(adb_bounded 6 shell pidof com.oneftunnel.app 2>/dev/null | tr -d '\r' || true)"
  [[ -z "$APP_PID_AFTER_FORCE_STOP" ]] && break
  sleep 1
done
if [[ -n "$APP_PID_AFTER_FORCE_STOP" ]]; then
  echo "native_backup_preimport_process_stopped=false"
  echo "native_backup_preimport_remaining_pid=$APP_PID_AFTER_FORCE_STOP"
  echo "::error::1FTunnel process remained alive after force-stop; refusing to start a duplicate import activity."
  exit 11
fi
echo "native_backup_preimport_process_stopped=true"

# This is the exact successful import mechanism from run #18. Do not navigate
# through Config/DocumentsUI here: ACTION_VIEW hands the private backup URI to
# the official app parser, and EXTRA_STREAM provides the same URI a second way.
if ! adb_bounded 35 shell am start -W -n com.oneftunnel.app/.MainActivity \
    -a android.intent.action.VIEW -d "$OUT_CONFIG_URI" -t application/x-1ftunnel-backup \
    --eu android.intent.extra.STREAM "$OUT_CONFIG_URI" \
    > "$OUT_DIR/native-backup-import-intent.txt" 2>&1; then
  echo "::error::1FTunnel rejected the native backup import intent."
  cat "$OUT_DIR/native-backup-import-intent.txt" >&2 || true
  exit 11
fi
echo "native_backup_view_intent_sent=true"

# Do not close/relaunch 1FTunnel while its ACTION_VIEW import is in progress:
# doing so would replace the backup intent with a plain MainActivity launch.
# If Android raises an ANR dialog during app import, choose Wait so the
# original activity and its import intent remain alive, then keep polling.
IMPORT_UI_SEEN=false
IMPORT_ANR_WAIT_COUNT=0
IMPORT_ANR_PERSISTED=false
IMPORT_PASSWORD_REQUIRED=false
for attempt in $(seq 1 18); do
  sleep 5
  if ! ui_snapshot native-backup-import-result; then
    echo "native_import_ui_snapshot_retry=$attempt"
    continue
  fi
  IMPORT_UI_SEEN=true

  if grep -Eq 'android:id/aerr_wait' "$OUT_DIR/native-backup-import-result.xml"; then
    IMPORT_ANR_WAIT_COUNT=$((IMPORT_ANR_WAIT_COUNT + 1))
    echo "android_anr_during_native_import=true attempt=$IMPORT_ANR_WAIT_COUNT"
    adb_bounded 20 shell dumpsys activity lastanr > "$OUT_DIR/native-import-last-anr-$IMPORT_ANR_WAIT_COUNT.txt" 2>&1 || true
    if [[ "$IMPORT_ANR_WAIT_COUNT" -gt 1 ]]; then
      IMPORT_ANR_PERSISTED=true
      echo "native_import_anr_persisted_after_wait=true"
      collect_import_ui_diagnostics
      break
    fi
    if ui_tap id 'android:id/aerr_wait' native-backup-import-result; then
      echo "native_import_anr_wait_selected=true"
      sleep 10
      continue
    fi
    echo "native_import_anr_wait_selected=false"
    IMPORT_ANR_PERSISTED=true
    collect_import_ui_diagnostics
    break
  fi

  if grep -Eq 'android:id/aerr_close' "$OUT_DIR/native-backup-import-result.xml"; then
    # Never close/relaunch here: it discards the ACTION_VIEW payload.
    echo "native_import_anr_close_only_dialog=true"
    IMPORT_ANR_PERSISTED=true
    collect_import_ui_diagnostics
    break
  fi

  if grep -Eiq 'Import password is required|password required|kata sandi|masukkan password|kata sandi impor' \
      "$OUT_DIR/native-backup-import-result.xml"; then
    IMPORT_PASSWORD_REQUIRED=true
    break
  fi

  if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/native-backup-import-result.xml"; then
    break
  fi

  # Handle an app-level Import/Restore confirmation only when it is actually
  # visible; avoid blindly tapping labels against a stale or unrelated screen.
  for action_label in Import Impor Restore Pulihkan; do
    if grep -Fqi "$action_label" "$OUT_DIR/native-backup-import-result.xml"; then
      if ui_tap contains "$action_label" native-backup-import-result; then
        echo "native_backup_confirmation_tapped=$action_label"
        sleep 4
        break
      fi
    fi
  done
done

if [[ "$IMPORT_ANR_PERSISTED" == "true" ]]; then
  echo "config_import_state=stopped_android_anr" | tee "$OUT_DIR/profile-import-result.txt"
  echo "connect_skipped=android_anr_not_recovered" | tee -a "$OUT_DIR/profile-import-result.txt"
  echo "::error::Android did not recover from the import ANR; stopping without further UI actions."
  exit 13
fi

if [[ "$IMPORT_PASSWORD_REQUIRED" == "true" ]]; then
  echo "config_import_state=password_required" | tee "$OUT_DIR/profile-import-result.txt"
  echo "::error::The native backup requires an import password."
  exit 12
fi

if [[ "$IMPORT_UI_SEEN" != "true" ]]; then
  collect_import_ui_diagnostics
  echo "config_import_state=import_ui_unavailable" | tee "$OUT_DIR/profile-import-result.txt"
  echo "::error::The import UI could not be read after ACTION_VIEW; the app was not restarted so the intent was preserved."
  exit 13
fi

PROFILE_READY_TAG=""
if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/native-backup-import-result.xml"; then
  PROFILE_READY_TAG="native-backup-import-result"
else
  # The profile may be persisted but visible only in the home profile selector.
  if ui_tap id nav_home native-backup-import-result; then
    sleep 2
    ui_snapshot home-after-import || true
    if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/home-after-import.xml" 2>/dev/null; then
      PROFILE_READY_TAG="home-after-import"
    elif ui_tap id configSpinner home-after-import; then
      sleep 2
      ui_snapshot config-spinner || true
      if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/config-spinner.xml" 2>/dev/null; then
        ui_tap contains "$CONFIG_LABEL" config-spinner
        sleep 2
        ui_snapshot home-profile-selected || true
        PROFILE_READY_TAG="home-profile-selected"
      fi
    fi
  fi
fi

if [[ -z "$PROFILE_READY_TAG" ]]; then
  collect_import_ui_diagnostics
  echo "config_import_state=profile_not_found_in_app_storage" | tee "$OUT_DIR/profile-import-result.txt"
  echo "connect_skipped=import_not_confirmed" | tee -a "$OUT_DIR/profile-import-result.txt"
  exit 13
fi
echo "config_import_state=profile_persisted_and_selectable" | tee "$OUT_DIR/profile-import-result.txt"

NAV_HOME_TAP_OK=false
if ui_tap id nav_home "$PROFILE_READY_TAG"; then
  NAV_HOME_TAP_OK=true
fi
sleep 2
ui_snapshot home-before-connect || true
SELECTED_TAG="home-before-connect"
HOME_COORDINATE_FALLBACK=false

# uiautomator can lose its UiAutomation owner after the Android 15 System UI
# ANR seen on the ARM64 TCG guest. Run #109 confirms the profile page and the
# nav_home tap succeeded, but the following hierarchy dump timed out. The
# successful Run #90 captured the same 720x1600 Home layout: configSpinner at
# y=270..366 and connectButton at y=398..502. Only use this fallback when the
# import was confirmed, the Home-tab tap returned success, the app still owns
# the focused window, and the display geometry exactly matches that baseline.
if [[ ! -s "$OUT_DIR/home-before-connect.xml" &&
      "$NAV_HOME_TAP_OK" == "true" &&
      ( "$PROFILE_READY_TAG" == "native-backup-import-result" ||
        "$PROFILE_READY_TAG" == "home-after-import" ||
        "$PROFILE_READY_TAG" == "home-profile-selected" ) ]]; then
  DISPLAY_SIZE="$(adb_bounded 8 shell wm size 2>/dev/null | tr -d '\r' || true)"
  FOCUSED_WINDOW="$(adb_bounded 12 shell dumpsys window 2>/dev/null |
    grep -m1 'mCurrentFocus=' || true)"
  {
    echo "home_accessibility_snapshot_unavailable=true"
    echo "home_fallback_display_size=$DISPLAY_SIZE"
    echo "home_fallback_focused_window=$FOCUSED_WINDOW"
  } | tee "$OUT_DIR/home-coordinate-fallback-check.txt"
  if [[ "$DISPLAY_SIZE" == *"720x1600"* &&
        "$FOCUSED_WINDOW" == *"com.oneftunnel.app/com.oneftunnel.app.MainActivity"* ]]; then
    # Run #90 supplies the exact Home-screen layout and Connect bounds.
    # The Home-tab tap above has already succeeded and WindowManager confirms
    # MainActivity still owns focus. A screenshot is useful diagnostics, but
    # screencap can fail independently of input dispatch on this TCG guest;
    # it must never gate the known-good coordinate action.
    HOME_COORDINATE_FALLBACK=true
    SELECTED_TAG="home-coordinate-fallback"
    echo "home_coordinate_fallback_verified=true"
    echo "home_coordinate_fallback_connect_bounds=56,398,664,502"
    if adb_bounded 8 shell screencap -p /sdcard/engineb-home-before-connect.png \
         > "$OUT_DIR/home-before-connect-screencap.txt" 2>&1 &&
       adb_bounded 15 pull /sdcard/engineb-home-before-connect.png \
         "$OUT_DIR/home-before-connect-fallback.png" \
         > "$OUT_DIR/home-before-connect-fallback-pull.txt" 2>&1; then
      echo "home_coordinate_fallback_screenshot=captured"
    else
      echo "home_coordinate_fallback_screenshot=unavailable_nonfatal"
    fi
  fi
fi

if [[ "$HOME_COORDINATE_FALLBACK" == "true" ]]; then
  echo "profile_selection_source=confirmed_native_backup_import_and_home_tab"
else
  if [[ "$PROFILE_READY_TAG" == "home-profile-selected" ]]; then
    SELECTED_TAG="home-profile-selected"
  elif ! grep -Fq "$CONFIG_LABEL" "$OUT_DIR/home-before-connect.xml" 2>/dev/null; then
    if ui_tap id configSpinner home-before-connect; then
      sleep 2
      ui_snapshot config-spinner || true
      ui_tap contains "$CONFIG_LABEL" config-spinner || { echo "connect_skipped=profile_not_selectable" | tee -a "$OUT_DIR/profile-import-result.txt"; exit 14; }
      sleep 2
      ui_snapshot home-profile-selected || true
      SELECTED_TAG="home-profile-selected"
    else
      echo "connect_skipped=profile_not_on_home" | tee -a "$OUT_DIR/profile-import-result.txt"
      exit 15
    fi
  fi
  if ! grep -Fq 'connectButton' "$OUT_DIR/$SELECTED_TAG.xml" 2>/dev/null; then echo "::error::Connect control not visible."; exit 15; fi
fi

# Do not open the app's log-filter popup before Connect. Run #110 showed
# that choosing "Semua log", then sending BACK/outside taps can remove the
# MainActivity task and land on the launcher. The Home snapshot already contains
# the Connect control and logText view; use it as the stable pre-connect state.
if [[ "$HOME_COORDINATE_FALLBACK" == "true" ]]; then
  echo "app_log_options=skipped_ui_automation_unavailable"
  echo "pre_connect_log_capture=skipped_no_accessibility_snapshot"
else
  if ! grep -Fq 'connectButton' "$OUT_DIR/home-before-connect.xml" 2>/dev/null; then
    echo "::error::The confirmed Home snapshot does not contain the Connect control."
    exit 15
  fi
  cp "$OUT_DIR/home-before-connect.xml" "$OUT_DIR/ready-to-connect.xml"
  python3 - "$OUT_DIR/home-before-connect.xml" "$APP_LOG_RAW" <<'PY'
import sys, xml.etree.ElementTree as ET
src, dst = sys.argv[1:]
root = ET.parse(src).getroot()
for node in root.iter("node"):
    if node.attrib.get("resource-id", "").endswith("/logText"):
        value = node.attrib.get("text", "")
        if value.strip():
            with open(dst, "a", encoding="utf-8") as out:
                out.write(f"===== pre-connect-log =====\n{value}\n")
        break
PY
  echo "app_log_options=skipped_to_preserve_home_activity"
  echo "pre_connect_log_capture=from_home_snapshot"
fi

# The Frida observer attaches to the main app process and watches for
# libdnstt.so to be loaded there when the connection starts.
# /proc monitor is needed only when the optional exact-key C probe is requested.
if [[ "${ENGINEB_CAPTURE_NATIVE_PROCESS_METADATA:-false}" == "true" ]]; then
  start_native_process_monitor
else
  echo "native_process_monitor=skipped_not_required"
fi
if [[ "$NOISE_MODE_INSTRUMENT" == "true" ]]; then
  if ! start_noise_mode_observer; then
    NOISE_MODE_SKIP_REASON="observer_start_failed"
    stop_noise_mode_instrumentation
    NOISE_MODE_INSTRUMENT=false
    echo "noise_mode_instrumentation_skipped=true reason=$NOISE_MODE_SKIP_REASON"
  fi
fi
if [[ "$HOME_COORDINATE_FALLBACK" == "true" ]]; then
  adb_bounded 8 shell input tap 360 450
  echo "connect_button_pressed=true method=validated_home_coordinate_fallback" | tee -a "$OUT_DIR/profile-import-result.txt"
else
  ui_tap id connectButton ready-to-connect
  echo "connect_button_pressed=true method=accessibility" | tee -a "$OUT_DIR/profile-import-result.txt"
fi
sleep 5
ui_snapshot vpn-consent-or-connecting || true
if grep -Eiq 'wants to set up a VPN connection|connection request|permintaan koneksi' "$OUT_DIR/vpn-consent-or-connecting.xml" 2>/dev/null; then
  if ui_tap label "OK" vpn-consent-or-connecting || ui_tap label "Izinkan" vpn-consent-or-connecting; then
    echo "vpn_system_consent=accepted" | tee -a "$OUT_DIR/profile-import-result.txt"
  fi
fi

# Poll the app's actual header status and internal log. The Connect button
# changes to "Putuskan"/"Disconnect" as soon as a VPN attempt starts; that is
# NOT a connected indicator. Only the dedicated headerStatusText value counts.
CONNECTED_SEEN=false
SSH_AUTH_FAILURE_AFTER_TRANSPORT=false
for attempt in $(seq 1 12); do
  sleep 5
  capture_internal_log "connection-live-$attempt" || true
  # Stop waiting for the UI's Connected banner once the official client has
  # completed the SlowDNS transport and has reached the SSH authentication
  # layer. A generic SSH login error is later than the Noise/XQ transport gate;
  # it must not block collection of the exact -pubkey argument for the C probe.
  if python3 - "$APP_LOG_RAW" <<'PY'
import re, sys
try:
    raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
except OSError:
    raise SystemExit(1)
headers = list(re.finditer(r"(?m)^===== [^\n]+ =====\n", raw))
latest = raw[headers[-1].end():] if headers else raw
transport = latest.find("Transport SlowDNS tersambung")
if transport < 0:
    raise SystemExit(1)
auth = latest.find("Mengautentikasi", transport + len("Transport SlowDNS tersambung"))
if auth < 0:
    raise SystemExit(1)
failure = latest.find("ERR Login SSH gagal", auth + len("Mengautentikasi"))
raise SystemExit(0 if failure >= 0 else 1)
PY
  then
    SSH_AUTH_FAILURE_AFTER_TRANSPORT=true
    echo "ssh_auth_failure_after_slowdns_transport=true"
    break
  fi
  dismiss_android_anr || true
  HEADER_STATUS="$(python3 - "$OUT_DIR/connection-live-$attempt.xml" <<'PY'
import sys, xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
for node in root.iter("node"):
    if node.attrib.get("resource-id", "").endswith("/headerStatusText"):
        print(node.attrib.get("text", "").strip())
        raise SystemExit(0)
raise SystemExit(1)
PY
)" || HEADER_STATUS=""
  echo "connection_header_status_attempt_$attempt=$HEADER_STATUS"
  if [[ "$HEADER_STATUS" == "Terhubung" || "$HEADER_STATUS" == "Connected" ]]; then
    # A positive connected header is authoritative. Do not let an older
    # transient SlowDNS warning in the cumulative app log delay collection.
    CONNECTED_SEEN=true
    echo "connected_header_confirmed=true"
    break
  fi
done
stop_noise_mode_observer
capture_internal_log connection-state || true
HEADER_STATUS="$(python3 - "$OUT_DIR/connection-state.xml" <<'PY'
import sys, xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
for node in root.iter("node"):
    if node.attrib.get("resource-id", "").endswith("/headerStatusText"):
        print(node.attrib.get("text", "").strip())
        raise SystemExit(0)
raise SystemExit(1)
PY
)" || HEADER_STATUS=""
echo "connection_header_status_final=$HEADER_STATUS" | tee -a "$OUT_DIR/profile-import-result.txt"

NOISE_MODE_EVIDENCE_VALID=true
if [[ "$NOISE_MODE_INSTRUMENT" == "true" ]]; then
  NOISE_MODE_STATUS="$OUT_DIR/noise-mode-instrumentation-status.txt"
  NOISE_MODE_PATTERN="$(awk -F= '$1 == "noise_pattern" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_KEYPAIR_AVAILABLE="$(awk -F= '$1 == "keypair_available" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_APPLOCK_ATOMIC="$(awk -F= '$1 == "applock_atomic" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_KK_TEMPLATE_SEEN="$(awk -F= '$1 == "kk_template_copy_seen" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_PATTERN_OBSERVED="$(awk -F= '$1 == "noise_pattern_observed" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_INSTRUMENTATION_RESULT="$(awk -F= '$1 == "instrumentation_result" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_SELECTED_TEMPLATE="$(awk -F= '$1 == "selected_template_va" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_BRANCH_HOOK_INSTALLED="$(awk -F= '$1 == "keypair_branch_hook_installed" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_KK_HOOK_INSTALLED="$(awk -F= '$1 == "kk_template_copy_hook_installed" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_HOOK_INSTALL_RESULTS="$(awk -F= '$1 == "hook_install_result" { value=(value ? value ";" : "") substr($0, index($0, "=") + 1) } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_HOOK_INSTALL_ERRORS="$(awk -F= '$1 == "hook_install_error" { value=(value ? value " || " : "") substr($0, index($0, "=") + 1) } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_NEWCLIENT_ENTRY_SKIPPED="$(awk -F= '$1 == "new_client_entry_hook_skipped" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_TARGET_SEEN="$(awk -F= '$1 == "target_process_seen" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_TARGET_PID="$(awk -F= '$1 == "target_process_pid" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_HOOK_ATTACHED="$(awk -F= '$1 == "target_hook_attached" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_ATTACH_COUNT="$(awk -F= '$1 == "target_attach_attempts" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_ATTACH_TRACE="$(awk -F= '$1 == "target_attach_attempt" { value=(value ? value ";" : "") substr($0, index($0, "=") + 1) } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_ATTACH_ERRORS="$(awk -F= '$1 == "target_attach_error_detail" { value=(value ? value " || " : "") substr($0, index($0, "=") + 1) } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_ATTACH_RETRIES="$(awk -F= '$1 == "target_attach_retry" { value=(value ? value ";" : "") substr($0, index($0, "=") + 1) } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_ATTACH_FAILURES="$(awk -F= '$1 == "target_attach_failure" { value=(value ? value " || " : "") substr($0, index($0, "=") + 1) } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_DISCOVERY_SOURCES="$(awk -F= '$1 == "target_discovery_source" { value=(value ? value ";" : "") $2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"
  NOISE_FATAL_ERROR="$(awk -F= '$1 == "instrumentation_error" { value=$2 } END { print value }' "$NOISE_MODE_STATUS" 2>/dev/null || true)"

  if [[ ("$CONNECTED_SEEN" == "true" || "$SSH_AUTH_FAILURE_AFTER_TRANSPORT" == "true") &&
        "$NOISE_PATTERN_OBSERVED" == "true" &&
        "$NOISE_INSTRUMENTATION_RESULT" == "PASS" &&
        ( "$NOISE_APPLOCK_ATOMIC" == "0" || "$NOISE_APPLOCK_ATOMIC" == "1" ) ]]; then
    if [[ "$NOISE_MODE_PATTERN" == "NK" && "$NOISE_KEYPAIR_AVAILABLE" == "false" && "$NOISE_SELECTED_TEMPLATE" == "0x8600a0" ]]; then
      NOISE_MODE_EVIDENCE_VALID=true
    elif [[ "$NOISE_MODE_PATTERN" == "KK" && "$NOISE_KEYPAIR_AVAILABLE" == "true" && "$NOISE_SELECTED_TEMPLATE" == "0x860100" ]]; then
      # The keypair-available bit at the verified branch selects the known
      # KK template VA directly. The extra template-copy hook is supplemental.
      NOISE_MODE_EVIDENCE_VALID=true
    else
      NOISE_MODE_EVIDENCE_VALID=false
    fi
  else
    NOISE_MODE_EVIDENCE_VALID=false
  fi

  {
    echo "noise_mode_m2_session_valid=$NOISE_MODE_EVIDENCE_VALID"
    echo "noise_mode_observed=${NOISE_MODE_PATTERN:-not_observed}"
    echo "noise_keypair_available=${NOISE_KEYPAIR_AVAILABLE:-not_observed}"
    echo "noise_applock_atomic=${NOISE_APPLOCK_ATOMIC:-not_observed}"
    echo "noise_kk_template_copy_seen=${NOISE_KK_TEMPLATE_SEEN:-false}"
    echo "noise_pattern_observed=${NOISE_PATTERN_OBSERVED:-false}"
    echo "noise_instrumentation_result=${NOISE_INSTRUMENTATION_RESULT:-not_reported}"
    echo "noise_target_process_seen=${NOISE_TARGET_SEEN:-false}"
    echo "noise_target_process_pid=${NOISE_TARGET_PID:-not_seen}"
    echo "noise_target_hook_attached=${NOISE_HOOK_ATTACHED:-false}"
    echo "noise_newclient_entry_hook_skipped=${NOISE_NEWCLIENT_ENTRY_SKIPPED:-false}"
    echo "noise_keypair_branch_hook_installed=${NOISE_BRANCH_HOOK_INSTALLED:-false}"
    echo "noise_kk_template_copy_hook_installed=${NOISE_KK_HOOK_INSTALLED:-false}"
    echo "noise_hook_install_results=${NOISE_HOOK_INSTALL_RESULTS:-none}"
    echo "noise_hook_install_errors=${NOISE_HOOK_INSTALL_ERRORS:-none}"
    echo "noise_selected_template_va=${NOISE_SELECTED_TEMPLATE:-not_observed}"
    echo "noise_target_attach_attempts=${NOISE_ATTACH_COUNT:-0}"
    echo "noise_target_attach_attempt_trace=${NOISE_ATTACH_TRACE:-none}"
    echo "noise_target_attach_error_detail=${NOISE_ATTACH_ERRORS:-none}"
    echo "noise_target_attach_retry_trace=${NOISE_ATTACH_RETRIES:-none}"
    echo "noise_target_attach_failures=${NOISE_ATTACH_FAILURES:-none}"
    echo "noise_target_discovery_sources=${NOISE_DISCOVERY_SOURCES:-none}"
    echo "noise_instrumentation_error=${NOISE_FATAL_ERROR:-none}"
    echo "noise_m2_gate=connected_or_ssh_auth_after_slowdns"
  } | tee "$OUT_DIR/noise-mode-m2-validation.txt"

  if [[ "$NOISE_MODE_EVIDENCE_VALID" != "true" ]]; then
    echo "noise_mode_diagnostic_status=SKIPPED_NON_FATAL" | tee -a "$OUT_DIR/noise-mode-m2-validation.txt"
    echo "noise_mode_diagnostic_nonfatal=true" | tee -a "$OUT_DIR/noise-mode-m2-validation.txt"
    echo "::warning::No valid Noise pattern observation was paired with the SSH-authentication session; keeping the Android transport results and skipping only this optional diagnostic."
  else
    echo "noise_mode_diagnostic_status=PASS" | tee -a "$OUT_DIR/noise-mode-m2-validation.txt"
    echo "noise_mode_diagnostic_nonfatal=true" | tee -a "$OUT_DIR/noise-mode-m2-validation.txt"
  fi
elif [[ -n "$NOISE_MODE_SKIP_REASON" ]]; then
  {
    echo "noise_mode_m2_session_valid=false"
    echo "noise_mode_observed=not_observed"
    echo "noise_pattern_observed=false"
    echo "noise_instrumentation_result=SKIPPED"
    echo "noise_mode_diagnostic_status=SKIPPED_NON_FATAL"
    echo "noise_mode_diagnostic_nonfatal=true"
    echo "noise_mode_skip_reason=$NOISE_MODE_SKIP_REASON"
  } | tee "$OUT_DIR/noise-mode-m2-validation.txt"
fi
if [[ "$CONNECTED_SEEN" == "true" ]]; then
  echo "connection_state=connected-header-status-confirmed" | tee -a "$OUT_DIR/profile-import-result.txt"
elif [[ "$SSH_AUTH_FAILURE_AFTER_TRANSPORT" == "true" ]]; then
  echo "connection_state=ssh-authentication-failed-after-slowdns-transport" | tee -a "$OUT_DIR/profile-import-result.txt"
  echo "slowdns_transport_and_noise_exchange=app-reached-ssh-authentication" | tee -a "$OUT_DIR/profile-import-result.txt"
elif grep -Eiq 'WARN SlowDNS engine exited before connecting|SlowDNS belum merespons' "$APP_LOG_RAW" 2>/dev/null; then
  echo "connection_state=slowdns-engine-failed-before-connect" | tee -a "$OUT_DIR/profile-import-result.txt"
elif [[ "$HEADER_STATUS" == "Sambung Ulang" || "$HEADER_STATUS" == "Menghubungkan" || "$HEADER_STATUS" == "Connecting" ]]; then
  echo "connection_state=reconnecting-or-still-connecting" | tee -a "$OUT_DIR/profile-import-result.txt"
else
  echo "connection_state=no-connected-header-status" | tee -a "$OUT_DIR/profile-import-result.txt"
fi

# Stop the optional process monitor and transfer the exact public key only
# when the optional C parity probe requested it. Never upload the key material.
if [[ "${ENGINEB_CAPTURE_NATIVE_PROCESS_METADATA:-false}" == "true" ]]; then
  stop_process_monitor
  if adb_bounded 8 shell test -s /data/local/tmp/engineb-native-pubkey.raw >/dev/null 2>&1; then
    if adb_bounded 18 exec-out cat /data/local/tmp/engineb-native-pubkey.raw > "$RUNNER_TEMP/engineb-native-pubkey.txt" 2> "$OUT_DIR/native-pubkey-capture.stderr" &&
       [[ -s "$RUNNER_TEMP/engineb-native-pubkey.txt" ]]; then
      chmod 600 "$RUNNER_TEMP/engineb-native-pubkey.txt"
      echo "native_pubkey_capture=success" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
    else
      rm -f "$RUNNER_TEMP/engineb-native-pubkey.txt"
      echo "native_pubkey_capture=failed" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
    fi
  else
    echo "native_pubkey_capture=not_found" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
  fi
  adb_bounded 8 shell rm -f /data/local/tmp/engineb-native-pubkey.raw >/dev/null 2>&1 || true
else
  echo "native_pubkey_capture=skipped_not_requested" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
fi

# This activity dump is optional post-connect context; never let it block key capture.
adb_bounded 12 shell dumpsys activity activities 2>&1 |
  grep -E 'mResumedActivity|topResumedActivity|ResumedActivity' > "$OUT_DIR/resumed-activity.txt" || true
if [[ "$CONNECTED_SEEN" == "true" ]]; then
  # Capture the completed handshake, then disconnect the app before stopping
  # tcpdump. The Connect control becomes Putuskan/Disconnect under this state.
  echo "disconnect_after_connected=begin"
  if ui_tap id connectButton connection-state; then
    echo "disconnect_after_connected_button_pressed=true"
  else
    echo "disconnect_after_connected_button_pressed=false"
  fi
  sleep 2
  ui_snapshot after-connected-disconnect || true
  capture_internal_log after-connected-disconnect || true
  python3 - "$OUT_DIR/after-connected-disconnect.xml" <<'PY'
import sys, xml.etree.ElementTree as ET
try:
    root = ET.parse(sys.argv[1]).getroot()
except Exception:
    print("disconnect_ui_status=unavailable")
    raise SystemExit(0)
values = {}
for node in root.iter("node"):
    rid = node.attrib.get("resource-id", "")
    if rid.endswith("/headerStatusText"):
        values["header"] = node.attrib.get("text", "").strip()
    elif rid.endswith("/connectButton"):
        values["button"] = node.attrib.get("text", "").strip()
print("disconnect_header_status=" + values.get("header", "unavailable"))
print("disconnect_button_label=" + values.get("button", "unavailable"))
PY
else
  echo "disconnect_after_connected=not_applicable"
fi
sleep 2
stop_capture
finalize_diagnostics
if grep -Eiq 'CANNOT LINK EXECUTABLE.*libdnstt\.so|liblog\.so.*EM_X86_64.*EM_AARCH64' "$OUT_DIR/logcat-redacted.txt" 2>/dev/null; then
  echo "native_exec_failure=wrong_abi_or_linker" | tee -a "$OUT_DIR/profile-import-result.txt"
else
  echo "native_exec_failure=not_detected_in_logcat" | tee -a "$OUT_DIR/profile-import-result.txt"
fi
if grep -Eiq 'WARN SlowDNS engine exited before connecting|SlowDNS belum merespons' "$APP_LOG_RAW" 2>/dev/null; then
  echo "slowdns_engine_failure=confirmed_before_dns_carrier" | tee -a "$OUT_DIR/profile-import-result.txt"
fi
SLOWDNS_SEEN=false
if [[ -f "$OUT_DIR/engineb-android-qemu-dns.pcap" ]]; then
  tcpdump -nn -r "$OUT_DIR/engineb-android-qemu-dns.pcap" > "$OUT_DIR/pcap-decoded.txt" 2>&1 || true
  if grep -Fqi "$SLOWDNS_NS" "$OUT_DIR/pcap-decoded.txt"; then
    SLOWDNS_SEEN=true
    echo "slowdns_nameserver_seen_in_pcap=true" | tee -a "$OUT_DIR/profile-import-result.txt"
  else
    echo "slowdns_nameserver_seen_in_pcap=false" | tee -a "$OUT_DIR/profile-import-result.txt"
  fi
else
  echo "slowdns_nameserver_seen_in_pcap=false" | tee -a "$OUT_DIR/profile-import-result.txt"
fi
echo "Integrated native backup import and Android DNS test completed."
if [[ "$SLOWDNS_SEEN" != "true" ]]; then
  echo "::warning::No packet containing the profile SlowDNS suffix was observed. The uploaded artifact still records whether the app failed before starting the DNS carrier."
  echo "capture_result=no_slowdns_name_observed"
  exit 0
fi
if [[ "$CONNECTED_SEEN" == "true" ]]; then
  echo "capture_result=slowdns_traffic_and_connected_indicator"
elif [[ "$SSH_AUTH_FAILURE_AFTER_TRANSPORT" == "true" ]]; then
  echo "capture_result=slowdns_transport_reached_ssh_authentication"
  echo "ssh_login_success_required_for_m2=false"
  echo "native_pubkey_capture_required_for_c_probe=true"
else
  echo "capture_result=slowdns_traffic_captured_without_connected_indicator"
  echo "ssh_login_success_required_for_m2=false"
fi
echo "android_handshake_capture=complete"
