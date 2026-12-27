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
CONFIG_REL="Slow-Dns-C/bansos5.1ftnl"
CONFIG_PATH="$GITHUB_WORKSPACE/$CONFIG_REL"
CONFIG_NAME="bansos5.1ftnl"
CONFIG_LABEL="bansos5"
SLOWDNS_NS="ns-sgt.vipreem.my.id"
ANDROID_CONFIG="/sdcard/Download/1FTunnel/$CONFIG_NAME"
CAPTURE_PID=""
LOGCAT_RAW="$RUNNER_TEMP/engineb-logcat.raw"
LOGCAT_DUMPED=false
APP_LOG_RAW="$RUNNER_TEMP/engineb-app-internal.raw"
SERIAL=""
PROCESS_MONITOR_PID=""
POSTMORTEM_COLLECTED=false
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

stop_capture() {
  stop_process_monitor
  if [[ -n "$CAPTURE_PID" ]]; then
    sudo kill -INT "$CAPTURE_PID" 2>/dev/null || true
    wait "$CAPTURE_PID" 2>/dev/null || true
    CAPTURE_PID=""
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
  adb -s "$SERIAL" shell uiautomator dump "$remote" > "$OUT_DIR/$tag-dump.txt" 2>&1 || return 1
  adb -s "$SERIAL" pull "$remote" "$raw" >/dev/null 2>&1 || return 1
  python3 - "$raw" "$OUT_DIR/$tag.xml" <<'PY'
import re, sys, xml.etree.ElementTree as ET
src, dst = sys.argv[1:]
tree = ET.parse(src)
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
  rm -f "$raw"
}

ui_find_center() {
  local mode="$1" needle="$2" tag="$3"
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
  else
    echo "app_log_options=all_logs_not_selectable"
    ui_snapshot log-options-unavailable || true
    adb -s "$SERIAL" shell input keyevent 4 >/dev/null 2>&1 || true
    return 0
  fi

  sleep 2
  ui_snapshot log-options-selected || true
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
      grep -E 'primaryCpuAbi=|secondaryCpuAbi=|nativeLibraryDir=|legacyNativeLibraryDir=|extractNativeLibs=' || true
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
  adb -s "$SERIAL" shell dumpsys activity services com.oneftunnel.app 2>&1 |
    python3 -c 'import re,sys; s=sys.stdin.read(); s=re.sub(r"(?i)(password|passwd|slowdnskey|authorization|access[_ -]?token)(\s*[:=]\s*)[^\s,;]+",r"\1\2[REDACTED]",s); sys.stdout.write(s)' > "$OUT_DIR/app-services-redacted.txt" || true
  adb -s "$SERIAL" shell dumpsys connectivity > "$RUNNER_TEMP/connectivity.raw" 2>&1 || true
  python3 - "$RUNNER_TEMP/connectivity.raw" "$OUT_DIR/connectivity-redacted.txt" <<'PY'
import re,sys
s=open(sys.argv[1],encoding="utf-8",errors="replace").read()
s=re.sub(r'(?i)(password|passwd|slowdnskey|authorization|access[_ -]?token)(\s*[:=]\s*)[^\s,;]+',r'\1\2[REDACTED]',s)
open(sys.argv[2],"w",encoding="utf-8").write(s)
PY
  rm -f "$RUNNER_TEMP/connectivity.raw"
  collect_postmortem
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
  adb -s "$SERIAL" shell dumpsys window windows 2>&1 |
    grep -E 'mCurrentFocus|mFocusedApp|Window #[0-9]+' > "$OUT_DIR/anr-window-focus.txt" || true
  adb -s "$SERIAL" shell dumpsys activity lastanr > "$OUT_DIR/android-last-anr.raw.txt" 2>&1 || true

  # Never press "Wait": it leaves the ANR dialog over the app and stalls UI capture.
  if grep -Fq 'android:id/aerr_close' "$OUT_DIR/anr-check.xml"; then
    ui_tap id 'android:id/aerr_close' anr-check || {
      adb -s "$SERIAL" shell input keyevent 4 >/dev/null 2>&1 || true
    }
  else
    adb -s "$SERIAL" shell input keyevent 4 >/dev/null 2>&1 || true
  fi
  sleep 3

  if [[ "$ANR_RECOVERY_COUNT" -gt 2 ]]; then
    echo "::error::Android ANR dialog reappeared more than twice; stop blind retries and preserve diagnostics."
    return 1
  fi

  # Close may have terminated the unresponsive app or launcher; relaunch the
  # app under test explicitly and let logcat retain the ANR/crash evidence.
  adb -s "$SERIAL" shell am force-stop com.google.android.apps.nexuslauncher >/dev/null 2>&1 || true
  adb -s "$SERIAL" shell am start -W -n com.oneftunnel.app/.MainActivity > "$OUT_DIR/app-after-anr-recovery.txt" 2>&1 || {
    echo "::error::1FTunnel could not relaunch after closing the Android ANR dialog."
    return 1
  }
  sleep 5
  ui_snapshot after-anr-recovery || true
  echo "android_anr_dialog_closed=true"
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
# Fallback for a slow settings-provider startup. The workflow also writes this
# as soon as ADB appears, before sys.boot_completed, to cover early Watchdog runs.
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
{
  echo "serial=$SERIAL"
  echo "android_release=$(adb -s "$SERIAL" shell getprop ro.build.version.release | tr -d '\r')"
  echo "sdk=$(adb -s "$SERIAL" shell getprop ro.build.version.sdk | tr -d '\r')"
  echo "abi_list=$(adb -s "$SERIAL" shell getprop ro.product.cpu.abilist | tr -d '\r')"
  echo "device=$(adb -s "$SERIAL" shell getprop ro.product.device | tr -d '\r')"
} | tee "$OUT_DIR/emulator-info.txt"

# Do not proceed on an x86_64 guest with an ARM translation layer. The
# Engine B child is a standalone AArch64 ELF; its Bionic linker must match.
GUEST_ABIS="$(adb -s "$SERIAL" shell getprop ro.product.cpu.abilist | tr -d '\r')"
GUEST_NATIVE_BRIDGE="$(adb -s "$SERIAL" shell getprop ro.dalvik.vm.native.bridge | tr -d '\r')"
{
  echo "guest_abi_list=$GUEST_ABIS"
  echo "guest_native_bridge=$GUEST_NATIVE_BRIDGE"
} | tee "$OUT_DIR/guest-abi-check.txt"
if [[ "$GUEST_ABIS" != *arm64-v8a* || "$GUEST_ABIS" == *x86_64* ]]; then
  echo "::error::The Android guest is not a native ARM64 system image."
  exit 21
fi
if [[ -n "$GUEST_NATIVE_BRIDGE" && "$GUEST_NATIVE_BRIDGE" != "0" ]]; then
  echo "::error::Unexpected Android native bridge in the ARM64 guest: $GUEST_NATIVE_BRIDGE"
  exit 21
fi
echo "native_arm64_guest_verified=true"

adb -s "$SERIAL" shell settings put global window_animation_scale 0
adb -s "$SERIAL" shell settings put global transition_animation_scale 0
adb -s "$SERIAL" shell settings put global animator_duration_scale 0

if [[ "$(uname -s)" == "Darwin" ]]; then
  CAPTURE_INTERFACE="$(route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}')"
  if [[ -z "$CAPTURE_INTERFACE" ]]; then
    echo "::error::Could not resolve the Apple Silicon runner's default network interface."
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
# virtual disk, matching Android 17 AdoptableHostTest. Do not attach -sdcard.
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
# SELinux labels that Android 17 denies to the regular adb shell UID (2000).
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
# Android 17 SELinux denies the unprivileged adb shell access to sysfs_loop and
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

# Require the Binder mount service and the emulated user volume to be ready.
# A volume state of "unmountable" is not ready; the previous loose filter
# incorrectly allowed emulated;0 unmountable to proceed into sm partition.
VOLUMES_READY=false
for attempt in $(seq 1 120); do
  MOUNT_SERVICE_CHECK="$(adb_bounded 15 shell service check mount 2>&1 | tr -d '\r' || true)"
  if grep -Eqi '^Service mount:[[:space:]]+found
ADOPT_UUID=""
ADOPT_VOLUME_ID=""
ADOPT_VOLUME_STATE=""
MOUNTED_STREAK=0
LAST_MOUNTED_VOLUME=""
LAST_MOUNTED_UUID=""
VOLUME_READY=false
VOLUME_QUERY_FAILURES=0

# Android 17's Disk::createPrivateVolume() already formats a newly-partitioned
# private volume internally (create -> format("auto") -> destroy -> create).
# Match CTS: never issue repeated "sm format" or "sm mount" commands. TCG may
# take several minutes for dm-crypt and filesystem initialization, so allow
# bounded 30-second queries and poll for up to six minutes.
for attempt in $(seq 1 180); do
  if ! adb_bounded 30 shell sm list-volumes private > "$OUT_DIR/adoptable-storage-volumes.txt" 2>&1; then
    echo "adoptable_storage_volume_query=failed attempt=$attempt"
    VOLUME_QUERY_FAILURES=$((VOLUME_QUERY_FAILURES + 1))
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
DF_ROW="$(printf '%s\n' "$DF_OUTPUT" | awk -v target="$MOUNT_POINT" '$NF == target && $2 ~ /^[0-9]+$/ { print; exit }')"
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


# Start the main activity directly; recover once if the Pixel launcher ANR blocks UI.
if ! adb -s "$SERIAL" shell am start -W -n com.oneftunnel.app/.MainActivity > "$OUT_DIR/app-first-launch.txt" 2>&1; then
  dismiss_android_anr
  adb -s "$SERIAL" shell am force-stop com.google.android.apps.nexuslauncher >/dev/null 2>&1 || true
  adb -s "$SERIAL" shell am start -W -n com.oneftunnel.app/.MainActivity > "$OUT_DIR/app-first-launch.txt" 2>&1 || { echo "::error::Could not launch 1FTunnel MainActivity."; exit 9; }
fi
sleep 5
dismiss_android_anr
ui_snapshot first-launch-window || true
if grep -Fq 'languageIndonesianButton' "$OUT_DIR/first-launch-window.xml" 2>/dev/null; then
  ui_tap id languageIndonesianButton first-launch-window
  sleep 4
  ui_snapshot after-language-selection || true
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
# 1FTunnel's APK resources reference Download/1FTunnel as its backup/import folder.
# Put the .1ftnl backup there, then import it through the app's Config UI.
adb -s "$SERIAL" shell mkdir -p "$(dirname "$ANDROID_CONFIG")"
adb -s "$SERIAL" push "$CONFIG_PATH" "$ANDROID_CONFIG" > "$OUT_DIR/config-push.txt"
adb -s "$SERIAL" shell chmod 644 "$ANDROID_CONFIG"
LOCAL_CONFIG_SHA="$(sha256sum "$CONFIG_PATH" | awk '{print $1}')"
REMOTE_CONFIG_SHA="$(adb -s "$SERIAL" shell sha256sum "$ANDROID_CONFIG" | awk '{print $1}' | tr -d '\r')"
if [[ "$LOCAL_CONFIG_SHA" != "$REMOTE_CONFIG_SHA" ]]; then echo "::error::Download staging file checksum mismatch."; exit 10; fi
echo "native_backup_staged_in_download_1ftunnel=true"
echo "native_backup_download_file_sha256_verified=true"

# Configure and clear Android ring buffers after adb root has restarted adbd.
# Dump them only after the connect attempt, avoiding a long-lived adb/logcat pipe.
adb -s "$SERIAL" wait-for-device
ADB_READY=false
for attempt in $(seq 1 30); do
  if adb -s "$SERIAL" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' | grep -qx "1"; then
    ADB_READY=true
    break
  fi
  sleep 1
done
if [[ "$ADB_READY" != "true" ]]; then echo "::error::adb shell did not recover after adb root."; exit 16; fi
adb -s "$SERIAL" shell id -u > "$OUT_DIR/adb-shell-ready.txt" 2>&1 || { echo "::error::adb shell is not ready after root."; exit 16; }
adb -s "$SERIAL" shell logcat -G 16M > "$OUT_DIR/logcat-buffer-size.txt" 2>&1 || true
adb -s "$SERIAL" shell logcat -b all -c > "$OUT_DIR/logcat-clear.txt" 2>&1 || { echo "::error::Could not clear Android log buffers."; exit 16; }
LOGCAT_DUMPED=false
echo "android_logcat_capture=all_buffers_ringbuffer_16m"
adb -s "$SERIAL" shell pidof com.oneftunnel.app > "$OUT_DIR/engineb-app-pid.txt" 2>/dev/null || true

# Import through the supported in-app path: Config > Import File.
# The prior explicit MainActivity VIEW intent only returned to Home and never
# populated the config list.
ui_tap id nav_config after-language-selection || ui_tap id nav_config first-launch-window || {
  echo "::error::Could not open the Config tab."
  exit 19
}
sleep 2
ui_snapshot config-before-import || true

# Config actions are collapsed by default on the Home/Config UI. Expand this
# section before expecting the Import File control to be present in the tree.
if ! grep -Fq 'importFileButton' "$OUT_DIR/config-before-import.xml" 2>/dev/null; then
  if grep -Fq 'configActionsToggleButton' "$OUT_DIR/config-before-import.xml" 2>/dev/null; then
    ui_tap id configActionsToggleButton config-before-import || {
      echo "::error::Could not expand Config actions."
      exit 19
    }
    sleep 2
    ui_snapshot config-actions-expanded || true
  fi
fi

IMPORT_ACTIONS_TAG="config-actions-expanded"
if [[ ! -f "$OUT_DIR/config-actions-expanded.xml" ]]; then
  IMPORT_ACTIONS_TAG="config-before-import"
fi
if ! grep -Fq 'importFileButton' "$OUT_DIR/$IMPORT_ACTIONS_TAG.xml" 2>/dev/null; then
  echo "::error::Import File control remains unavailable after expanding Config actions."
  exit 19
fi
ui_tap id importFileButton "$IMPORT_ACTIONS_TAG" || {
  echo "::error::Could not open the in-app Import File picker."
  exit 19
}
sleep 3
ui_snapshot import-file-picker || true
PICKER_TAG="import-file-picker"

# DocumentsUI may start in Recent or open its roots list directly.
if ui_tap_text_node "Downloads" "$PICKER_TAG" || ui_tap_text_node "Download" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-downloads || true
  PICKER_TAG="import-downloads"
elif ui_tap contains "roots" "$PICKER_TAG" ||
     ui_tap contains "navigation" "$PICKER_TAG" ||
     ui_tap label "Browse" "$PICKER_TAG" ||
     ui_tap label "Jelajahi" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-picker-roots || true
  PICKER_TAG="import-picker-roots"
  if ui_tap_text_node "Downloads" "$PICKER_TAG" || ui_tap_text_node "Download" "$PICKER_TAG"; then
    sleep 2
    ui_snapshot import-downloads || true
    PICKER_TAG="import-downloads"
  fi
fi

# Open the app-specific backup folder where the native .1ftnl file was staged.
if ui_tap_text_node "1FTunnel" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-download-1ftunnel || true
  PICKER_TAG="import-download-1ftunnel"
fi
if ! ui_tap_text_node "$CONFIG_NAME" "$PICKER_TAG"; then
  echo "config_import_state=backup_not_selectable_in_document_picker" | tee "$OUT_DIR/profile-import-result.txt"
  echo "::error::The in-app document picker did not expose the staged .1ftnl backup."
  exit 20
fi
sleep 5
ui_snapshot import-file-selected || true

# A provider may require a separate Open/Choose confirmation after row selection.
if ui_tap label "Open" import-file-selected || ui_tap label "Buka" import-file-selected || ui_tap label "Pilih" import-file-selected; then
  sleep 6
  ui_snapshot native-backup-import-result || true
else
  cp "$OUT_DIR/import-file-selected.xml" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null || true
fi

dismiss_android_anr
if grep -Eiq 'Import password is required|password required|kata sandi|masukkan password|kata sandi impor' "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
  echo "config_import_state=password_required" | tee "$OUT_DIR/profile-import-result.txt"
  echo "::error::The native backup requires an import password."
  exit 12
fi

# Confirm an app-level Import/Restore dialog, if the app presents one.
for action_label in Import Impor Restore Pulihkan; do
  if ! grep -Fq "$CONFIG_LABEL" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
    if ui_tap contains "$action_label" native-backup-import-result; then
      sleep 4
      ui_snapshot native-backup-import-result || true
    fi
  fi
done

PROFILE_READY_TAG=""
if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
  PROFILE_READY_TAG="native-backup-import-result"
else
  ui_snapshot config-after-import || true
  if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/config-after-import.xml" 2>/dev/null; then
    PROFILE_READY_TAG="config-after-import"
  else
    ui_tap id nav_home config-after-import || true
    sleep 2
    ui_snapshot home-after-import || true
    if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/home-after-import.xml" 2>/dev/null; then
      PROFILE_READY_TAG="home-after-import"
    else
      if ui_tap id configSpinner home-after-import; then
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
fi

if [[ -z "$PROFILE_READY_TAG" ]]; then
  echo "config_import_state=profile_not_found_in_app_storage" | tee "$OUT_DIR/profile-import-result.txt"
  echo "connect_skipped=import_not_confirmed" | tee -a "$OUT_DIR/profile-import-result.txt"
  exit 13
fi
echo "config_import_state=profile_persisted_and_selectable" | tee "$OUT_DIR/profile-import-result.txt"

ui_tap id nav_home "$PROFILE_READY_TAG" || true
sleep 2
ui_snapshot home-before-connect || true
SELECTED_TAG="home-before-connect"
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

# Turn on every entry in the app's own Log panel and remove startup-only lines.
enable_verbose_app_logs "$SELECTED_TAG"
capture_internal_log pre-connect-log || true
ui_snapshot before-clear-logs || true
ui_tap id clearLogsButton before-clear-logs || true
sleep 1
capture_internal_log app-log-cleared || true
ui_snapshot ready-to-connect || true

# Observe the exact app-launched subprocess and its mappings; do not invoke libdnstt.so
# with guessed arguments or a different SELinux/environment context.
start_native_process_monitor
ui_tap id connectButton ready-to-connect
echo "connect_button_pressed=true" | tee -a "$OUT_DIR/profile-import-result.txt"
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
for attempt in $(seq 1 12); do
  sleep 5
  capture_internal_log "connection-live-$attempt" || true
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
    if ! grep -Eiq 'WARN SlowDNS engine exited before connecting|SlowDNS belum merespons' "$APP_LOG_RAW" 2>/dev/null; then
      CONNECTED_SEEN=true
      break
    fi
  fi
done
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
if [[ "$CONNECTED_SEEN" == "true" ]]; then
  echo "connection_state=connected-header-status-confirmed" | tee -a "$OUT_DIR/profile-import-result.txt"
elif grep -Eiq 'WARN SlowDNS engine exited before connecting|SlowDNS belum merespons' "$APP_LOG_RAW" 2>/dev/null; then
  echo "connection_state=slowdns-engine-failed-before-connect" | tee -a "$OUT_DIR/profile-import-result.txt"
elif [[ "$HEADER_STATUS" == "Sambung Ulang" || "$HEADER_STATUS" == "Menghubungkan" || "$HEADER_STATUS" == "Connecting" ]]; then
  echo "connection_state=reconnecting-or-still-connecting" | tee -a "$OUT_DIR/profile-import-result.txt"
else
  echo "connection_state=no-connected-header-status" | tee -a "$OUT_DIR/profile-import-result.txt"
fi

adb -s "$SERIAL" shell dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity|ResumedActivity' > "$OUT_DIR/resumed-activity.txt" || true
sleep 3
stop_capture
# Pull the exact pubkey to a private runner-temp file for the native ARM64 job.
# It is intentionally outside OUT_DIR, so upload-artifact cannot expose it.
if adb -s "$SERIAL" shell test -s /data/local/tmp/engineb-native-pubkey.raw >/dev/null 2>&1; then
  if adb -s "$SERIAL" exec-out cat /data/local/tmp/engineb-native-pubkey.raw > "$RUNNER_TEMP/engineb-native-pubkey.txt" 2> "$OUT_DIR/native-pubkey-capture.stderr"; then
    chmod 600 "$RUNNER_TEMP/engineb-native-pubkey.txt"
    echo "native_pubkey_capture=success" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
  else
    rm -f "$RUNNER_TEMP/engineb-native-pubkey.txt"
    echo "native_pubkey_capture=failed" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
  fi
else
  echo "native_pubkey_capture=not_found" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
fi
adb -s "$SERIAL" shell rm -f /data/local/tmp/engineb-native-pubkey.raw >/dev/null 2>&1 || true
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
else
  echo "capture_result=slowdns_traffic_captured_without_connected_indicator"
  echo "ssh_login_success_required_for_m2=false"
fi
echo "android_handshake_capture=complete"
 <<< "$MOUNT_SERVICE_CHECK" &&
     adb_bounded 20 shell sm list-volumes all > "$OUT_DIR/adoptable-storage-prepartition-volumes.txt" 2>&1; then
    tr -d '\r' < "$OUT_DIR/adoptable-storage-prepartition-volumes.txt" > "$OUT_DIR/adoptable-storage-prepartition-volumes.clean.txt"
    if ! grep -Eqi '(^|[[:space:]])(checking|ejecting|unmountable)([[:space:]]|$)' "$OUT_DIR/adoptable-storage-prepartition-volumes.clean.txt" &&
       grep -Eqi '^emulated;0[[:space:]]+mounted([[:space:]]|$)' "$OUT_DIR/adoptable-storage-prepartition-volumes.clean.txt"; then
      VOLUMES_READY=true
      break
    fi
  fi
  if (( attempt % 15 == 0 )); then
    echo "adoptable_storage_prepartition_wait_attempt=$attempt"
    echo "adoptable_storage_mount_service=$MOUNT_SERVICE_CHECK"
    cat "$OUT_DIR/adoptable-storage-prepartition-volumes.clean.txt" 2>/dev/null || true
  fi
  sleep 2
done
if [[ "$VOLUMES_READY" != "true" ]]; then
  echo "adoptable_storage_prepartition_volumes_ready=false"
  collect_adoptable_disk_diagnostics
  echo "::error::Android mount service or emulated storage was not ready before private partitioning."
  exit 17
fi
echo "adoptable_storage_prepartition_volumes_ready=true"

# Android may restart system_server under TCG while storage is initializing.
# Never blindly partition twice: first check whether vold already created this
# disk's private volume, and retry only after the Binder service has recovered.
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
  if ! grep -Eqi '^Service mount:[[:space:]]+found
ADOPT_UUID=""
ADOPT_VOLUME_ID=""
ADOPT_VOLUME_STATE=""
MOUNTED_STREAK=0
LAST_MOUNTED_VOLUME=""
LAST_MOUNTED_UUID=""
VOLUME_READY=false
VOLUME_QUERY_FAILURES=0

# Android 17's Disk::createPrivateVolume() already formats a newly-partitioned
# private volume internally (create -> format("auto") -> destroy -> create).
# Match CTS: never issue repeated "sm format" or "sm mount" commands. TCG may
# take several minutes for dm-crypt and filesystem initialization, so allow
# bounded 30-second queries and poll for up to six minutes.
for attempt in $(seq 1 180); do
  if ! adb_bounded 30 shell sm list-volumes private > "$OUT_DIR/adoptable-storage-volumes.txt" 2>&1; then
    echo "adoptable_storage_volume_query=failed attempt=$attempt"
    VOLUME_QUERY_FAILURES=$((VOLUME_QUERY_FAILURES + 1))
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
DF_ROW="$(printf '%s\n' "$DF_OUTPUT" | awk -v target="$MOUNT_POINT" '$NF == target && $2 ~ /^[0-9]+$/ { print; exit }')"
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


# Start the main activity directly; recover once if the Pixel launcher ANR blocks UI.
if ! adb -s "$SERIAL" shell am start -W -n com.oneftunnel.app/.MainActivity > "$OUT_DIR/app-first-launch.txt" 2>&1; then
  dismiss_android_anr
  adb -s "$SERIAL" shell am force-stop com.google.android.apps.nexuslauncher >/dev/null 2>&1 || true
  adb -s "$SERIAL" shell am start -W -n com.oneftunnel.app/.MainActivity > "$OUT_DIR/app-first-launch.txt" 2>&1 || { echo "::error::Could not launch 1FTunnel MainActivity."; exit 9; }
fi
sleep 5
dismiss_android_anr
ui_snapshot first-launch-window || true
if grep -Fq 'languageIndonesianButton' "$OUT_DIR/first-launch-window.xml" 2>/dev/null; then
  ui_tap id languageIndonesianButton first-launch-window
  sleep 4
  ui_snapshot after-language-selection || true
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
# 1FTunnel's APK resources reference Download/1FTunnel as its backup/import folder.
# Put the .1ftnl backup there, then import it through the app's Config UI.
adb -s "$SERIAL" shell mkdir -p "$(dirname "$ANDROID_CONFIG")"
adb -s "$SERIAL" push "$CONFIG_PATH" "$ANDROID_CONFIG" > "$OUT_DIR/config-push.txt"
adb -s "$SERIAL" shell chmod 644 "$ANDROID_CONFIG"
LOCAL_CONFIG_SHA="$(sha256sum "$CONFIG_PATH" | awk '{print $1}')"
REMOTE_CONFIG_SHA="$(adb -s "$SERIAL" shell sha256sum "$ANDROID_CONFIG" | awk '{print $1}' | tr -d '\r')"
if [[ "$LOCAL_CONFIG_SHA" != "$REMOTE_CONFIG_SHA" ]]; then echo "::error::Download staging file checksum mismatch."; exit 10; fi
echo "native_backup_staged_in_download_1ftunnel=true"
echo "native_backup_download_file_sha256_verified=true"

# Configure and clear Android ring buffers after adb root has restarted adbd.
# Dump them only after the connect attempt, avoiding a long-lived adb/logcat pipe.
adb -s "$SERIAL" wait-for-device
ADB_READY=false
for attempt in $(seq 1 30); do
  if adb -s "$SERIAL" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' | grep -qx "1"; then
    ADB_READY=true
    break
  fi
  sleep 1
done
if [[ "$ADB_READY" != "true" ]]; then echo "::error::adb shell did not recover after adb root."; exit 16; fi
adb -s "$SERIAL" shell id -u > "$OUT_DIR/adb-shell-ready.txt" 2>&1 || { echo "::error::adb shell is not ready after root."; exit 16; }
adb -s "$SERIAL" shell logcat -G 16M > "$OUT_DIR/logcat-buffer-size.txt" 2>&1 || true
adb -s "$SERIAL" shell logcat -b all -c > "$OUT_DIR/logcat-clear.txt" 2>&1 || { echo "::error::Could not clear Android log buffers."; exit 16; }
LOGCAT_DUMPED=false
echo "android_logcat_capture=all_buffers_ringbuffer_16m"
adb -s "$SERIAL" shell pidof com.oneftunnel.app > "$OUT_DIR/engineb-app-pid.txt" 2>/dev/null || true

# Import through the supported in-app path: Config > Import File.
# The prior explicit MainActivity VIEW intent only returned to Home and never
# populated the config list.
ui_tap id nav_config after-language-selection || ui_tap id nav_config first-launch-window || {
  echo "::error::Could not open the Config tab."
  exit 19
}
sleep 2
ui_snapshot config-before-import || true

# Config actions are collapsed by default on the Home/Config UI. Expand this
# section before expecting the Import File control to be present in the tree.
if ! grep -Fq 'importFileButton' "$OUT_DIR/config-before-import.xml" 2>/dev/null; then
  if grep -Fq 'configActionsToggleButton' "$OUT_DIR/config-before-import.xml" 2>/dev/null; then
    ui_tap id configActionsToggleButton config-before-import || {
      echo "::error::Could not expand Config actions."
      exit 19
    }
    sleep 2
    ui_snapshot config-actions-expanded || true
  fi
fi

IMPORT_ACTIONS_TAG="config-actions-expanded"
if [[ ! -f "$OUT_DIR/config-actions-expanded.xml" ]]; then
  IMPORT_ACTIONS_TAG="config-before-import"
fi
if ! grep -Fq 'importFileButton' "$OUT_DIR/$IMPORT_ACTIONS_TAG.xml" 2>/dev/null; then
  echo "::error::Import File control remains unavailable after expanding Config actions."
  exit 19
fi
ui_tap id importFileButton "$IMPORT_ACTIONS_TAG" || {
  echo "::error::Could not open the in-app Import File picker."
  exit 19
}
sleep 3
ui_snapshot import-file-picker || true
PICKER_TAG="import-file-picker"

# DocumentsUI may start in Recent or open its roots list directly.
if ui_tap_text_node "Downloads" "$PICKER_TAG" || ui_tap_text_node "Download" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-downloads || true
  PICKER_TAG="import-downloads"
elif ui_tap contains "roots" "$PICKER_TAG" ||
     ui_tap contains "navigation" "$PICKER_TAG" ||
     ui_tap label "Browse" "$PICKER_TAG" ||
     ui_tap label "Jelajahi" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-picker-roots || true
  PICKER_TAG="import-picker-roots"
  if ui_tap_text_node "Downloads" "$PICKER_TAG" || ui_tap_text_node "Download" "$PICKER_TAG"; then
    sleep 2
    ui_snapshot import-downloads || true
    PICKER_TAG="import-downloads"
  fi
fi

# Open the app-specific backup folder where the native .1ftnl file was staged.
if ui_tap_text_node "1FTunnel" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-download-1ftunnel || true
  PICKER_TAG="import-download-1ftunnel"
fi
if ! ui_tap_text_node "$CONFIG_NAME" "$PICKER_TAG"; then
  echo "config_import_state=backup_not_selectable_in_document_picker" | tee "$OUT_DIR/profile-import-result.txt"
  echo "::error::The in-app document picker did not expose the staged .1ftnl backup."
  exit 20
fi
sleep 5
ui_snapshot import-file-selected || true

# A provider may require a separate Open/Choose confirmation after row selection.
if ui_tap label "Open" import-file-selected || ui_tap label "Buka" import-file-selected || ui_tap label "Pilih" import-file-selected; then
  sleep 6
  ui_snapshot native-backup-import-result || true
else
  cp "$OUT_DIR/import-file-selected.xml" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null || true
fi

dismiss_android_anr
if grep -Eiq 'Import password is required|password required|kata sandi|masukkan password|kata sandi impor' "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
  echo "config_import_state=password_required" | tee "$OUT_DIR/profile-import-result.txt"
  echo "::error::The native backup requires an import password."
  exit 12
fi

# Confirm an app-level Import/Restore dialog, if the app presents one.
for action_label in Import Impor Restore Pulihkan; do
  if ! grep -Fq "$CONFIG_LABEL" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
    if ui_tap contains "$action_label" native-backup-import-result; then
      sleep 4
      ui_snapshot native-backup-import-result || true
    fi
  fi
done

PROFILE_READY_TAG=""
if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
  PROFILE_READY_TAG="native-backup-import-result"
else
  ui_snapshot config-after-import || true
  if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/config-after-import.xml" 2>/dev/null; then
    PROFILE_READY_TAG="config-after-import"
  else
    ui_tap id nav_home config-after-import || true
    sleep 2
    ui_snapshot home-after-import || true
    if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/home-after-import.xml" 2>/dev/null; then
      PROFILE_READY_TAG="home-after-import"
    else
      if ui_tap id configSpinner home-after-import; then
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
fi

if [[ -z "$PROFILE_READY_TAG" ]]; then
  echo "config_import_state=profile_not_found_in_app_storage" | tee "$OUT_DIR/profile-import-result.txt"
  echo "connect_skipped=import_not_confirmed" | tee -a "$OUT_DIR/profile-import-result.txt"
  exit 13
fi
echo "config_import_state=profile_persisted_and_selectable" | tee "$OUT_DIR/profile-import-result.txt"

ui_tap id nav_home "$PROFILE_READY_TAG" || true
sleep 2
ui_snapshot home-before-connect || true
SELECTED_TAG="home-before-connect"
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

# Turn on every entry in the app's own Log panel and remove startup-only lines.
enable_verbose_app_logs "$SELECTED_TAG"
capture_internal_log pre-connect-log || true
ui_snapshot before-clear-logs || true
ui_tap id clearLogsButton before-clear-logs || true
sleep 1
capture_internal_log app-log-cleared || true
ui_snapshot ready-to-connect || true

# Observe the exact app-launched subprocess and its mappings; do not invoke libdnstt.so
# with guessed arguments or a different SELinux/environment context.
start_native_process_monitor
ui_tap id connectButton ready-to-connect
echo "connect_button_pressed=true" | tee -a "$OUT_DIR/profile-import-result.txt"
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
for attempt in $(seq 1 12); do
  sleep 5
  capture_internal_log "connection-live-$attempt" || true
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
    if ! grep -Eiq 'WARN SlowDNS engine exited before connecting|SlowDNS belum merespons' "$APP_LOG_RAW" 2>/dev/null; then
      CONNECTED_SEEN=true
      break
    fi
  fi
done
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
if [[ "$CONNECTED_SEEN" == "true" ]]; then
  echo "connection_state=connected-header-status-confirmed" | tee -a "$OUT_DIR/profile-import-result.txt"
elif grep -Eiq 'WARN SlowDNS engine exited before connecting|SlowDNS belum merespons' "$APP_LOG_RAW" 2>/dev/null; then
  echo "connection_state=slowdns-engine-failed-before-connect" | tee -a "$OUT_DIR/profile-import-result.txt"
elif [[ "$HEADER_STATUS" == "Sambung Ulang" || "$HEADER_STATUS" == "Menghubungkan" || "$HEADER_STATUS" == "Connecting" ]]; then
  echo "connection_state=reconnecting-or-still-connecting" | tee -a "$OUT_DIR/profile-import-result.txt"
else
  echo "connection_state=no-connected-header-status" | tee -a "$OUT_DIR/profile-import-result.txt"
fi

adb -s "$SERIAL" shell dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity|ResumedActivity' > "$OUT_DIR/resumed-activity.txt" || true
sleep 3
stop_capture
# Pull the exact pubkey to a private runner-temp file for the native ARM64 job.
# It is intentionally outside OUT_DIR, so upload-artifact cannot expose it.
if adb -s "$SERIAL" shell test -s /data/local/tmp/engineb-native-pubkey.raw >/dev/null 2>&1; then
  if adb -s "$SERIAL" exec-out cat /data/local/tmp/engineb-native-pubkey.raw > "$RUNNER_TEMP/engineb-native-pubkey.txt" 2> "$OUT_DIR/native-pubkey-capture.stderr"; then
    chmod 600 "$RUNNER_TEMP/engineb-native-pubkey.txt"
    echo "native_pubkey_capture=success" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
  else
    rm -f "$RUNNER_TEMP/engineb-native-pubkey.txt"
    echo "native_pubkey_capture=failed" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
  fi
else
  echo "native_pubkey_capture=not_found" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
fi
adb -s "$SERIAL" shell rm -f /data/local/tmp/engineb-native-pubkey.raw >/dev/null 2>&1 || true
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
else
  echo "capture_result=slowdns_traffic_captured_without_connected_indicator"
  echo "ssh_login_success_required_for_m2=false"
fi
echo "android_handshake_capture=complete"
 <<< "$MOUNT_SERVICE_CHECK"; then
    echo "adoptable_storage_partition_mount_service_not_ready=true"
  else
    if adb_bounded 300 shell sm partition "$ADOPT_DISK" private > "$OUT_DIR/adoptable-storage-partition.txt" 2>&1 &&
       ! grep -Eqi '^(Error:|Exception|java\.lang\.)' "$OUT_DIR/adoptable-storage-partition.txt"; then
      PARTITION_OK=true
      echo "adoptable_storage_partition_attempt=$partition_attempt success"
      break
    fi
  fi

  echo "adoptable_storage_partition_attempt=$partition_attempt failed"
  cat "$OUT_DIR/adoptable-storage-partition.txt" >&2 2>/dev/null || true

  # The Binder RemoteException may mean a completed partition was interrupted
  # only at reply time. Check for the private volume before any retry.
  if adb_bounded 20 shell sm list-volumes private > "$OUT_DIR/adoptable-storage-private-volumes-after-partition-error.txt" 2>&1; then
    PRIVATE_VOLUMES_OUTPUT="$(tr -d '\r' < "$OUT_DIR/adoptable-storage-private-volumes-after-partition-error.txt")"
    if grep -Eq "^private:$ADOPT_MAJOR," <<< "$PRIVATE_VOLUMES_OUTPUT"; then
      echo "adoptable_storage_partition_created_despite_reply_error=true"
      PARTITION_OK=true
      break
    fi
  fi

  if ! grep -Eqi 'Failed to find running mount service|DeadObjectException|service died|RemoteException|Binder transaction failed' "$OUT_DIR/adoptable-storage-partition.txt" &&
     grep -Eqi '^Service mount:[[:space:]]+found
ADOPT_UUID=""
ADOPT_VOLUME_ID=""
ADOPT_VOLUME_STATE=""
MOUNTED_STREAK=0
LAST_MOUNTED_VOLUME=""
LAST_MOUNTED_UUID=""
VOLUME_READY=false
VOLUME_QUERY_FAILURES=0

# Android 17's Disk::createPrivateVolume() already formats a newly-partitioned
# private volume internally (create -> format("auto") -> destroy -> create).
# Match CTS: never issue repeated "sm format" or "sm mount" commands. TCG may
# take several minutes for dm-crypt and filesystem initialization, so allow
# bounded 30-second queries and poll for up to six minutes.
for attempt in $(seq 1 180); do
  if ! adb_bounded 30 shell sm list-volumes private > "$OUT_DIR/adoptable-storage-volumes.txt" 2>&1; then
    echo "adoptable_storage_volume_query=failed attempt=$attempt"
    VOLUME_QUERY_FAILURES=$((VOLUME_QUERY_FAILURES + 1))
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
DF_ROW="$(printf '%s\n' "$DF_OUTPUT" | awk -v target="$MOUNT_POINT" '$NF == target && $2 ~ /^[0-9]+$/ { print; exit }')"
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


# Start the main activity directly; recover once if the Pixel launcher ANR blocks UI.
if ! adb -s "$SERIAL" shell am start -W -n com.oneftunnel.app/.MainActivity > "$OUT_DIR/app-first-launch.txt" 2>&1; then
  dismiss_android_anr
  adb -s "$SERIAL" shell am force-stop com.google.android.apps.nexuslauncher >/dev/null 2>&1 || true
  adb -s "$SERIAL" shell am start -W -n com.oneftunnel.app/.MainActivity > "$OUT_DIR/app-first-launch.txt" 2>&1 || { echo "::error::Could not launch 1FTunnel MainActivity."; exit 9; }
fi
sleep 5
dismiss_android_anr
ui_snapshot first-launch-window || true
if grep -Fq 'languageIndonesianButton' "$OUT_DIR/first-launch-window.xml" 2>/dev/null; then
  ui_tap id languageIndonesianButton first-launch-window
  sleep 4
  ui_snapshot after-language-selection || true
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
# 1FTunnel's APK resources reference Download/1FTunnel as its backup/import folder.
# Put the .1ftnl backup there, then import it through the app's Config UI.
adb -s "$SERIAL" shell mkdir -p "$(dirname "$ANDROID_CONFIG")"
adb -s "$SERIAL" push "$CONFIG_PATH" "$ANDROID_CONFIG" > "$OUT_DIR/config-push.txt"
adb -s "$SERIAL" shell chmod 644 "$ANDROID_CONFIG"
LOCAL_CONFIG_SHA="$(sha256sum "$CONFIG_PATH" | awk '{print $1}')"
REMOTE_CONFIG_SHA="$(adb -s "$SERIAL" shell sha256sum "$ANDROID_CONFIG" | awk '{print $1}' | tr -d '\r')"
if [[ "$LOCAL_CONFIG_SHA" != "$REMOTE_CONFIG_SHA" ]]; then echo "::error::Download staging file checksum mismatch."; exit 10; fi
echo "native_backup_staged_in_download_1ftunnel=true"
echo "native_backup_download_file_sha256_verified=true"

# Configure and clear Android ring buffers after adb root has restarted adbd.
# Dump them only after the connect attempt, avoiding a long-lived adb/logcat pipe.
adb -s "$SERIAL" wait-for-device
ADB_READY=false
for attempt in $(seq 1 30); do
  if adb -s "$SERIAL" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' | grep -qx "1"; then
    ADB_READY=true
    break
  fi
  sleep 1
done
if [[ "$ADB_READY" != "true" ]]; then echo "::error::adb shell did not recover after adb root."; exit 16; fi
adb -s "$SERIAL" shell id -u > "$OUT_DIR/adb-shell-ready.txt" 2>&1 || { echo "::error::adb shell is not ready after root."; exit 16; }
adb -s "$SERIAL" shell logcat -G 16M > "$OUT_DIR/logcat-buffer-size.txt" 2>&1 || true
adb -s "$SERIAL" shell logcat -b all -c > "$OUT_DIR/logcat-clear.txt" 2>&1 || { echo "::error::Could not clear Android log buffers."; exit 16; }
LOGCAT_DUMPED=false
echo "android_logcat_capture=all_buffers_ringbuffer_16m"
adb -s "$SERIAL" shell pidof com.oneftunnel.app > "$OUT_DIR/engineb-app-pid.txt" 2>/dev/null || true

# Import through the supported in-app path: Config > Import File.
# The prior explicit MainActivity VIEW intent only returned to Home and never
# populated the config list.
ui_tap id nav_config after-language-selection || ui_tap id nav_config first-launch-window || {
  echo "::error::Could not open the Config tab."
  exit 19
}
sleep 2
ui_snapshot config-before-import || true

# Config actions are collapsed by default on the Home/Config UI. Expand this
# section before expecting the Import File control to be present in the tree.
if ! grep -Fq 'importFileButton' "$OUT_DIR/config-before-import.xml" 2>/dev/null; then
  if grep -Fq 'configActionsToggleButton' "$OUT_DIR/config-before-import.xml" 2>/dev/null; then
    ui_tap id configActionsToggleButton config-before-import || {
      echo "::error::Could not expand Config actions."
      exit 19
    }
    sleep 2
    ui_snapshot config-actions-expanded || true
  fi
fi

IMPORT_ACTIONS_TAG="config-actions-expanded"
if [[ ! -f "$OUT_DIR/config-actions-expanded.xml" ]]; then
  IMPORT_ACTIONS_TAG="config-before-import"
fi
if ! grep -Fq 'importFileButton' "$OUT_DIR/$IMPORT_ACTIONS_TAG.xml" 2>/dev/null; then
  echo "::error::Import File control remains unavailable after expanding Config actions."
  exit 19
fi
ui_tap id importFileButton "$IMPORT_ACTIONS_TAG" || {
  echo "::error::Could not open the in-app Import File picker."
  exit 19
}
sleep 3
ui_snapshot import-file-picker || true
PICKER_TAG="import-file-picker"

# DocumentsUI may start in Recent or open its roots list directly.
if ui_tap_text_node "Downloads" "$PICKER_TAG" || ui_tap_text_node "Download" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-downloads || true
  PICKER_TAG="import-downloads"
elif ui_tap contains "roots" "$PICKER_TAG" ||
     ui_tap contains "navigation" "$PICKER_TAG" ||
     ui_tap label "Browse" "$PICKER_TAG" ||
     ui_tap label "Jelajahi" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-picker-roots || true
  PICKER_TAG="import-picker-roots"
  if ui_tap_text_node "Downloads" "$PICKER_TAG" || ui_tap_text_node "Download" "$PICKER_TAG"; then
    sleep 2
    ui_snapshot import-downloads || true
    PICKER_TAG="import-downloads"
  fi
fi

# Open the app-specific backup folder where the native .1ftnl file was staged.
if ui_tap_text_node "1FTunnel" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-download-1ftunnel || true
  PICKER_TAG="import-download-1ftunnel"
fi
if ! ui_tap_text_node "$CONFIG_NAME" "$PICKER_TAG"; then
  echo "config_import_state=backup_not_selectable_in_document_picker" | tee "$OUT_DIR/profile-import-result.txt"
  echo "::error::The in-app document picker did not expose the staged .1ftnl backup."
  exit 20
fi
sleep 5
ui_snapshot import-file-selected || true

# A provider may require a separate Open/Choose confirmation after row selection.
if ui_tap label "Open" import-file-selected || ui_tap label "Buka" import-file-selected || ui_tap label "Pilih" import-file-selected; then
  sleep 6
  ui_snapshot native-backup-import-result || true
else
  cp "$OUT_DIR/import-file-selected.xml" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null || true
fi

dismiss_android_anr
if grep -Eiq 'Import password is required|password required|kata sandi|masukkan password|kata sandi impor' "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
  echo "config_import_state=password_required" | tee "$OUT_DIR/profile-import-result.txt"
  echo "::error::The native backup requires an import password."
  exit 12
fi

# Confirm an app-level Import/Restore dialog, if the app presents one.
for action_label in Import Impor Restore Pulihkan; do
  if ! grep -Fq "$CONFIG_LABEL" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
    if ui_tap contains "$action_label" native-backup-import-result; then
      sleep 4
      ui_snapshot native-backup-import-result || true
    fi
  fi
done

PROFILE_READY_TAG=""
if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
  PROFILE_READY_TAG="native-backup-import-result"
else
  ui_snapshot config-after-import || true
  if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/config-after-import.xml" 2>/dev/null; then
    PROFILE_READY_TAG="config-after-import"
  else
    ui_tap id nav_home config-after-import || true
    sleep 2
    ui_snapshot home-after-import || true
    if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/home-after-import.xml" 2>/dev/null; then
      PROFILE_READY_TAG="home-after-import"
    else
      if ui_tap id configSpinner home-after-import; then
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
fi

if [[ -z "$PROFILE_READY_TAG" ]]; then
  echo "config_import_state=profile_not_found_in_app_storage" | tee "$OUT_DIR/profile-import-result.txt"
  echo "connect_skipped=import_not_confirmed" | tee -a "$OUT_DIR/profile-import-result.txt"
  exit 13
fi
echo "config_import_state=profile_persisted_and_selectable" | tee "$OUT_DIR/profile-import-result.txt"

ui_tap id nav_home "$PROFILE_READY_TAG" || true
sleep 2
ui_snapshot home-before-connect || true
SELECTED_TAG="home-before-connect"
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

# Turn on every entry in the app's own Log panel and remove startup-only lines.
enable_verbose_app_logs "$SELECTED_TAG"
capture_internal_log pre-connect-log || true
ui_snapshot before-clear-logs || true
ui_tap id clearLogsButton before-clear-logs || true
sleep 1
capture_internal_log app-log-cleared || true
ui_snapshot ready-to-connect || true

# Observe the exact app-launched subprocess and its mappings; do not invoke libdnstt.so
# with guessed arguments or a different SELinux/environment context.
start_native_process_monitor
ui_tap id connectButton ready-to-connect
echo "connect_button_pressed=true" | tee -a "$OUT_DIR/profile-import-result.txt"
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
for attempt in $(seq 1 12); do
  sleep 5
  capture_internal_log "connection-live-$attempt" || true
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
    if ! grep -Eiq 'WARN SlowDNS engine exited before connecting|SlowDNS belum merespons' "$APP_LOG_RAW" 2>/dev/null; then
      CONNECTED_SEEN=true
      break
    fi
  fi
done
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
if [[ "$CONNECTED_SEEN" == "true" ]]; then
  echo "connection_state=connected-header-status-confirmed" | tee -a "$OUT_DIR/profile-import-result.txt"
elif grep -Eiq 'WARN SlowDNS engine exited before connecting|SlowDNS belum merespons' "$APP_LOG_RAW" 2>/dev/null; then
  echo "connection_state=slowdns-engine-failed-before-connect" | tee -a "$OUT_DIR/profile-import-result.txt"
elif [[ "$HEADER_STATUS" == "Sambung Ulang" || "$HEADER_STATUS" == "Menghubungkan" || "$HEADER_STATUS" == "Connecting" ]]; then
  echo "connection_state=reconnecting-or-still-connecting" | tee -a "$OUT_DIR/profile-import-result.txt"
else
  echo "connection_state=no-connected-header-status" | tee -a "$OUT_DIR/profile-import-result.txt"
fi

adb -s "$SERIAL" shell dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity|ResumedActivity' > "$OUT_DIR/resumed-activity.txt" || true
sleep 3
stop_capture
# Pull the exact pubkey to a private runner-temp file for the native ARM64 job.
# It is intentionally outside OUT_DIR, so upload-artifact cannot expose it.
if adb -s "$SERIAL" shell test -s /data/local/tmp/engineb-native-pubkey.raw >/dev/null 2>&1; then
  if adb -s "$SERIAL" exec-out cat /data/local/tmp/engineb-native-pubkey.raw > "$RUNNER_TEMP/engineb-native-pubkey.txt" 2> "$OUT_DIR/native-pubkey-capture.stderr"; then
    chmod 600 "$RUNNER_TEMP/engineb-native-pubkey.txt"
    echo "native_pubkey_capture=success" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
  else
    rm -f "$RUNNER_TEMP/engineb-native-pubkey.txt"
    echo "native_pubkey_capture=failed" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
  fi
else
  echo "native_pubkey_capture=not_found" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
fi
adb -s "$SERIAL" shell rm -f /data/local/tmp/engineb-native-pubkey.raw >/dev/null 2>&1 || true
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
else
  echo "capture_result=slowdns_traffic_captured_without_connected_indicator"
  echo "ssh_login_success_required_for_m2=false"
fi
echo "android_handshake_capture=complete"
 <<< "$MOUNT_SERVICE_CHECK"; then
    break
  fi

  MOUNT_SERVICE_RECOVERED=false
  for wait_attempt in $(seq 1 120); do
    BOOT_PROP="$(adb_bounded 10 shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)"
    MOUNT_SERVICE_CHECK="$(adb_bounded 15 shell service check mount 2>&1 | tr -d '\r' || true)"
    if [[ "$BOOT_PROP" == "1" ]] &&
       grep -Eqi '^Service mount:[[:space:]]+found
ADOPT_UUID=""
ADOPT_VOLUME_ID=""
ADOPT_VOLUME_STATE=""
MOUNTED_STREAK=0
LAST_MOUNTED_VOLUME=""
LAST_MOUNTED_UUID=""
VOLUME_READY=false
VOLUME_QUERY_FAILURES=0

# Android 17's Disk::createPrivateVolume() already formats a newly-partitioned
# private volume internally (create -> format("auto") -> destroy -> create).
# Match CTS: never issue repeated "sm format" or "sm mount" commands. TCG may
# take several minutes for dm-crypt and filesystem initialization, so allow
# bounded 30-second queries and poll for up to six minutes.
for attempt in $(seq 1 180); do
  if ! adb_bounded 30 shell sm list-volumes private > "$OUT_DIR/adoptable-storage-volumes.txt" 2>&1; then
    echo "adoptable_storage_volume_query=failed attempt=$attempt"
    VOLUME_QUERY_FAILURES=$((VOLUME_QUERY_FAILURES + 1))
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
DF_ROW="$(printf '%s\n' "$DF_OUTPUT" | awk -v target="$MOUNT_POINT" '$NF == target && $2 ~ /^[0-9]+$/ { print; exit }')"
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


# Start the main activity directly; recover once if the Pixel launcher ANR blocks UI.
if ! adb -s "$SERIAL" shell am start -W -n com.oneftunnel.app/.MainActivity > "$OUT_DIR/app-first-launch.txt" 2>&1; then
  dismiss_android_anr
  adb -s "$SERIAL" shell am force-stop com.google.android.apps.nexuslauncher >/dev/null 2>&1 || true
  adb -s "$SERIAL" shell am start -W -n com.oneftunnel.app/.MainActivity > "$OUT_DIR/app-first-launch.txt" 2>&1 || { echo "::error::Could not launch 1FTunnel MainActivity."; exit 9; }
fi
sleep 5
dismiss_android_anr
ui_snapshot first-launch-window || true
if grep -Fq 'languageIndonesianButton' "$OUT_DIR/first-launch-window.xml" 2>/dev/null; then
  ui_tap id languageIndonesianButton first-launch-window
  sleep 4
  ui_snapshot after-language-selection || true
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
# 1FTunnel's APK resources reference Download/1FTunnel as its backup/import folder.
# Put the .1ftnl backup there, then import it through the app's Config UI.
adb -s "$SERIAL" shell mkdir -p "$(dirname "$ANDROID_CONFIG")"
adb -s "$SERIAL" push "$CONFIG_PATH" "$ANDROID_CONFIG" > "$OUT_DIR/config-push.txt"
adb -s "$SERIAL" shell chmod 644 "$ANDROID_CONFIG"
LOCAL_CONFIG_SHA="$(sha256sum "$CONFIG_PATH" | awk '{print $1}')"
REMOTE_CONFIG_SHA="$(adb -s "$SERIAL" shell sha256sum "$ANDROID_CONFIG" | awk '{print $1}' | tr -d '\r')"
if [[ "$LOCAL_CONFIG_SHA" != "$REMOTE_CONFIG_SHA" ]]; then echo "::error::Download staging file checksum mismatch."; exit 10; fi
echo "native_backup_staged_in_download_1ftunnel=true"
echo "native_backup_download_file_sha256_verified=true"

# Configure and clear Android ring buffers after adb root has restarted adbd.
# Dump them only after the connect attempt, avoiding a long-lived adb/logcat pipe.
adb -s "$SERIAL" wait-for-device
ADB_READY=false
for attempt in $(seq 1 30); do
  if adb -s "$SERIAL" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' | grep -qx "1"; then
    ADB_READY=true
    break
  fi
  sleep 1
done
if [[ "$ADB_READY" != "true" ]]; then echo "::error::adb shell did not recover after adb root."; exit 16; fi
adb -s "$SERIAL" shell id -u > "$OUT_DIR/adb-shell-ready.txt" 2>&1 || { echo "::error::adb shell is not ready after root."; exit 16; }
adb -s "$SERIAL" shell logcat -G 16M > "$OUT_DIR/logcat-buffer-size.txt" 2>&1 || true
adb -s "$SERIAL" shell logcat -b all -c > "$OUT_DIR/logcat-clear.txt" 2>&1 || { echo "::error::Could not clear Android log buffers."; exit 16; }
LOGCAT_DUMPED=false
echo "android_logcat_capture=all_buffers_ringbuffer_16m"
adb -s "$SERIAL" shell pidof com.oneftunnel.app > "$OUT_DIR/engineb-app-pid.txt" 2>/dev/null || true

# Import through the supported in-app path: Config > Import File.
# The prior explicit MainActivity VIEW intent only returned to Home and never
# populated the config list.
ui_tap id nav_config after-language-selection || ui_tap id nav_config first-launch-window || {
  echo "::error::Could not open the Config tab."
  exit 19
}
sleep 2
ui_snapshot config-before-import || true

# Config actions are collapsed by default on the Home/Config UI. Expand this
# section before expecting the Import File control to be present in the tree.
if ! grep -Fq 'importFileButton' "$OUT_DIR/config-before-import.xml" 2>/dev/null; then
  if grep -Fq 'configActionsToggleButton' "$OUT_DIR/config-before-import.xml" 2>/dev/null; then
    ui_tap id configActionsToggleButton config-before-import || {
      echo "::error::Could not expand Config actions."
      exit 19
    }
    sleep 2
    ui_snapshot config-actions-expanded || true
  fi
fi

IMPORT_ACTIONS_TAG="config-actions-expanded"
if [[ ! -f "$OUT_DIR/config-actions-expanded.xml" ]]; then
  IMPORT_ACTIONS_TAG="config-before-import"
fi
if ! grep -Fq 'importFileButton' "$OUT_DIR/$IMPORT_ACTIONS_TAG.xml" 2>/dev/null; then
  echo "::error::Import File control remains unavailable after expanding Config actions."
  exit 19
fi
ui_tap id importFileButton "$IMPORT_ACTIONS_TAG" || {
  echo "::error::Could not open the in-app Import File picker."
  exit 19
}
sleep 3
ui_snapshot import-file-picker || true
PICKER_TAG="import-file-picker"

# DocumentsUI may start in Recent or open its roots list directly.
if ui_tap_text_node "Downloads" "$PICKER_TAG" || ui_tap_text_node "Download" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-downloads || true
  PICKER_TAG="import-downloads"
elif ui_tap contains "roots" "$PICKER_TAG" ||
     ui_tap contains "navigation" "$PICKER_TAG" ||
     ui_tap label "Browse" "$PICKER_TAG" ||
     ui_tap label "Jelajahi" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-picker-roots || true
  PICKER_TAG="import-picker-roots"
  if ui_tap_text_node "Downloads" "$PICKER_TAG" || ui_tap_text_node "Download" "$PICKER_TAG"; then
    sleep 2
    ui_snapshot import-downloads || true
    PICKER_TAG="import-downloads"
  fi
fi

# Open the app-specific backup folder where the native .1ftnl file was staged.
if ui_tap_text_node "1FTunnel" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-download-1ftunnel || true
  PICKER_TAG="import-download-1ftunnel"
fi
if ! ui_tap_text_node "$CONFIG_NAME" "$PICKER_TAG"; then
  echo "config_import_state=backup_not_selectable_in_document_picker" | tee "$OUT_DIR/profile-import-result.txt"
  echo "::error::The in-app document picker did not expose the staged .1ftnl backup."
  exit 20
fi
sleep 5
ui_snapshot import-file-selected || true

# A provider may require a separate Open/Choose confirmation after row selection.
if ui_tap label "Open" import-file-selected || ui_tap label "Buka" import-file-selected || ui_tap label "Pilih" import-file-selected; then
  sleep 6
  ui_snapshot native-backup-import-result || true
else
  cp "$OUT_DIR/import-file-selected.xml" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null || true
fi

dismiss_android_anr
if grep -Eiq 'Import password is required|password required|kata sandi|masukkan password|kata sandi impor' "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
  echo "config_import_state=password_required" | tee "$OUT_DIR/profile-import-result.txt"
  echo "::error::The native backup requires an import password."
  exit 12
fi

# Confirm an app-level Import/Restore dialog, if the app presents one.
for action_label in Import Impor Restore Pulihkan; do
  if ! grep -Fq "$CONFIG_LABEL" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
    if ui_tap contains "$action_label" native-backup-import-result; then
      sleep 4
      ui_snapshot native-backup-import-result || true
    fi
  fi
done

PROFILE_READY_TAG=""
if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
  PROFILE_READY_TAG="native-backup-import-result"
else
  ui_snapshot config-after-import || true
  if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/config-after-import.xml" 2>/dev/null; then
    PROFILE_READY_TAG="config-after-import"
  else
    ui_tap id nav_home config-after-import || true
    sleep 2
    ui_snapshot home-after-import || true
    if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/home-after-import.xml" 2>/dev/null; then
      PROFILE_READY_TAG="home-after-import"
    else
      if ui_tap id configSpinner home-after-import; then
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
fi

if [[ -z "$PROFILE_READY_TAG" ]]; then
  echo "config_import_state=profile_not_found_in_app_storage" | tee "$OUT_DIR/profile-import-result.txt"
  echo "connect_skipped=import_not_confirmed" | tee -a "$OUT_DIR/profile-import-result.txt"
  exit 13
fi
echo "config_import_state=profile_persisted_and_selectable" | tee "$OUT_DIR/profile-import-result.txt"

ui_tap id nav_home "$PROFILE_READY_TAG" || true
sleep 2
ui_snapshot home-before-connect || true
SELECTED_TAG="home-before-connect"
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

# Turn on every entry in the app's own Log panel and remove startup-only lines.
enable_verbose_app_logs "$SELECTED_TAG"
capture_internal_log pre-connect-log || true
ui_snapshot before-clear-logs || true
ui_tap id clearLogsButton before-clear-logs || true
sleep 1
capture_internal_log app-log-cleared || true
ui_snapshot ready-to-connect || true

# Observe the exact app-launched subprocess and its mappings; do not invoke libdnstt.so
# with guessed arguments or a different SELinux/environment context.
start_native_process_monitor
ui_tap id connectButton ready-to-connect
echo "connect_button_pressed=true" | tee -a "$OUT_DIR/profile-import-result.txt"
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
for attempt in $(seq 1 12); do
  sleep 5
  capture_internal_log "connection-live-$attempt" || true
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
    if ! grep -Eiq 'WARN SlowDNS engine exited before connecting|SlowDNS belum merespons' "$APP_LOG_RAW" 2>/dev/null; then
      CONNECTED_SEEN=true
      break
    fi
  fi
done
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
if [[ "$CONNECTED_SEEN" == "true" ]]; then
  echo "connection_state=connected-header-status-confirmed" | tee -a "$OUT_DIR/profile-import-result.txt"
elif grep -Eiq 'WARN SlowDNS engine exited before connecting|SlowDNS belum merespons' "$APP_LOG_RAW" 2>/dev/null; then
  echo "connection_state=slowdns-engine-failed-before-connect" | tee -a "$OUT_DIR/profile-import-result.txt"
elif [[ "$HEADER_STATUS" == "Sambung Ulang" || "$HEADER_STATUS" == "Menghubungkan" || "$HEADER_STATUS" == "Connecting" ]]; then
  echo "connection_state=reconnecting-or-still-connecting" | tee -a "$OUT_DIR/profile-import-result.txt"
else
  echo "connection_state=no-connected-header-status" | tee -a "$OUT_DIR/profile-import-result.txt"
fi

adb -s "$SERIAL" shell dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity|ResumedActivity' > "$OUT_DIR/resumed-activity.txt" || true
sleep 3
stop_capture
# Pull the exact pubkey to a private runner-temp file for the native ARM64 job.
# It is intentionally outside OUT_DIR, so upload-artifact cannot expose it.
if adb -s "$SERIAL" shell test -s /data/local/tmp/engineb-native-pubkey.raw >/dev/null 2>&1; then
  if adb -s "$SERIAL" exec-out cat /data/local/tmp/engineb-native-pubkey.raw > "$RUNNER_TEMP/engineb-native-pubkey.txt" 2> "$OUT_DIR/native-pubkey-capture.stderr"; then
    chmod 600 "$RUNNER_TEMP/engineb-native-pubkey.txt"
    echo "native_pubkey_capture=success" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
  else
    rm -f "$RUNNER_TEMP/engineb-native-pubkey.txt"
    echo "native_pubkey_capture=failed" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
  fi
else
  echo "native_pubkey_capture=not_found" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
fi
adb -s "$SERIAL" shell rm -f /data/local/tmp/engineb-native-pubkey.raw >/dev/null 2>&1 || true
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
else
  echo "capture_result=slowdns_traffic_captured_without_connected_indicator"
  echo "ssh_login_success_required_for_m2=false"
fi
echo "android_handshake_capture=complete"
 <<< "$MOUNT_SERVICE_CHECK" &&
       find_adoptable_disk "$wait_attempt"; then
      MOUNT_SERVICE_RECOVERED=true
      echo "adoptable_storage_mount_service_recovered_after_partition_error=true"
      break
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

# Android 17's Disk::createPrivateVolume() already formats a newly-partitioned
# private volume internally (create -> format("auto") -> destroy -> create).
# Match CTS: never issue repeated "sm format" or "sm mount" commands. TCG may
# take several minutes for dm-crypt and filesystem initialization, so allow
# bounded 30-second queries and poll for up to six minutes.
for attempt in $(seq 1 180); do
  if ! adb_bounded 30 shell sm list-volumes private > "$OUT_DIR/adoptable-storage-volumes.txt" 2>&1; then
    echo "adoptable_storage_volume_query=failed attempt=$attempt"
    VOLUME_QUERY_FAILURES=$((VOLUME_QUERY_FAILURES + 1))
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
DF_ROW="$(printf '%s\n' "$DF_OUTPUT" | awk -v target="$MOUNT_POINT" '$NF == target && $2 ~ /^[0-9]+$/ { print; exit }')"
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


# Start the main activity directly; recover once if the Pixel launcher ANR blocks UI.
if ! adb -s "$SERIAL" shell am start -W -n com.oneftunnel.app/.MainActivity > "$OUT_DIR/app-first-launch.txt" 2>&1; then
  dismiss_android_anr
  adb -s "$SERIAL" shell am force-stop com.google.android.apps.nexuslauncher >/dev/null 2>&1 || true
  adb -s "$SERIAL" shell am start -W -n com.oneftunnel.app/.MainActivity > "$OUT_DIR/app-first-launch.txt" 2>&1 || { echo "::error::Could not launch 1FTunnel MainActivity."; exit 9; }
fi
sleep 5
dismiss_android_anr
ui_snapshot first-launch-window || true
if grep -Fq 'languageIndonesianButton' "$OUT_DIR/first-launch-window.xml" 2>/dev/null; then
  ui_tap id languageIndonesianButton first-launch-window
  sleep 4
  ui_snapshot after-language-selection || true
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
# 1FTunnel's APK resources reference Download/1FTunnel as its backup/import folder.
# Put the .1ftnl backup there, then import it through the app's Config UI.
adb -s "$SERIAL" shell mkdir -p "$(dirname "$ANDROID_CONFIG")"
adb -s "$SERIAL" push "$CONFIG_PATH" "$ANDROID_CONFIG" > "$OUT_DIR/config-push.txt"
adb -s "$SERIAL" shell chmod 644 "$ANDROID_CONFIG"
LOCAL_CONFIG_SHA="$(sha256sum "$CONFIG_PATH" | awk '{print $1}')"
REMOTE_CONFIG_SHA="$(adb -s "$SERIAL" shell sha256sum "$ANDROID_CONFIG" | awk '{print $1}' | tr -d '\r')"
if [[ "$LOCAL_CONFIG_SHA" != "$REMOTE_CONFIG_SHA" ]]; then echo "::error::Download staging file checksum mismatch."; exit 10; fi
echo "native_backup_staged_in_download_1ftunnel=true"
echo "native_backup_download_file_sha256_verified=true"

# Configure and clear Android ring buffers after adb root has restarted adbd.
# Dump them only after the connect attempt, avoiding a long-lived adb/logcat pipe.
adb -s "$SERIAL" wait-for-device
ADB_READY=false
for attempt in $(seq 1 30); do
  if adb -s "$SERIAL" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' | grep -qx "1"; then
    ADB_READY=true
    break
  fi
  sleep 1
done
if [[ "$ADB_READY" != "true" ]]; then echo "::error::adb shell did not recover after adb root."; exit 16; fi
adb -s "$SERIAL" shell id -u > "$OUT_DIR/adb-shell-ready.txt" 2>&1 || { echo "::error::adb shell is not ready after root."; exit 16; }
adb -s "$SERIAL" shell logcat -G 16M > "$OUT_DIR/logcat-buffer-size.txt" 2>&1 || true
adb -s "$SERIAL" shell logcat -b all -c > "$OUT_DIR/logcat-clear.txt" 2>&1 || { echo "::error::Could not clear Android log buffers."; exit 16; }
LOGCAT_DUMPED=false
echo "android_logcat_capture=all_buffers_ringbuffer_16m"
adb -s "$SERIAL" shell pidof com.oneftunnel.app > "$OUT_DIR/engineb-app-pid.txt" 2>/dev/null || true

# Import through the supported in-app path: Config > Import File.
# The prior explicit MainActivity VIEW intent only returned to Home and never
# populated the config list.
ui_tap id nav_config after-language-selection || ui_tap id nav_config first-launch-window || {
  echo "::error::Could not open the Config tab."
  exit 19
}
sleep 2
ui_snapshot config-before-import || true

# Config actions are collapsed by default on the Home/Config UI. Expand this
# section before expecting the Import File control to be present in the tree.
if ! grep -Fq 'importFileButton' "$OUT_DIR/config-before-import.xml" 2>/dev/null; then
  if grep -Fq 'configActionsToggleButton' "$OUT_DIR/config-before-import.xml" 2>/dev/null; then
    ui_tap id configActionsToggleButton config-before-import || {
      echo "::error::Could not expand Config actions."
      exit 19
    }
    sleep 2
    ui_snapshot config-actions-expanded || true
  fi
fi

IMPORT_ACTIONS_TAG="config-actions-expanded"
if [[ ! -f "$OUT_DIR/config-actions-expanded.xml" ]]; then
  IMPORT_ACTIONS_TAG="config-before-import"
fi
if ! grep -Fq 'importFileButton' "$OUT_DIR/$IMPORT_ACTIONS_TAG.xml" 2>/dev/null; then
  echo "::error::Import File control remains unavailable after expanding Config actions."
  exit 19
fi
ui_tap id importFileButton "$IMPORT_ACTIONS_TAG" || {
  echo "::error::Could not open the in-app Import File picker."
  exit 19
}
sleep 3
ui_snapshot import-file-picker || true
PICKER_TAG="import-file-picker"

# DocumentsUI may start in Recent or open its roots list directly.
if ui_tap_text_node "Downloads" "$PICKER_TAG" || ui_tap_text_node "Download" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-downloads || true
  PICKER_TAG="import-downloads"
elif ui_tap contains "roots" "$PICKER_TAG" ||
     ui_tap contains "navigation" "$PICKER_TAG" ||
     ui_tap label "Browse" "$PICKER_TAG" ||
     ui_tap label "Jelajahi" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-picker-roots || true
  PICKER_TAG="import-picker-roots"
  if ui_tap_text_node "Downloads" "$PICKER_TAG" || ui_tap_text_node "Download" "$PICKER_TAG"; then
    sleep 2
    ui_snapshot import-downloads || true
    PICKER_TAG="import-downloads"
  fi
fi

# Open the app-specific backup folder where the native .1ftnl file was staged.
if ui_tap_text_node "1FTunnel" "$PICKER_TAG"; then
  sleep 2
  ui_snapshot import-download-1ftunnel || true
  PICKER_TAG="import-download-1ftunnel"
fi
if ! ui_tap_text_node "$CONFIG_NAME" "$PICKER_TAG"; then
  echo "config_import_state=backup_not_selectable_in_document_picker" | tee "$OUT_DIR/profile-import-result.txt"
  echo "::error::The in-app document picker did not expose the staged .1ftnl backup."
  exit 20
fi
sleep 5
ui_snapshot import-file-selected || true

# A provider may require a separate Open/Choose confirmation after row selection.
if ui_tap label "Open" import-file-selected || ui_tap label "Buka" import-file-selected || ui_tap label "Pilih" import-file-selected; then
  sleep 6
  ui_snapshot native-backup-import-result || true
else
  cp "$OUT_DIR/import-file-selected.xml" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null || true
fi

dismiss_android_anr
if grep -Eiq 'Import password is required|password required|kata sandi|masukkan password|kata sandi impor' "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
  echo "config_import_state=password_required" | tee "$OUT_DIR/profile-import-result.txt"
  echo "::error::The native backup requires an import password."
  exit 12
fi

# Confirm an app-level Import/Restore dialog, if the app presents one.
for action_label in Import Impor Restore Pulihkan; do
  if ! grep -Fq "$CONFIG_LABEL" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
    if ui_tap contains "$action_label" native-backup-import-result; then
      sleep 4
      ui_snapshot native-backup-import-result || true
    fi
  fi
done

PROFILE_READY_TAG=""
if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
  PROFILE_READY_TAG="native-backup-import-result"
else
  ui_snapshot config-after-import || true
  if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/config-after-import.xml" 2>/dev/null; then
    PROFILE_READY_TAG="config-after-import"
  else
    ui_tap id nav_home config-after-import || true
    sleep 2
    ui_snapshot home-after-import || true
    if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/home-after-import.xml" 2>/dev/null; then
      PROFILE_READY_TAG="home-after-import"
    else
      if ui_tap id configSpinner home-after-import; then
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
fi

if [[ -z "$PROFILE_READY_TAG" ]]; then
  echo "config_import_state=profile_not_found_in_app_storage" | tee "$OUT_DIR/profile-import-result.txt"
  echo "connect_skipped=import_not_confirmed" | tee -a "$OUT_DIR/profile-import-result.txt"
  exit 13
fi
echo "config_import_state=profile_persisted_and_selectable" | tee "$OUT_DIR/profile-import-result.txt"

ui_tap id nav_home "$PROFILE_READY_TAG" || true
sleep 2
ui_snapshot home-before-connect || true
SELECTED_TAG="home-before-connect"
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

# Turn on every entry in the app's own Log panel and remove startup-only lines.
enable_verbose_app_logs "$SELECTED_TAG"
capture_internal_log pre-connect-log || true
ui_snapshot before-clear-logs || true
ui_tap id clearLogsButton before-clear-logs || true
sleep 1
capture_internal_log app-log-cleared || true
ui_snapshot ready-to-connect || true

# Observe the exact app-launched subprocess and its mappings; do not invoke libdnstt.so
# with guessed arguments or a different SELinux/environment context.
start_native_process_monitor
ui_tap id connectButton ready-to-connect
echo "connect_button_pressed=true" | tee -a "$OUT_DIR/profile-import-result.txt"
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
for attempt in $(seq 1 12); do
  sleep 5
  capture_internal_log "connection-live-$attempt" || true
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
    if ! grep -Eiq 'WARN SlowDNS engine exited before connecting|SlowDNS belum merespons' "$APP_LOG_RAW" 2>/dev/null; then
      CONNECTED_SEEN=true
      break
    fi
  fi
done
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
if [[ "$CONNECTED_SEEN" == "true" ]]; then
  echo "connection_state=connected-header-status-confirmed" | tee -a "$OUT_DIR/profile-import-result.txt"
elif grep -Eiq 'WARN SlowDNS engine exited before connecting|SlowDNS belum merespons' "$APP_LOG_RAW" 2>/dev/null; then
  echo "connection_state=slowdns-engine-failed-before-connect" | tee -a "$OUT_DIR/profile-import-result.txt"
elif [[ "$HEADER_STATUS" == "Sambung Ulang" || "$HEADER_STATUS" == "Menghubungkan" || "$HEADER_STATUS" == "Connecting" ]]; then
  echo "connection_state=reconnecting-or-still-connecting" | tee -a "$OUT_DIR/profile-import-result.txt"
else
  echo "connection_state=no-connected-header-status" | tee -a "$OUT_DIR/profile-import-result.txt"
fi

adb -s "$SERIAL" shell dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity|ResumedActivity' > "$OUT_DIR/resumed-activity.txt" || true
sleep 3
stop_capture
# Pull the exact pubkey to a private runner-temp file for the native ARM64 job.
# It is intentionally outside OUT_DIR, so upload-artifact cannot expose it.
if adb -s "$SERIAL" shell test -s /data/local/tmp/engineb-native-pubkey.raw >/dev/null 2>&1; then
  if adb -s "$SERIAL" exec-out cat /data/local/tmp/engineb-native-pubkey.raw > "$RUNNER_TEMP/engineb-native-pubkey.txt" 2> "$OUT_DIR/native-pubkey-capture.stderr"; then
    chmod 600 "$RUNNER_TEMP/engineb-native-pubkey.txt"
    echo "native_pubkey_capture=success" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
  else
    rm -f "$RUNNER_TEMP/engineb-native-pubkey.txt"
    echo "native_pubkey_capture=failed" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
  fi
else
  echo "native_pubkey_capture=not_found" | tee "$OUT_DIR/native-pubkey-capture-status.txt"
fi
adb -s "$SERIAL" shell rm -f /data/local/tmp/engineb-native-pubkey.raw >/dev/null 2>&1 || true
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
else
  echo "capture_result=slowdns_traffic_captured_without_connected_indicator"
  echo "ssh_login_success_required_for_m2=false"
fi
echo "android_handshake_capture=complete"
