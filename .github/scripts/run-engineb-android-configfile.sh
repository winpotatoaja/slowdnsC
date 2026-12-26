#!/usr/bin/env bash
# Integrated 1FTunnel native .1ftnl backup import + Engine B VPN/DNS verification.
set -Eeuo pipefail
OUT_DIR="$RUNNER_TEMP/engineb-android-emulator"
CONFIG_REL="Slow-Dns-C/bansos5.1ftnl"
CONFIG_PATH="$GITHUB_WORKSPACE/$CONFIG_REL"
CONFIG_NAME="bansos5.1ftnl"
CONFIG_LABEL="bansos5"
SLOWDNS_NS="ns-sgt.vipreem.my.id"
ANDROID_CONFIG="/data/user/0/com.oneftunnel.app/files/import/$CONFIG_NAME"
OUT_CONFIG_URI="file://$ANDROID_CONFIG"
CAPTURE_PID=""
DEVICE_LOGCAT_PATH="/sdcard/Download/engineb-logcat.raw"
DEVICE_LOGCAT_PID_PATH="/sdcard/Download/engineb-logcat.pid"
LOGCAT_RAW="$RUNNER_TEMP/engineb-logcat.raw"
APP_LOG_RAW="$RUNNER_TEMP/engineb-app-internal.raw"
SERIAL=""
mkdir -p "$OUT_DIR"

stop_capture() {
  if [[ -n "$CAPTURE_PID" ]]; then
    sudo kill -INT "$CAPTURE_PID" 2>/dev/null || true
    wait "$CAPTURE_PID" 2>/dev/null || true
    CAPTURE_PID=""
  fi
  if [[ -n "$SERIAL" ]]; then
    # Stop the device-side logger and pull its complete file after all adb use.
    DEVICE_LOGCAT_PID="$(adb -s "$SERIAL" shell cat "$DEVICE_LOGCAT_PID_PATH" 2>/dev/null | tr -d '\r' || true)"
    if [[ "$DEVICE_LOGCAT_PID" =~ ^[0-9]+$ ]]; then
      adb -s "$SERIAL" shell kill -INT "$DEVICE_LOGCAT_PID" >/dev/null 2>&1 || true
      sleep 1
    fi
    if adb -s "$SERIAL" pull "$DEVICE_LOGCAT_PATH" "$LOGCAT_RAW" > "$OUT_DIR/logcat-pull.txt" 2>&1; then
      echo "android_logcat_file_pulled=true"
    else
      echo "android_logcat_file_pulled=false"
    fi
    adb -s "$SERIAL" shell rm -f "$DEVICE_LOGCAT_PATH" "$DEVICE_LOGCAT_PID_PATH" >/dev/null 2>&1 || true
    adb -s "$SERIAL" shell rm -f "$ANDROID_CONFIG" >/dev/null 2>&1 || true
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
        ok = a.get("resource-id", "").endswith(needle)
    elif mode == "label":
        ok = a.get("text", "").strip().casefold() == want or a.get("content-desc", "").strip().casefold() == want
    elif mode == "contains":
        ok = want in a.get("text", "").casefold() or want in a.get("content-desc", "").casefold()
    else:
        ok = False
    if not ok: continue
    target = n
    while target is not None and target.attrib.get("clickable") != "true":
        target = parents.get(target)
    if target is None: target = n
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
{
  echo "serial=$SERIAL"
  echo "android_release=$(adb -s "$SERIAL" shell getprop ro.build.version.release | tr -d '\r')"
  echo "sdk=$(adb -s "$SERIAL" shell getprop ro.build.version.sdk | tr -d '\r')"
  echo "abi_list=$(adb -s "$SERIAL" shell getprop ro.product.cpu.abilist | tr -d '\r')"
  echo "device=$(adb -s "$SERIAL" shell getprop ro.product.device | tr -d '\r')"
} | tee "$OUT_DIR/emulator-info.txt"

adb -s "$SERIAL" shell settings put global window_animation_scale 0
adb -s "$SERIAL" shell settings put global transition_animation_scale 0
adb -s "$SERIAL" shell settings put global animator_duration_scale 0

sudo tcpdump -ni any -s0 -B 4096 -U -w "$OUT_DIR/engineb-android-qemu-dns.pcap" '(udp port 53 or tcp port 53)' > "$OUT_DIR/tcpdump.log" 2>&1 &
CAPTURE_PID=$!
sleep 2
if ! kill -0 "$CAPTURE_PID" 2>/dev/null; then cat "$OUT_DIR/tcpdump.log"; echo "::error::tcpdump did not start."; exit 6; fi

case "$ENGINEB_APK_URL" in https://*) ;; *) echo "::error::APK URL must use HTTPS."; exit 7 ;; esac
curl --fail --location --retry 2 --connect-timeout 20 --output "$OUT_DIR/Engine-B.apk" "$ENGINEB_APK_URL"
ACTUAL_SHA256="$(sha256sum "$OUT_DIR/Engine-B.apk" | awk '{print $1}')"
EXPECTED_SHA256="518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819"
if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then echo "::error::APK SHA-256 mismatch."; exit 8; fi
echo "official_apk_sha256_verified=true"
adb -s "$SERIAL" install -r "$OUT_DIR/Engine-B.apk" | tee "$OUT_DIR/apk-install.txt"
rm -f "$OUT_DIR/Engine-B.apk"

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
adb -s "$SERIAL" root > "$OUT_DIR/adb-root.txt" 2>&1 || { echo "::error::Android emulator does not allow root staging."; exit 10; }
adb -s "$SERIAL" wait-for-device
ROOT_UID="$(adb -s "$SERIAL" shell id -u | tr -d '\r')"
if [[ "$ROOT_UID" != "0" ]]; then echo "::error::Could not access the app-private import directory."; exit 10; fi
APP_UID="$(adb -s "$SERIAL" shell cmd package list packages -U | awk '$1 == "package:com.oneftunnel.app" { sub(/^uid:/, "", $2); print $2; exit }' | tr -d '\r')"
if [[ -z "$APP_UID" ]]; then echo "::error::Could not resolve 1FTunnel application UID."; exit 10; fi
adb -s "$SERIAL" shell mkdir -p "$(dirname "$ANDROID_CONFIG")"
adb -s "$SERIAL" push "$CONFIG_PATH" "$ANDROID_CONFIG" > "$OUT_DIR/config-push.txt"
adb -s "$SERIAL" shell chown "$APP_UID:$APP_UID" "$ANDROID_CONFIG"
adb -s "$SERIAL" shell chmod 600 "$ANDROID_CONFIG"
LOCAL_CONFIG_SHA="$(sha256sum "$CONFIG_PATH" | awk '{print $1}')"
REMOTE_CONFIG_SHA="$(adb -s "$SERIAL" shell sha256sum "$ANDROID_CONFIG" | awk '{print $1}' | tr -d '\r')"
if [[ "$LOCAL_CONFIG_SHA" != "$REMOTE_CONFIG_SHA" ]]; then echo "::error::Private staging file checksum mismatch."; exit 10; fi
echo "native_backup_staged_in_app_private_storage=true"
echo "native_backup_private_file_sha256_verified=true"

# Run logcat inside Android itself and write to shared storage. This survives
# any later adbd reconnect/restart and avoids a fragile host-side adb logcat pipe.
adb -s "$SERIAL" wait-for-device
adb -s "$SERIAL" shell rm -f "$DEVICE_LOGCAT_PATH" "$DEVICE_LOGCAT_PID_PATH"
adb -s "$SERIAL" shell logcat -c >/dev/null 2>&1 || true
adb -s "$SERIAL" shell 'nohup logcat -b all -v threadtime -f /sdcard/Download/engineb-logcat.raw </dev/null >/dev/null 2>&1 & echo $! > /sdcard/Download/engineb-logcat.pid'
LOGCAT_DEVICE_READY=false
for attempt in $(seq 1 20); do
  DEVICE_LOGCAT_PID="$(adb -s "$SERIAL" shell cat "$DEVICE_LOGCAT_PID_PATH" 2>/dev/null | tr -d '\r' || true)"
  if [[ "$DEVICE_LOGCAT_PID" =~ ^[0-9]+$ ]] && \
     adb -s "$SERIAL" shell kill -0 "$DEVICE_LOGCAT_PID" >/dev/null 2>&1 && \
     adb -s "$SERIAL" shell test -s "$DEVICE_LOGCAT_PATH" >/dev/null 2>&1; then
    LOGCAT_DEVICE_READY=true
    break
  fi
  sleep 1
done
if [[ "$LOGCAT_DEVICE_READY" != "true" ]]; then
  echo "::error::Device-side Android logcat did not start."
  adb -s "$SERIAL" shell ps -A | grep -E '[l]ogcat|[n]ohup' > "$OUT_DIR/logcat-process-check.txt" || true
  exit 16
fi
echo "android_logcat_capture=enabled_all_buffers_device_side"
adb -s "$SERIAL" shell pidof com.oneftunnel.app > "$OUT_DIR/engineb-app-pid.txt" 2>/dev/null || true
# Open the native backup with the official MIME type and also provide EXTRA_STREAM.
# No SSH URI is constructed, pasted, logged, or passed through the workflow.
adb -s "$SERIAL" shell am start -W -n com.oneftunnel.app/.MainActivity \
  -a android.intent.action.VIEW -d "$OUT_CONFIG_URI" -t application/x-1ftunnel-backup \
  --eu android.intent.extra.STREAM "$OUT_CONFIG_URI" \
  > "$OUT_DIR/native-backup-import-intent.txt" 2>&1 || { echo "::error::1FTunnel rejected the native backup import intent."; exit 11; }
echo "native_backup_view_intent_sent=true"
sleep 8
dismiss_android_anr
ui_snapshot native-backup-import-result || true
if grep -Eiq 'Import password is required|password required|kata sandi|masukkan password' "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
  echo "config_import_state=password_required" | tee "$OUT_DIR/profile-import-result.txt"
  echo "::error::The native backup requires an import password."
  exit 12
fi

# Complete a native import/restore confirmation when the app presents one.
for action_label in Import Impor Restore Pulihkan; do
  if ! grep -Fq "$CONFIG_LABEL" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
    if ui_tap contains "$action_label" native-backup-import-result; then
      sleep 3
      ui_snapshot native-backup-import-result || true
    fi
  fi
done

PROFILE_READY_TAG=""
if grep -Fq "$CONFIG_LABEL" "$OUT_DIR/native-backup-import-result.xml" 2>/dev/null; then
  PROFILE_READY_TAG="native-backup-import-result"
else
  # Profiles may be persisted but only displayed inside the home-screen selector.
  if ui_tap id configSpinner native-backup-import-result; then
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

# Turn on the most verbose option exposed by the app's own Log options menu.
enable_verbose_app_logs "$SELECTED_TAG"
capture_internal_log pre-connect-log || true

ui_tap id connectButton "$SELECTED_TAG"
echo "connect_button_pressed=true" | tee -a "$OUT_DIR/profile-import-result.txt"
sleep 5
ui_snapshot vpn-consent-or-connecting || true
if grep -Eiq 'wants to set up a VPN connection|connection request|permintaan koneksi' "$OUT_DIR/vpn-consent-or-connecting.xml" 2>/dev/null; then
  if ui_tap label "OK" vpn-consent-or-connecting || ui_tap label "Izinkan" vpn-consent-or-connecting; then
    echo "vpn_system_consent=accepted" | tee -a "$OUT_DIR/profile-import-result.txt"
  fi
fi

# Poll the live screen and app's own Log panel during the whole connection attempt.
CONNECTED_SEEN=false
for attempt in $(seq 1 12); do
  sleep 5
  capture_internal_log "connection-live-$attempt" || true
  if grep -Eiq 'Terhubung|Connected|Putuskan|Disconnect' "$OUT_DIR/connection-live-$attempt.xml" 2>/dev/null; then
    CONNECTED_SEEN=true
    break
  fi
done
capture_internal_log connection-state || true
if [[ "$CONNECTED_SEEN" == "true" ]]; then
  echo "connection_state=connected-indicator-visible" | tee -a "$OUT_DIR/profile-import-result.txt"
else
  echo "connection_state=no-connected-indicator" | tee -a "$OUT_DIR/profile-import-result.txt"
fi

adb -s "$SERIAL" shell dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity|ResumedActivity' > "$OUT_DIR/resumed-activity.txt" || true
sleep 3
stop_capture
finalize_diagnostics
if [[ -f "$OUT_DIR/engineb-android-qemu-dns.pcap" ]]; then
  tcpdump -nn -r "$OUT_DIR/engineb-android-qemu-dns.pcap" > "$OUT_DIR/pcap-decoded.txt" 2>&1 || true
  if grep -Fqi "$SLOWDNS_NS" "$OUT_DIR/pcap-decoded.txt"; then
    echo "slowdns_nameserver_seen_in_pcap=true" | tee -a "$OUT_DIR/profile-import-result.txt"
  else
    echo "slowdns_nameserver_seen_in_pcap=false" | tee -a "$OUT_DIR/profile-import-result.txt"
  fi
fi
echo "Integrated native backup import and Android DNS test completed."
