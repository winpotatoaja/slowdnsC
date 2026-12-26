#!/usr/bin/env bash
# Engine B profile-import run trigger: 2026-12-26; rerun after onboarding fix
set -Eeuo pipefail

OUT_DIR="${RUNNER_TEMP:-/tmp}/engineb-android-emulator"
mkdir -p "$OUT_DIR"
CAPTURE_PID=""

stop_capture() {
  if [[ -n "$CAPTURE_PID" ]]; then
    sudo kill -INT "$CAPTURE_PID" 2>/dev/null || true
    wait "$CAPTURE_PID" 2>/dev/null || true
    CAPTURE_PID=""
  fi
}
trap stop_capture EXIT

ADB_BIN="$(command -v adb)"
SERIAL="$(adb devices | awk '$1 ~ /^emulator-[0-9]+$/ && $2 == "device" {print $1; exit}')"
if [[ -z "$SERIAL" ]]; then
  echo "::error::No booted Android emulator was found by ADB."
  adb devices -l
  exit 2
fi

adb -s "$SERIAL" wait-for-device
for attempt in $(seq 1 90); do
  BOOTED="$(adb -s "$SERIAL" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')"
  [[ "$BOOTED" == "1" ]] && break
  sleep 2
done
if [[ "${BOOTED:-}" != "1" ]]; then
  echo "::error::Android emulator did not finish booting."
  adb -s "$SERIAL" logcat -d -t 1200 > "$OUT_DIR/boot-logcat.txt" || true
  exit 3
fi

{
  echo "serial=$SERIAL"
  echo "android_release=$(adb -s "$SERIAL" shell getprop ro.build.version.release | tr -d '\r')"
  echo "sdk=$(adb -s "$SERIAL" shell getprop ro.build.version.sdk | tr -d '\r')"
  echo "abi_list=$(adb -s "$SERIAL" shell getprop ro.product.cpu.abilist | tr -d '\r')"
  echo "device=$(adb -s "$SERIAL" shell getprop ro.product.device | tr -d '\r')"
  echo "model=$(adb -s "$SERIAL" shell getprop ro.product.model | tr -d '\r')"
  echo "manufacturer=$(adb -s "$SERIAL" shell getprop ro.product.manufacturer | tr -d '\r')"
  echo "kernel=$(adb -s "$SERIAL" shell uname -a | tr -d '\r')"
} | tee "$OUT_DIR/emulator-info.txt"

adb -s "$SERIAL" shell settings put global window_animation_scale 0
adb -s "$SERIAL" shell settings put global transition_animation_scale 0
adb -s "$SERIAL" shell settings put global animator_duration_scale 0
adb -s "$SERIAL" shell input keyevent 82 || true

# Capture only DNS traffic during the emulator test, not unrelated runner traffic.
sudo tcpdump -ni any -s0 -B 4096 -U -w "$OUT_DIR/engineb-android-qemu-dns.pcap" \
  '(udp port 53 or tcp port 53)' > "$OUT_DIR/tcpdump.log" 2>&1 &
CAPTURE_PID=$!
sleep 2
if ! kill -0 "$CAPTURE_PID" 2>/dev/null; then
  cat "$OUT_DIR/tcpdump.log"
  echo "::error::tcpdump did not start."
  exit 4
fi

if [[ -n "${ENGINEB_APK_URL:-}" ]]; then
  case "$ENGINEB_APK_URL" in
    https://*) ;;
    *) echo "::error::APK URL must use HTTPS."; exit 5 ;;
  esac
  echo "Downloading Engine B APK from the supplied HTTPS URL (URL is not logged)."
  curl --fail --location --retry 2 --connect-timeout 20 \
    --output "$OUT_DIR/Engine-B.apk" "$ENGINEB_APK_URL"
  ACTUAL_SHA256="$(sha256sum "$OUT_DIR/Engine-B.apk" | awk '{print $1}')"
  EXPECTED_SHA256="518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819"
  if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
    echo "::error::APK SHA-256 mismatch. Refusing to install a different build."
    echo "actual_sha256=$ACTUAL_SHA256" >> "$OUT_DIR/emulator-info.txt"
    exit 6
  fi
  echo "Verified Engine B v0.7.26 build 152 APK SHA-256."
  adb -s "$SERIAL" install -r "$OUT_DIR/Engine-B.apk" | tee "$OUT_DIR/apk-install.txt"

  # Grant runtime permissions. Avoid pm check-permission: this Android 15
  # image's package-manager shell does not implement that subcommand.
  : > "$OUT_DIR/android-permissions.txt"
  for permission in android.permission.POST_NOTIFICATIONS android.permission.CAMERA; do
    if adb -s "$SERIAL" shell pm grant com.oneftunnel.app "$permission" >> "$OUT_DIR/android-permissions.txt" 2>&1; then
      echo "$permission=grant-command-succeeded" | tee -a "$OUT_DIR/android-permissions.txt"
    else
      echo "$permission=grant-command-failed" | tee -a "$OUT_DIR/android-permissions.txt"
    fi
  done

  # Pre-authorize VpnService in this disposable emulator; do not enable
  # Always-on VPN or lockdown.
  if adb -s "$SERIAL" shell cmd appops set com.oneftunnel.app ACTIVATE_VPN allow >> "$OUT_DIR/android-permissions.txt" 2>&1; then
    echo "ACTIVATE_VPN=allow-command-succeeded" | tee -a "$OUT_DIR/android-permissions.txt"
  else
    echo "ACTIVATE_VPN=allow-command-failed" | tee -a "$OUT_DIR/android-permissions.txt"
  fi
  adb -s "$SERIAL" shell cmd appops get com.oneftunnel.app ACTIVATE_VPN \
    | tr -d '\\r' | tee -a "$OUT_DIR/android-permissions.txt" || true

  # Remove Android Doze battery restrictions for the test app.
  adb -s "$SERIAL" shell cmd deviceidle whitelist +com.oneftunnel.app \
    >> "$OUT_DIR/android-permissions.txt" 2>&1 || true
  adb -s "$SERIAL" shell cmd deviceidle whitelist \
    | tr -d '\\r' | grep -F com.oneftunnel.app \
    | tee -a "$OUT_DIR/android-permissions.txt" || true

  adb -s "$SERIAL" shell dumpsys package com.oneftunnel.app \
    > "$OUT_DIR/android-permission-dump.txt" 2>&1 || true
  for permission in android.permission.POST_NOTIFICATIONS android.permission.CAMERA; do
    if grep -F "$permission" "$OUT_DIR/android-permission-dump.txt" | grep -Fq 'granted=true'; then
      echo "$permission=verified-granted" | tee -a "$OUT_DIR/android-permissions.txt"
    else
      echo "$permission=grant-not-confirmed-in-dumpsys" | tee -a "$OUT_DIR/android-permissions.txt"
    fi
  done

  adb -s "$SERIAL" shell pm path com.oneftunnel.app | tee "$OUT_DIR/app-package-path.txt"

  # Import the profile using the app's declared ACTION_SEND + text/plain
  # handler. Keep the profile in an Actions secret; never write it to repo files.
  if [[ -z "${ENGINEB_PROFILE_URI:-}" ]]; then
    echo "::error::Missing repository Actions secret ENGINEB_PROFILE_URI. Add the profile URI as a secret, then rerun this workflow."
    exit 7
  fi
  case "$ENGINEB_PROFILE_URI" in
    ssh://*) ;;
    *) echo "::error::ENGINEB_PROFILE_URI must start with ssh://."; exit 8 ;;
  esac
  EXPECTED_PROFILE_LABEL="$(printf '%s' "$ENGINEB_PROFILE_URI" | sed 's/.*#//')"

  # Complete the app's first-run language gate before delivering ACTION_SEND.
  adb -s "$SERIAL" shell monkey -p com.oneftunnel.app -c android.intent.category.LAUNCHER 1 \
    > "$OUT_DIR/app-first-launch.txt" 2>&1 || true
  sleep 5
  adb -s "$SERIAL" shell uiautomator dump /sdcard/engineb-onboarding.xml \
    > "$OUT_DIR/onboarding-dump.txt" 2>&1 || true
  adb -s "$SERIAL" pull /sdcard/engineb-onboarding.xml "$OUT_DIR/onboarding-window.xml" \
    >> "$OUT_DIR/onboarding-dump.txt" 2>&1 || true
  if [[ -f "$OUT_DIR/onboarding-window.xml" ]] && grep -Fq 'languageIndonesianButton' "$OUT_DIR/onboarding-window.xml"; then
    read -r TAP_X TAP_Y < <(python3 - "$OUT_DIR/onboarding-window.xml" <<'PY'
import sys, xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
for node in root.iter("node"):
    if node.attrib.get("resource-id", "").endswith(":id/languageIndonesianButton"):
        left, top, right, bottom = map(int, node.attrib["bounds"].strip("[]").replace("][", ",").split(","))
        print((left + right) // 2, (top + bottom) // 2)
        break
else:
    raise SystemExit("Indonesian language button not found")
PY
)
    adb -s "$SERIAL" shell input tap "$TAP_X" "$TAP_Y"
    echo "first_run_language=Bahasa Indonesia" | tee "$OUT_DIR/onboarding-result.txt"
    sleep 8
  else
    echo "first_run_language=picker-not-present" | tee "$OUT_DIR/onboarding-result.txt"
  fi

  echo "Sending SSH SlowDNS profile to 1FTunnel via Android share intent (profile content redacted)."
  # Transfer via a private temporary file and base64 decode on-device so shell
  # metacharacters such as '&' and '#' never enter the adb command line.
  printf '%s' "$ENGINEB_PROFILE_URI" | base64 -w0 > "$OUT_DIR/profile-uri.b64"
  adb -s "$SERIAL" push "$OUT_DIR/profile-uri.b64" /data/local/tmp/engineb-profile-uri.b64 \
    > "$OUT_DIR/profile-transfer.txt" 2>&1
  rm -f "$OUT_DIR/profile-uri.b64"
  adb -s "$SERIAL" shell "am start -W -n com.oneftunnel.app/com.oneftunnel.app.MainActivity -a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT \"\$(base64 -d /data/local/tmp/engineb-profile-uri.b64)\"" \
    > "$OUT_DIR/profile-import.txt" 2>&1
  adb -s "$SERIAL" shell rm -f /data/local/tmp/engineb-profile-uri.b64
  sleep 8
  adb -s "$SERIAL" shell uiautomator dump /sdcard/engineb-window.xml \
    > "$OUT_DIR/uiautomator-dump.txt" 2>&1 || true
  adb -s "$SERIAL" pull /sdcard/engineb-window.xml "$OUT_DIR/profile-import-window.xml" \
    >> "$OUT_DIR/uiautomator-dump.txt" 2>&1 || true
  if [[ -f "$OUT_DIR/profile-import-window.xml" ]] && grep -Fq "$EXPECTED_PROFILE_LABEL" "$OUT_DIR/profile-import-window.xml"; then
    echo "profile_label_visible=bansos5" | tee "$OUT_DIR/profile-import-result.txt"
  else
    echo "profile_label_visible=not-detected; inspect screenshot and UI dump" | tee "$OUT_DIR/profile-import-result.txt"
  fi
  sleep 12
  adb -s "$SERIAL" shell dumpsys activity activities \
    | grep -E 'mResumedActivity|topResumedActivity|ResumedActivity' \
    > "$OUT_DIR/resumed-activity.txt" || true
else
  echo "No ENGINEB_APK_URL was supplied; this run validates QEMU/Android boot only."
fi

adb -s "$SERIAL" exec-out screencap -p > "$OUT_DIR/android-screen.png" || true
adb -s "$SERIAL" logcat -d -v threadtime -t 5000 > "$OUT_DIR/android-logcat-raw.txt" || true
# Redact the imported URI, credentials and static public key before artifacts
# leave the runner. The profile itself is never included in diagnostics.
if [[ -n "${ENGINEB_PROFILE_URI:-}" && -f "$OUT_DIR/android-logcat-raw.txt" ]]; then
  python3 - "$ENGINEB_PROFILE_URI" "$OUT_DIR/android-logcat-raw.txt" "$OUT_DIR/android-logcat.txt" <<'PY'
import re, sys
from urllib.parse import urlsplit
profile, source, target = sys.argv[1:]
text = open(source, encoding="utf-8", errors="replace").read()
text = text.replace(profile, "[PROFILE_URI_REDACTED]")
try:
    parsed = urlsplit(profile)
    if parsed.username:
        text = text.replace(parsed.username, "[USERNAME_REDACTED]")
    if parsed.password:
        text = text.replace(parsed.password, "[PASSWORD_REDACTED]")
except Exception:
    pass
text = re.sub(r"ssh://[^\s\"'<>]+", "[PROFILE_URI_REDACTED]", text)
text = re.sub(r"([?&]slowdnskey=)[0-9a-fA-F]{64}", r"\1[PUBLIC_KEY_REDACTED]", text)
open(target, "w", encoding="utf-8").write(text)
PY
  rm -f "$OUT_DIR/android-logcat-raw.txt"
else
  mv "$OUT_DIR/android-logcat-raw.txt" "$OUT_DIR/android-logcat.txt" 2>/dev/null || true
fi
adb -s "$SERIAL" shell dumpsys package com.oneftunnel.app \
  > "$OUT_DIR/engineb-package-dump.txt" 2>&1 || true

sleep 3
stop_capture
if [[ -f "$OUT_DIR/engineb-android-qemu-dns.pcap" ]]; then
  tcpdump -nn -r "$OUT_DIR/engineb-android-qemu-dns.pcap" \
    > "$OUT_DIR/pcap-decoded.txt" 2>&1 || true
fi

echo "Android emulator test script completed."
echo "Artifacts directory: $OUT_DIR"
