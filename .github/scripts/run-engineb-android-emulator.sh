#!/usr/bin/env bash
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

  # Grant every user-requestable runtime permission declared by this APK.
  # The current build declares POST_NOTIFICATIONS and CAMERA as runtime permissions.
  : > "$OUT_DIR/android-permissions.txt"
  for permission in android.permission.POST_NOTIFICATIONS android.permission.CAMERA; do
    if adb -s "$SERIAL" shell pm grant com.oneftunnel.app "$permission" >> "$OUT_DIR/android-permissions.txt" 2>&1; then
      echo "$permission=granted" | tee -a "$OUT_DIR/android-permissions.txt"
    else
      echo "$permission=grant-command-failed" | tee -a "$OUT_DIR/android-permissions.txt"
    fi
    adb -s "$SERIAL" shell pm check-permission "$permission" com.oneftunnel.app \
      | tr -d '\\r' | sed "s#^#$permission check=#" \
      | tee -a "$OUT_DIR/android-permissions.txt"
  done

  # Pre-consent this app for Android VpnService via its ACTIVATE_VPN app-op.
  # This does not enable Always-on VPN or lockdown; an actual profile is still
  # required before the app can establish a tunnel.
  adb -s "$SERIAL" shell cmd appops set com.oneftunnel.app ACTIVATE_VPN allow \
    >> "$OUT_DIR/android-permissions.txt" 2>&1
  adb -s "$SERIAL" shell cmd appops get com.oneftunnel.app ACTIVATE_VPN \
    | tr -d '\\r' | tee -a "$OUT_DIR/android-permissions.txt"

  # Remove Android Doze battery restrictions for the test app.
  adb -s "$SERIAL" shell cmd deviceidle whitelist +com.oneftunnel.app \
    >> "$OUT_DIR/android-permissions.txt" 2>&1
  adb -s "$SERIAL" shell cmd deviceidle whitelist \
    | tr -d '\\r' | grep -F com.oneftunnel.app \
    | tee -a "$OUT_DIR/android-permissions.txt" || true

  adb -s "$SERIAL" shell dumpsys package com.oneftunnel.app \
    | sed -n '/requested permissions:/,/install permissions:/p; /runtime permissions:/,/^ *Packages:/p' \
    > "$OUT_DIR/android-permission-dump.txt" || true

  adb -s "$SERIAL" shell pm path com.oneftunnel.app | tee "$OUT_DIR/app-package-path.txt"
  adb -s "$SERIAL" shell monkey -p com.oneftunnel.app -c android.intent.category.LAUNCHER 1 \
    > "$OUT_DIR/app-launch.txt" 2>&1 || true
  sleep 20
  adb -s "$SERIAL" shell dumpsys activity activities \
    | grep -E 'mResumedActivity|topResumedActivity|ResumedActivity' \
    > "$OUT_DIR/resumed-activity.txt" || true
else
  echo "No ENGINEB_APK_URL was supplied; this run validates QEMU/Android boot only."
fi

adb -s "$SERIAL" exec-out screencap -p > "$OUT_DIR/android-screen.png" || true
adb -s "$SERIAL" logcat -d -v threadtime -t 5000 > "$OUT_DIR/android-logcat.txt" || true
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
