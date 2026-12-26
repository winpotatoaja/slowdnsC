#!/usr/bin/env bash
# Engine B Android UI profile import: Config > Aksi config > Impor Link; sensitive clipboard paste; integrated run #9
set -Eeuo pipefail

OUT_DIR="${RUNNER_TEMP:-/tmp}/engineb-android-emulator"
mkdir -p "$OUT_DIR"
CAPTURE_PID=""
SLOWDNS_NS=""

stop_capture() {
  if [[ -n "$CAPTURE_PID" ]]; then
    sudo kill -INT "$CAPTURE_PID" 2>/dev/null || true
    wait "$CAPTURE_PID" 2>/dev/null || true
    CAPTURE_PID=""
  fi
  # Remove credential-bearing temporary payloads even if the job exits early.
  rm -f "$OUT_DIR/profile-uri.b64" "$OUT_DIR/android-logcat-raw.txt"
  rm -f "$RUNNER_TEMP"/engineb-ui-*.raw.xml
  rm -rf "$RUNNER_TEMP/engineb-clipboard-helper"
  if [[ -n "${SERIAL:-}" ]]; then
    adb -s "$SERIAL" uninstall org.engineb.clipboard >/dev/null 2>&1 || true
    adb -s "$SERIAL" shell rm -f /data/local/tmp/engineb-profile-uri.b64 >/dev/null 2>&1 || true
  fi
}
trap stop_capture EXIT

# UIAutomator helpers: snapshots are sanitized before they enter artifacts.
ui_snapshot() {
  local tag="$1"
  local remote="/sdcard/engineb-ui-$tag.xml"
  local raw="$RUNNER_TEMP/engineb-ui-$tag.raw.xml"
  adb -s "$SERIAL" shell uiautomator dump "$remote" > "$OUT_DIR/$tag-dump.txt" 2>&1 || return 1
  adb -s "$SERIAL" pull "$remote" "$raw" > /dev/null 2>&1 || return 1
  python3 - "$raw" "$OUT_DIR/$tag.xml" "$tag" <<'PY'
import os, sys, xml.etree.ElementTree as ET
src, dst, tag = sys.argv[1:]
tree = ET.parse(src)
root = tree.getroot()
if tag == "profile-filled":
    expected = os.environ.get("ENGINEB_PROFILE_URI", "")
    exact = any(
        "EditText" in n.attrib.get("class", "")
        and n.attrib.get("text", "") == expected
        for n in root.iter("node")
    )
    with open(os.path.join(os.path.dirname(dst), "profile-field-verification.txt"), "w") as f:
        f.write("profile_field_exact_match=" + ("true" if exact else "false") + "\n")
for node in root.iter("node"):
    cls = node.attrib.get("class", "")
    for key in ("text", "content-desc"):
        value = node.attrib.get(key, "")
        if "EditText" in cls or "ssh://" in value or "slowdnskey=" in value:
            if value:
                node.set(key, "[REDACTED length=%d]" % len(value))
tree.write(dst, encoding="utf-8", xml_declaration=True)
PY
  rm -f "$raw"
}

ui_find_center() {
  local mode="$1"
  local needle="$2"
  local tag="$3"
  python3 - "$OUT_DIR/$tag.xml" "$mode" "$needle" <<'PY'
import re, sys, xml.etree.ElementTree as ET
path, mode, needle = sys.argv[1:]
root = ET.parse(path).getroot()
nodes = list(root.iter("node"))
parents = {child: parent for parent in nodes for child in list(parent)}
needle_l = needle.strip().casefold()

def match(node):
    a = node.attrib
    if mode == "id":
        return a.get("resource-id", "").endswith(needle)
    if mode == "edit":
        return "EditText" in a.get("class", "")
    vals = [a.get("text", ""), a.get("content-desc", "")]
    vals = [v.strip().casefold() for v in vals if v]
    if mode == "label":
        return needle_l in vals
    if mode == "contains":
        return any(needle_l in v for v in vals)
    return False

matches = [n for n in nodes if match(n)]
candidates = []
for node in matches:
    target = node
    if mode != "edit":
        while target is not None and target.attrib.get("clickable") != "true":
            target = parents.get(target)
        if target is None:
            target = node
    bounds = target.attrib.get("bounds", "")
    nums = list(map(int, re.findall(r"\d+", bounds)))
    if len(nums) != 4:
        continue
    x1, y1, x2, y2 = nums
    if x2 <= x1 or y2 <= y1:
        continue
    candidates.append(((x2-x1)*(y2-y1), (x1+x2)//2, (y1+y2)//2))
if not candidates:
    raise SystemExit(1)
candidates.sort()
print(candidates[0][1], candidates[0][2])
PY
}

ui_tap() {
  local mode="$1"
  local needle="$2"
  local tag="$3"
  local xy
  xy="$(ui_find_center "$mode" "$needle" "$tag")" || {
    echo "ui_click_failed mode=$mode target=$needle snapshot=$tag"
    return 1
  }
  read -r UI_X UI_Y <<< "$xy"
  adb -s "$SERIAL" shell input tap "$UI_X" "$UI_Y"
  echo "ui_click_ok mode=$mode target=$needle"
}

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

  # Validate profile secret and extract its non-secret label / nameserver.
  if [[ -z "$ENGINEB_PROFILE_URI" ]]; then
    echo "::error::Missing repository Actions secret ENGINEB_PROFILE_URI."
    exit 7
  fi
  case "$ENGINEB_PROFILE_URI" in
    ssh://*) ;;
    *) echo "::error::ENGINEB_PROFILE_URI must start with ssh://."; exit 8 ;;
  esac
  EXPECTED_PROFILE_LABEL="$(python3 - <<'PY'
import os
from urllib.parse import urlsplit
print(urlsplit(os.environ["ENGINEB_PROFILE_URI"]).fragment)
PY
)"
  SLOWDNS_NS="$(python3 - <<'PY'
import os
from urllib.parse import urlsplit, parse_qs
u = urlsplit(os.environ["ENGINEB_PROFILE_URI"])
print(parse_qs(u.query).get("slowdns", [""])[0])
PY
)"
  if [[ -z "$EXPECTED_PROFILE_LABEL" || -z "$SLOWDNS_NS" ]]; then
    echo "::error::Profile URI is missing its label fragment or slowdns parameter."
    exit 9
  fi
  echo "profile_label_expected=$EXPECTED_PROFILE_LABEL" | tee "$OUT_DIR/profile-import-result.txt"
  echo "slowdns_nameserver=$SLOWDNS_NS" | tee -a "$OUT_DIR/profile-import-result.txt"

  # First-run language chooser: pick Indonesian only when it is visible.
  adb -s "$SERIAL" shell monkey -p com.oneftunnel.app -c android.intent.category.LAUNCHER 1 \
    > "$OUT_DIR/app-first-launch.txt" 2>&1 || true
  sleep 5
  ui_snapshot onboarding-window || true
  if grep -Fq 'languageIndonesianButton' "$OUT_DIR/onboarding-window.xml" 2>/dev/null; then
    ui_tap id languageIndonesianButton onboarding-window
    echo "first_run_language=Bahasa Indonesia" | tee "$OUT_DIR/onboarding-result.txt"
    sleep 8
  else
    echo "first_run_language=picker-not-present" | tee "$OUT_DIR/onboarding-result.txt"
  fi

  # APK parser p3.w.p(String) is reached from Config -> Config Actions -> Import Link.
  # Neither ACTION_SEND/EXTRA_TEXT nor ACTION_VIEW ssh:// reaches that parser.
  echo "Importing SSH SlowDNS through Config > Aksi config > Impor Link."
  ui_snapshot home-before-config
  ui_tap id nav_config home-before-config
  sleep 2
  ui_snapshot config-tab
  if ! ui_tap label "Aksi config" config-tab; then
    if ! ui_tap label "Aksi Config" config-tab; then
      echo "::error::Config actions control was not found."
      exit 20
    fi
  fi
  sleep 1
  ui_snapshot config-actions-menu
  if ! ui_tap label "Impor Link" config-actions-menu; then
    if ! ui_tap label "Import Link" config-actions-menu; then
      echo "::error::Import Link menu item was not found."
      exit 21
    fi
  fi
  sleep 2
  ui_snapshot import-link-dialog
  if ! ui_tap edit "" import-link-dialog; then
    echo "::error::Import Link text field was not found."
    exit 22
  fi

  # AOSP Android 15 has no clipboard shell command and "input text" drops
  # characters from URI payloads. Build a temporary foreground helper APK that
  # uses Android ClipboardManager, marks the clip sensitive, and pastes into the
  # focused EditText. Only a base64 intent extra is passed; nothing is logged.
  CLIP_HELPER_DIR="$RUNNER_TEMP/engineb-clipboard-helper"
  mkdir -p "$CLIP_HELPER_DIR/src" "$CLIP_HELPER_DIR/classes" "$CLIP_HELPER_DIR/dex"
  SDK_ROOT="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  ANDROID_JAR="$SDK_ROOT/platforms/android-35/android.jar"
  BUILD_TOOLS="$(find "$SDK_ROOT/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
  for tool in "$BUILD_TOOLS/aapt" "$BUILD_TOOLS/d8" "$BUILD_TOOLS/zipalign" "$BUILD_TOOLS/apksigner"; do
    if [[ ! -x "$tool" ]]; then
      echo "::error::Android build tool is missing: $(basename "$tool")"
      exit 25
    fi
  done
  if [[ ! -f "$ANDROID_JAR" ]]; then
    echo "::error::Android API 35 android.jar is missing."
    exit 25
  fi
  cat > "$CLIP_HELPER_DIR/AndroidManifest.xml" <<'XML'
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.engineb.clipboard">
  <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="35" />
  <application android:allowBackup="false" android:label="Temporary Clipboard Helper" android:theme="@android:style/Theme.Translucent.NoTitleBar">
    <activity android:name=".ClipboardActivity" android:exported="true" android:excludeFromRecents="true" />
  </application>
</manifest>
XML
  cat > "$CLIP_HELPER_DIR/src/ClipboardActivity.java" <<'JAVA'
package org.engineb.clipboard;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.os.Build;
import android.os.Bundle;
import android.os.PersistableBundle;
import android.util.Base64;
import android.util.Log;
import java.nio.charset.StandardCharsets;

public final class ClipboardActivity extends Activity {
    private static final String TAG = "EngineBClipboardHelper";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        try {
            String encoded = getIntent().getStringExtra("uri_b64");
            if (encoded == null || encoded.isEmpty()) {
                throw new IllegalArgumentException("missing payload");
            }
            byte[] bytes = Base64.decode(encoded, Base64.DEFAULT);
            String payload = new String(bytes, StandardCharsets.UTF_8);
            ClipData clip = ClipData.newPlainText("Sensitive profile", payload);
            if (Build.VERSION.SDK_INT >= 33) {
                PersistableBundle extras = new PersistableBundle();
                extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
                clip.getDescription().setExtras(extras);
            }
            ClipboardManager manager = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            manager.setPrimaryClip(clip);
            ClipData check = manager.getPrimaryClip();
            boolean exact = check != null && check.getItemCount() == 1
                    && payload.contentEquals(check.getItemAt(0).coerceToText(this));
            if (!exact) {
                throw new IllegalStateException("clipboard verification failed");
            }
            Log.i(TAG, "clipboard_set_exact=true");
        } catch (Throwable error) {
            Log.e(TAG, "clipboard_set_exact=false error=" + error.getClass().getSimpleName());
        } finally {
            finish();
        }
    }
}
JAVA
  javac -encoding UTF-8 -source 8 -target 8 -classpath "$ANDROID_JAR" \
    -d "$CLIP_HELPER_DIR/classes" "$CLIP_HELPER_DIR/src/ClipboardActivity.java"
  "$BUILD_TOOLS/d8" --min-api 23 --lib "$ANDROID_JAR" \
    --output "$CLIP_HELPER_DIR/dex" "$CLIP_HELPER_DIR/classes/ClipboardActivity.class"
  "$BUILD_TOOLS/aapt" package -f -M "$CLIP_HELPER_DIR/AndroidManifest.xml" \
    -I "$ANDROID_JAR" -F "$CLIP_HELPER_DIR/unsigned.apk"
  (cd "$CLIP_HELPER_DIR/dex" && zip -q "$CLIP_HELPER_DIR/unsigned.apk" classes.dex)
  keytool -genkeypair -noprompt -keystore "$CLIP_HELPER_DIR/signing.jks" \
    -storepass temporary-only -keypass temporary-only -alias helper \
    -keyalg RSA -keysize 2048 -validity 2 -dname "CN=Temporary Clipboard Helper"
  "$BUILD_TOOLS/zipalign" -f 4 "$CLIP_HELPER_DIR/unsigned.apk" "$CLIP_HELPER_DIR/aligned.apk"
  "$BUILD_TOOLS/apksigner" sign --ks "$CLIP_HELPER_DIR/signing.jks" \
    --ks-pass pass:temporary-only --key-pass pass:temporary-only \
    --out "$CLIP_HELPER_DIR/helper.apk" "$CLIP_HELPER_DIR/aligned.apk"
  adb -s "$SERIAL" install -r "$CLIP_HELPER_DIR/helper.apk" > "$OUT_DIR/clipboard-helper-install.txt"
  adb -s "$SERIAL" logcat -c
  PROFILE_URI_B64="$(printf '%s' "$ENGINEB_PROFILE_URI" | base64 | tr -d '\r\n')"
  adb -s "$SERIAL" shell am start -W -n org.engineb.clipboard/.ClipboardActivity \
    --es uri_b64 "$PROFILE_URI_B64" > "$OUT_DIR/clipboard-helper-launch.txt" 2>&1
  unset PROFILE_URI_B64
  sleep 2
  if ! adb -s "$SERIAL" logcat -d -s EngineBClipboardHelper:I 2>/dev/null \
      | grep -Fq 'clipboard_set_exact=true'; then
    echo "::error::Temporary Android clipboard helper could not verify the sensitive payload."
    exit 26
  fi
  ui_snapshot import-link-dialog-after-clipboard
  ui_tap edit "" import-link-dialog-after-clipboard
  adb -s "$SERIAL" shell input keyevent 279
  sleep 1
  ui_snapshot profile-filled
  if ! grep -Fq 'profile_field_exact_match=true' "$OUT_DIR/profile-field-verification.txt"; then
    echo "::error::Pasted EditText contents do not exactly match ENGINEB_PROFILE_URI."
    exit 23
  fi
  adb -s "$SERIAL" uninstall org.engineb.clipboard > /dev/null 2>&1 || true
  rm -rf "$CLIP_HELPER_DIR"
  echo "profile_field_exact_match=true" | tee -a "$OUT_DIR/profile-import-result.txt"
  adb -s "$SERIAL" shell input keyevent 4 || true
  sleep 1
  ui_snapshot import-dialog-ready
  if ! ui_tap label "Impor" import-dialog-ready; then
    if ! ui_tap label "Import" import-dialog-ready; then
      echo "::error::Import button was not found."
      exit 24
    fi
  fi
  sleep 6
  ui_snapshot profile-import-window
  if ! grep -Fq "$EXPECTED_PROFILE_LABEL" "$OUT_DIR/profile-import-window.xml"; then
    ui_tap id nav_config profile-import-window || true
    sleep 2
    ui_snapshot profile-config-check
  fi
  IMPORTED=false
  for snapshot in profile-import-window profile-config-check; do
    if [[ -f "$OUT_DIR/$snapshot.xml" ]] && grep -Fq "$EXPECTED_PROFILE_LABEL" "$OUT_DIR/$snapshot.xml"; then
      IMPORTED=true
      break
    fi
  done
  echo "profile_imported=$IMPORTED" | tee -a "$OUT_DIR/profile-import-result.txt"

  if [[ "$IMPORTED" == "true" ]]; then
    # Prove persistence across an app process restart before attempting VPN.
    adb -s "$SERIAL" shell am force-stop com.oneftunnel.app
    adb -s "$SERIAL" shell monkey -p com.oneftunnel.app -c android.intent.category.LAUNCHER 1 \
      > "$OUT_DIR/app-relaunch.txt" 2>&1 || true
    sleep 5
    ui_snapshot after-relaunch-home
    if ! grep -Fq "$EXPECTED_PROFILE_LABEL" "$OUT_DIR/after-relaunch-home.xml"; then
      ui_tap id nav_config after-relaunch-home || true
      sleep 2
      ui_snapshot after-relaunch-config
    fi
    PERSISTED=false
    for snapshot in after-relaunch-home after-relaunch-config; do
      if [[ -f "$OUT_DIR/$snapshot.xml" ]] && grep -Fq "$EXPECTED_PROFILE_LABEL" "$OUT_DIR/$snapshot.xml"; then
        PERSISTED=true
        break
      fi
    done
    echo "profile_persisted_after_restart=$PERSISTED" | tee -a "$OUT_DIR/profile-import-result.txt"

    if [[ "$PERSISTED" == "true" ]]; then
      # Return to Home. If no profile is selected, open the spinner and select this label.
      if grep -Fq "$EXPECTED_PROFILE_LABEL" "$OUT_DIR/after-relaunch-config.xml" 2>/dev/null; then
        ui_tap id nav_home after-relaunch-config || true
      else
        ui_tap id nav_home after-relaunch-home || true
      fi
      sleep 2
      ui_snapshot home-before-connect
      SELECTED_SNAPSHOT="home-before-connect"
      if ! grep -Fq "$EXPECTED_PROFILE_LABEL" "$OUT_DIR/home-before-connect.xml"; then
        ui_tap id configSpinner home-before-connect
        sleep 1
        ui_snapshot profile-spinner
        ui_tap label "$EXPECTED_PROFILE_LABEL" profile-spinner
        sleep 2
        ui_snapshot home-profile-selected
        SELECTED_SNAPSHOT="home-profile-selected"
      fi
      if grep -Fq "$EXPECTED_PROFILE_LABEL" "$OUT_DIR/$SELECTED_SNAPSHOT.xml"; then
        echo "selected_profile=$EXPECTED_PROFILE_LABEL" | tee -a "$OUT_DIR/profile-import-result.txt"
        ui_tap id connectButton "$SELECTED_SNAPSHOT"
        sleep 4
        ui_snapshot vpn-consent-or-connecting
        if grep -Eiq 'wants to set up a VPN connection|connection request|permintaan koneksi' \
          "$OUT_DIR/vpn-consent-or-connecting.xml"; then
          if ui_tap label "OK" vpn-consent-or-connecting || ui_tap label "Izinkan" vpn-consent-or-connecting; then
            echo "vpn_system_consent=accepted" | tee -a "$OUT_DIR/profile-import-result.txt"
          fi
        fi
        sleep 30
        ui_snapshot connection-state
        if grep -Eiq 'Terhubung|Connected|Putuskan|Disconnect' "$OUT_DIR/connection-state.xml"; then
          echo "connection_state=connected-indicator-visible" | tee -a "$OUT_DIR/profile-import-result.txt"
        else
          echo "connection_state=no-connected-indicator" | tee -a "$OUT_DIR/profile-import-result.txt"
        fi
      else
        echo "connect_skipped=profile_not_selected" | tee -a "$OUT_DIR/profile-import-result.txt"
      fi
    else
      echo "connect_skipped=profile_not_persistent" | tee -a "$OUT_DIR/profile-import-result.txt"
    fi
  else
    echo "connect_skipped=profile_import_not_confirmed" | tee -a "$OUT_DIR/profile-import-result.txt"
    # Never publish a screenshot while the import EditText may contain credentials.
    adb -s "$SERIAL" shell input keyevent 3 || true
  fi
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
  if [[ -n "$SLOWDNS_NS" ]]; then
    if grep -Fqi "$SLOWDNS_NS" "$OUT_DIR/pcap-decoded.txt"; then
      echo "slowdns_nameserver_seen_in_pcap=true" | tee -a "$OUT_DIR/profile-import-result.txt"
    else
      echo "slowdns_nameserver_seen_in_pcap=false" | tee -a "$OUT_DIR/profile-import-result.txt"
    fi
  fi
fi

echo "Android emulator test script completed."
echo "Artifacts directory: $OUT_DIR"
