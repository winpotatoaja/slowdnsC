    raise SystemExit(124)
raise SystemExit(result.returncode)
  ' "$seconds" adb -s "$SERIAL" "$@"
}

ANDROID_SCREEN_OFF_TIMEOUT_MS=3600000

ensure_android_awake() {
  local tag="${1:-checkpoint}"
  local prefix="$OUT_DIR/android-awake-$tag"
  local stay_setting screen_timeout wakefulness stay_on is_powered

  echo "android_power_awake_checkpoint=$tag"

  # The Android guest must not inherit its 60-second default display timeout.
  # svc power stayon enables AC/USB/wireless keep-awake; the explicit setting
  # and one-hour timeout make the policy observable and resilient on QEMU.
  adb_bounded 12 shell svc power stayon true > "$prefix-stayon-command.txt" 2>&1
  adb_bounded 12 shell settings put global stay_on_while_plugged_in 7 \
    >> "$prefix-stayon-command.txt" 2>&1
  adb_bounded 12 shell settings put system screen_off_timeout "$ANDROID_SCREEN_OFF_TIMEOUT_MS" \
    > "$prefix-screen-timeout-command.txt" 2>&1

  # Wake the display and dismiss a lock screen if the guest surfaced one.
  adb_bounded 12 shell input keyevent 224 > "$prefix-wakeup-command.txt" 2>&1
  adb_bounded 12 shell wm dismiss-keyguard > "$prefix-dismiss-keyguard.txt" 2>&1 || true
  sleep 2

  stay_setting="$(adb_bounded 12 shell settings get global stay_on_while_plugged_in 2>/dev/null | tr -d '\r' || true)"
  screen_timeout="$(adb_bounded 12 shell settings get system screen_off_timeout 2>/dev/null | tr -d '\r' || true)"
  adb_bounded 15 shell dumpsys power > "$prefix-dumpsys-power.txt" 2>&1
  adb_bounded 15 shell dumpsys window policy > "$prefix-window-policy.txt" 2>&1 || true
  adb_bounded 12 shell dumpsys battery > "$prefix-dumpsys-battery.txt" 2>&1 || true

  wakefulness="$(sed -n 's/.*mWakefulness=\([^,[:space:]]*\).*/\1/p' "$prefix-dumpsys-power.txt" | head -n 1)"
  stay_on="$(sed -n 's/.*mStayOn=\([^,[:space:]]*\).*/\1/p' "$prefix-dumpsys-power.txt" | head -n 1)"
  is_powered="$(sed -n 's/.*mIsPowered=\([^,[:space:]]*\).*/\1/p' "$prefix-dumpsys-power.txt" | head -n 1)"

  {
    echo "android_power_${tag}_stay_on_while_plugged_in=$stay_setting"
    echo "android_power_${tag}_screen_off_timeout_ms=$screen_timeout"
    echo "android_power_${tag}_wakefulness=${wakefulness:-not_observed}"
    echo "android_power_${tag}_mStayOn=${stay_on:-not_observed}"
    echo "android_power_${tag}_mIsPowered=${is_powered:-not_observed}"
    grep -E 'mShowingLockscreen=|isStatusBarKeyguard=|mDreamingLockscreen=|awake=' \
      "$prefix-window-policy.txt" 2>/dev/null | sed "s/^/android_power_${tag}_window_policy: /" || true
  } | tee "$prefix-summary.txt"

  if [[ "$stay_setting" != "7" ]]; then
    echo "::error::Android keep-awake policy did not persist (stay_on_while_plugged_in=$stay_setting)."
    return 1
  fi
  if [[ ! "$screen_timeout" =~ ^[0-9]+$ ]] || (( screen_timeout < ANDROID_SCREEN_OFF_TIMEOUT_MS )); then
    echo "::error::Android screen_off_timeout is below the required 3600000 ms (observed: $screen_timeout)."
    return 1
  fi
  if [[ "$wakefulness" != "Awake" ]]; then
    echo "::error::Android guest is not Awake at checkpoint $tag (observed: ${wakefulness:-unknown}); refusing to launch the app."
    return 1
  fi

  if [[ "$is_powered" == "true" && "$stay_on" != "true" ]]; then
    echo "::warning::Guest reports powered=true but mStayOn is not true; retain the one-hour timeout evidence and inspect the power dump."
  fi
  echo "android_power_${tag}_awake_verified=true"
}

stop_process_monitor() {
  if [[ -n "$PROCESS_MONITOR_PID" ]]; then
    adb_bounded 8 shell touch /data/local/tmp/engineb-native-monitor.stop >/dev/null 2>&1 || true