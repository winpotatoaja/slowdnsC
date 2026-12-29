#!/usr/bin/env python3
"""Observe only Engine B's runtime Noise mode branch; never read key material."""

from __future__ import annotations

import argparse
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
import os
import signal
import sys
import threading
import time
from pathlib import Path

EXPECTED_LIBRARY_SHA256 = "d4159e146a04cf8a9f1efa06efdcb41b6194effa30b1c8ecfb0e0db62c6c6527"
TARGET_BASENAME = "libdnstt.so"


def append_status(path: Path, key: str, value: object) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(f"{key}={value}\n")
        handle.flush()


def append_event(path: Path, event: dict) -> None:
    record = {"unix_time": time.time(), **event}
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
        handle.flush()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--endpoint", default="127.0.0.1:27042")
    parser.add_argument("--parent-pid", type=int, default=0)
    parser.add_argument("--js-path", required=True)
    parser.add_argument("--library-file", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--status", required=True)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    args = parser.parse_args()

    js_path = Path(args.js_path)
    library_path = Path(args.library_file)
    output_path = Path(args.output)
    status_path = Path(args.status)
    for path in (output_path, status_path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")

    if not js_path.is_file() or not library_path.is_file():
        append_status(status_path, "instrumentation_error", "required_input_missing")
        return 2

    digest = hashlib.sha256(library_path.read_bytes()).hexdigest()
    append_status(status_path, "runtime_library_sha256", digest)
    if digest != EXPECTED_LIBRARY_SHA256:
        append_status(status_path, "instrumentation_error", "unexpected_libdnstt_sha256")
        return 3

    try:
        import frida
    except Exception as exc:
        append_status(status_path, "instrumentation_error", f"frida_import_failed:{type(exc).__name__}")
        return 4

    js_source = js_path.read_text(encoding="utf-8")
    manager = frida.get_device_manager()
    try:
        device = manager.add_remote_device(args.endpoint)
    except Exception as exc:
        append_status(status_path, "instrumentation_error", f"frida_device_lookup_failed:{type(exc).__name__}")
        return 5

    append_status(status_path, "frida_version", getattr(frida, "__version__", "unknown"))
    append_status(status_path, "frida_remote_endpoint", args.endpoint)

    state_lock = threading.Lock()
    event_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="frida-event-worker")
    queued_target_pids = set()
    target_process_seen = threading.Event()
    hooks_installed = threading.Event()
    branch_seen = threading.Event()
    kk_template_seen = threading.Event()
    fatal_error = threading.Event()
    attach_failure_seen = threading.Event()
    sessions = []
    scripts = []
    child_gating_sessions = []
    child_monitor_pids = set()
    selected_pattern = {"value": None}
    attach_attempted = set()
    stop_requested = threading.Event()

    def request_stop(signum, frame) -> None:
        stop_requested.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    def on_message(pid: int, message: dict, data) -> None:
        if message.get("type") == "send":
            payload = message.get("payload") or {}
            if not isinstance(payload, dict):
                return
            payload["target_pid"] = pid
            append_event(output_path, payload)
            event = payload.get("event")
            if event == "hooks_installed":
                if payload.get("module_under_mnt_expand") is not True:
                    append_status(status_path, "instrumentation_error", "module_not_under_mnt_expand")
                    fatal_error.set()
                    return
                branch_hook_ok = payload.get("keypair_branch_hook_installed") is True
                append_status(status_path, "module_under_mnt_expand", "true")
                append_status(status_path, "new_client_entry_hook_skipped", str(payload.get("new_client_entry_hook_skipped") is True).lower())
                append_status(status_path, "keypair_branch_hook_installed", str(branch_hook_ok).lower())
                append_status(status_path, "kk_template_copy_hook_installed", str(payload.get("kk_template_copy_hook_installed") is True).lower())
                if branch_hook_ok:
                    hooks_installed.set()
                    append_status(status_path, "hooks_installed", "true")
                else:
                    append_status(status_path, "hooks_installed", "false")
            elif event == "module_observer_installed":
                append_status(status_path, "module_observer_installed", "true")
            elif event == "module_observer_error":
                detail = " ".join(str(payload.get("description", "unknown")).split())[:180]
                append_status(status_path, "module_observer_error", detail)
            elif event == "module_waiting":
                append_status(status_path, "module_waiting_for_load", "true")
            elif event == "hook_install_error":
                hook_name = str(payload.get("hook", "unknown"))
                detail = " ".join(str(payload.get("description", "unknown")).split())[:240]
                append_status(status_path, "hook_install_error", f"{hook_name}:{detail}")
            elif event == "hook_install_result":
                append_status(status_path, "hook_install_result", f"{payload.get('hook', 'unknown')}:true")
            elif event == "applock_atomic":
                value = payload.get("value")
                if value in (0, 1):
                    append_status(status_path, "applock_atomic", value)
            elif event == "keypair_branch":
                available = payload.get("available")
                pattern = payload.get("noise_pattern")
                if available not in (True, False) or pattern not in ("NK", "KK"):
                    append_status(status_path, "instrumentation_error", "invalid_branch_observation")
                    fatal_error.set()
                    return
                selected_pattern["value"] = pattern
                append_status(status_path, "keypair_available", str(available).lower())
                append_status(status_path, "noise_pattern", pattern)
                append_status(status_path, "selected_template_va", payload.get("selected_template_va", "unknown"))
                branch_seen.set()
            elif event == "kk_template_copy":
                kk_template_seen.set()
                append_status(status_path, "kk_template_copy_seen", "true")
        elif message.get("type") == "error":
            append_event(output_path, {
                "event": "frida_script_error",
                "target_pid": pid,
                "description": message.get("description", "unknown")
            })
            fatal_error.set()

    def attach_target(
        pid: int,
        identifier: str,
        resume_after_attach: bool = False,
        discovery_source: str = "process-poll",
    ) -> None:
        with state_lock:
            if pid in attach_attempted:
                if resume_after_attach:
                    try:
                        device.resume(pid)
                    except Exception:
                        pass
                return
            attach_attempted.add(pid)

        target_process_seen.set()
        append_status(status_path, "target_process_seen", "true")
        append_status(status_path, "target_process_pid", pid)
        append_status(status_path, "target_process_identifier", identifier)
        append_status(status_path, "target_discovery_source", discovery_source)

        # A newly exec'd native child can briefly reject Frida's initial
        # injection. Retry only ProcessNotRespondingError, with a short bounded
        # backoff, and re-check that the same PID is still alive before retry.
        retry_delays = (0.5, 1.0, 2.0)
        final_error = None
        for attempt in range(1, len(retry_delays) + 2):
            session = None
            script = None
            try:
                session = device.attach(pid)
                script = session.create_script(js_source)
                script.on("message", lambda message, data: on_message(pid, message, data))
                script.load()
                sessions.append(session)
                scripts.append(script)
                append_status(status_path, "target_hook_attached", "true")
                append_status(status_path, "target_attach_attempts", attempt)
                final_error = None
                break
            except Exception as exc:
                final_error = exc
                error_type = type(exc).__name__
                error_detail = " ".join(str(exc).split())[:240] or "no_error_detail"
                append_status(status_path, "target_attach_attempt", f"{attempt}:{error_type}")
                append_status(status_path, "target_attach_error_detail", error_detail)

                if script is not None:
                    try:
                        script.unload()
                    except Exception:
                        pass
                if session is not None:
                    try:
                        session.detach()
                    except Exception:
                        pass

                if error_type != "ProcessNotRespondingError" or attempt > len(retry_delays):
                    break
                try:
                    process_still_exists = any(
                        int(process.pid) == pid for process in device.enumerate_processes()
                    )
                except Exception as scan_exc:
                    append_status(
                        status_path,
                        "target_attach_retry_process_scan",
                        f"failed:{type(scan_exc).__name__}"
                    )
                    process_still_exists = True
                if not process_still_exists:
                    append_status(status_path, "target_attach_retry", "stopped_process_disappeared")
                    break

                delay = retry_delays[attempt - 1]
                append_status(status_path, "target_attach_retry", f"attempt={attempt + 1};delay={delay}")
                time.sleep(delay)

        if final_error is not None:
            # Attach failures are scoped to this PID. A short-lived native
            # child can disappear while Frida injects; do not stop monitoring
            # because the app may launch another libdnstt.so process with a
            # different PID during the same connection attempt.
            append_status(status_path, "target_attach_attempts", attempt)
            append_status(
                status_path,
                "target_attach_failure",
                f"pid={pid};type={type(final_error).__name__}"
            )
            append_status(status_path, "target_attach_failure_seen", "true")
            attach_failure_seen.set()

        finally_resume = resume_after_attach
        if finally_resume:
            # Only spawn-gated processes are suspended. Enumerated live
            # processes must not be resumed as though they were suspended.
            try:
                device.resume(pid)
            except Exception:
                pass

    def queue_process_target(pid: int, identifier: str, discovery_source: str) -> None:
        # Process polling runs on the observer thread, but all Frida attach and
        # resume operations are serialized on the worker with device signals.
        with state_lock:
            if pid in attach_attempted or pid in queued_target_pids:
                return
            queued_target_pids.add(pid)

        def attach_when_ready() -> None:
            try:
                attach_target(
                    pid,
                    identifier,
                    resume_after_attach=False,
                    discovery_source=discovery_source,
                )
            finally:
                with state_lock:
                    queued_target_pids.discard(pid)

        try:
            event_executor.submit(attach_when_ready)
        except RuntimeError:
            with state_lock:
                queued_target_pids.discard(pid)

    def process_spawn_event(pid: int, identifier: str) -> None:
        if os.path.basename(identifier) == TARGET_BASENAME:
            attach_target(
                pid,
                identifier,
                resume_after_attach=True,
                discovery_source="spawn-gating",
            )
        else:
            try:
                device.resume(pid)
            except Exception:
                pass

    def on_spawn(spawn) -> None:
        # Frida callbacks must not perform synchronous attach() work. Snapshot
        # only the PID and executable identifier, then hand it to the worker.
        try:
            pid = int(spawn.pid)
        except Exception:
            return
        identifier = str(getattr(spawn, "identifier", "") or "")
        try:
            event_executor.submit(process_spawn_event, pid, identifier)
        except RuntimeError:
            try:
                device.resume(pid)
            except Exception:
                pass

    def attach_child_monitor(pid: int, origin: str) -> None:
        # A forked intermediate child may exec the native helper under the
        # same PID. Attach to the suspended fork child and enable child gating
        # so its later exec transition is observable before libdnstt runs.
        with state_lock:
            if pid in child_monitor_pids or pid in attach_attempted:
                try:
                    device.resume(pid)
                except Exception:
                    pass
                return
            child_monitor_pids.add(pid)

        session = None
        try:
            session = device.attach(pid)
            session.enable_child_gating()
            sessions.append(session)
            child_gating_sessions.append(session)
            append_status(status_path, "child_gating_monitor_attached", f"pid={pid};origin={origin}")
        except Exception as exc:
            append_status(
                status_path,
                "child_gating_monitor_attach_failure",
                f"pid={pid};origin={origin};type={type(exc).__name__}"
            )
            if session is not None:
                try:
                    session.detach()
                except Exception:
                    pass
        finally:
            # Child-gated processes must always be resumed, including when
            # optional instrumentation cannot be installed.
            try:
                device.resume(pid)
            except Exception:
                pass

    def process_child_added(
        pid: int,
        parent_pid: int,
        origin: str,
        path: str,
        identifier: str,
    ) -> None:
        # Child metadata contains executable path/argv; retain only the
        # basename, origin, and PIDs. Never log arguments or environment.
        basename = os.path.basename(path or identifier)
        append_status(
            status_path,
            "child_added_event",
            f"pid={pid};parent_pid={parent_pid};origin={origin};path={basename or 'unknown'}"
        )

        if basename == TARGET_BASENAME:
            attach_target(
                pid,
                path or identifier or TARGET_BASENAME,
                resume_after_attach=True,
                discovery_source=f"parent-child-{origin}",
            )
        elif origin == "fork":
            attach_child_monitor(pid, origin)
        else:
            try:
                device.resume(pid)
            except Exception:
                pass

    def on_child_added(child) -> None:
        # Keep the Frida Device signal callback non-blocking. The child stays
        # gated while the worker attaches instrumentation and then resumes it.
        try:
            pid = int(child.pid)
        except Exception:
            return
        try:
            parent_pid = int(getattr(child, "parent_pid", 0) or 0)
        except Exception:
            parent_pid = 0
        origin = str(getattr(child, "origin", "unknown") or "unknown").lower()
        path = str(getattr(child, "path", "") or "")
        identifier = str(getattr(child, "identifier", "") or "")
        try:
            event_executor.submit(
                process_child_added,
                pid,
                parent_pid,
                origin,
                path,
                identifier,
            )
        except RuntimeError:
            # Fail open during shutdown; never strand a gated child.
            try:
                device.resume(pid)
            except Exception:
                pass

    def attach_parent_process(pid: int) -> None:
        # libdnstt.so is an Android shared library loaded into the app process,
        # not normally a process whose name is "libdnstt.so". Attach the hook
        # agent to the app now; its ModuleObserver will install the safe VA
        # hooks when the native library is loaded after Connect.
        append_status(status_path, "parent_process_pid", pid)
        attach_target(
            pid,
            "com.oneftunnel.app",
            resume_after_attach=False,
            discovery_source="parent-process",
        )

        # Retain child gating as a fallback for builds that exec a separate
        # native helper instead of loading libdnstt.so in the app process.
        session = None
        try:
            session = device.attach(pid)
            session.enable_child_gating()
            sessions.append(session)
            child_gating_sessions.append(session)
            append_status(status_path, "parent_process_attached", "true")
            append_status(status_path, "parent_child_gating_enabled", "true")
        except Exception as exc:
            append_status(status_path, "parent_process_attached", "false")
            append_status(
                status_path,
                "parent_child_gating_error",
                f"{type(exc).__name__}:{' '.join(str(exc).split())[:180]}"
            )
            if session is not None:
                try:
                    session.detach()
                except Exception:
                    pass

    append_status(status_path, "event_dispatch_mode", "single_worker_queue")
    device.on("spawn-added", on_spawn)
    device.on("child-added", on_child_added)
    try:
        device.enable_spawn_gating()
        append_status(status_path, "spawn_gating_enabled", "true")
    except Exception as exc:
        append_status(status_path, "instrumentation_error", f"spawn_gating_failed:{type(exc).__name__}")
        try:
            device.off("spawn-added", on_spawn)
            device.off("child-added", on_child_added)
        except Exception:
            pass
        event_executor.shutdown(wait=True)
        return 6

    if args.parent_pid > 0:
        attach_parent_process(args.parent_pid)
    else:
        append_status(status_path, "parent_process_attached", "not_requested")

    # Initial scan covers a process that exists before the observer starts.
    # The native helper is usually launched only after the user presses
    # Connect, so the main loop below repeats this scan while the session runs.
    try:
        for process in device.enumerate_processes():
            if os.path.basename(process.name) == TARGET_BASENAME:
                queue_process_target(
                    int(process.pid),
                    str(process.name),
                    "initial-enumeration",
                )
    except Exception as exc:
        append_status(status_path, "initial_process_scan", f"failed:{type(exc).__name__}")

    append_status(status_path, "instrumentation_ready", "true")
    deadline = time.monotonic() + max(10, args.timeout_seconds)
    try:
        # Keep hooks installed for the whole official connection attempt.
        # A single native process may invoke NewClient more than once during
        # retries; retain every safe branch observation until the helper stops us.
        last_process_scan = 0.0
        process_scan_errors = 0
        process_inventory_seen = set()
        while time.monotonic() < deadline and not stop_requested.is_set():
            if fatal_error.is_set():
                break

            # Frida spawn notifications are not guaranteed for every
            # app-launched exec/fork path on Android. Re-enumerate throughout
            # the connection attempt so a late libdnstt.so child is attached.
            now = time.monotonic()
            if now - last_process_scan >= 0.05:
                last_process_scan = now
                try:
                    for process in device.enumerate_processes():
                        process_name = str(process.name)
                        if any(token in process_name.lower() for token in ("oneftunnel", "dnstt")):
                            inventory_item = f"{process.pid}:{process_name}"
                            if inventory_item not in process_inventory_seen:
                                process_inventory_seen.add(inventory_item)
                                append_status(status_path, "process_inventory", inventory_item)
                        if os.path.basename(process_name) == TARGET_BASENAME:
                            queue_process_target(
                                int(process.pid),
                                process_name,
                                "process-poll",
                            )
                except Exception as exc:
                    process_scan_errors += 1
                    if process_scan_errors == 1:
                        append_status(status_path, "process_poll_error", type(exc).__name__)
            time.sleep(0.05)
        append_status(status_path, "process_poll_errors", process_scan_errors)
    finally:
        # Stop new callbacks first, then finish every queued attach/resume task
        # before disabling gating and detaching the sessions they may use.
        try:
            device.off("spawn-added", on_spawn)
        except Exception:
            pass
        try:
            device.off("child-added", on_child_added)
        except Exception:
            pass
        event_executor.shutdown(wait=True)
        append_status(status_path, "event_worker_shutdown", "complete")
        try:
            device.disable_spawn_gating()
            append_status(status_path, "spawn_gating_enabled", "false")
        except Exception:
            pass
        for session in child_gating_sessions:
            try:
                session.disable_child_gating()
            except Exception:
                pass
        for script in scripts:
            try:
                script.unload()
            except Exception:
                pass
        for session in sessions:
            try:
                session.detach()
            except Exception:
                pass

    append_status(status_path, "target_process_seen", str(target_process_seen.is_set()).lower())
    append_status(status_path, "target_attach_failure_seen", str(attach_failure_seen.is_set()).lower())
    completed = branch_seen.is_set() and hooks_installed.is_set()
    append_status(status_path, "noise_pattern_observed", str(completed).lower())
    if completed:
        append_status(status_path, "instrumentation_result", "PASS")
        return 0
    if fatal_error.is_set():
        append_status(status_path, "instrumentation_result", "FAIL")
        return 7
    append_status(status_path, "instrumentation_result", "NO_PATTERN_OBSERVED")
    return 8


if __name__ == "__main__":
    raise SystemExit(main())
