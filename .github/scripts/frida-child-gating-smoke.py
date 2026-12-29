#!/usr/bin/env python3
"""Exercise Frida Device child-added delivery and worker-side attach/resume."""

from __future__ import annotations

import os
import signal
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def main() -> int:
    try:
        import frida
    except Exception as exc:
        print(f"frida_import=failed:{type(exc).__name__}")
        return 2

    device = frida.get_local_device()
    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="frida-child-event-smoke")
    observed = threading.Event()
    sessions = []
    state = {
        "pid": 0,
        "path": "",
        "origin": "",
        "worker": "",
        "error": "",
    }

    def attach_and_resume(pid: int, path: str, origin: str) -> None:
        try:
            session = device.attach(pid)
            sessions.append(session)
            device.resume(pid)
            state.update(
                pid=pid,
                path=path,
                origin=origin,
                worker=threading.current_thread().name,
            )
        except Exception as exc:
            state["error"] = type(exc).__name__
            try:
                device.resume(pid)
            except Exception:
                pass
        finally:
            observed.set()

    def on_child_added(child) -> None:
        try:
            pid = int(child.pid)
        except Exception:
            return
        path = str(getattr(child, "path", "") or "")
        origin = str(getattr(child, "origin", "unknown") or "unknown").lower()
        try:
            # Match production: callbacks only snapshot metadata and enqueue.
            executor.submit(attach_and_resume, pid, path, origin)
        except RuntimeError:
            try:
                device.resume(pid)
            except Exception:
                pass

    parent_pid = 0
    parent_session = None
    device.on("child-added", on_child_added)
    try:
        # The shell is initially suspended by spawn(). Child gating holds the
        # exec replacement until the queued worker attaches and resumes it.
        parent_pid = int(device.spawn(["/bin/sh", "-c", "exec /bin/sleep 5"]))
        parent_session = device.attach(parent_pid)
        parent_session.enable_child_gating()
        device.resume(parent_pid)

        if not observed.wait(15):
            print("child_added_observed=false")
            return 3

        path_name = Path(state["path"]).name
        print(f"frida_version={frida.__version__}")
        print("child_added_observed=true")
        print(f"child_pid={state['pid']}")
        print(f"child_origin={state['origin']}")
        print(f"child_path_basename={path_name}")
        print(f"attach_worker={state['worker']}")
        print(f"worker_attach_error={state['error'] or 'none'}")

        if state["error"]:
            return 4
        if state["origin"] != "exec" or path_name != "sleep":
            return 5
        if not state["worker"].startswith("frida-child-event-smoke"):
            return 6
        print("frida_child_gating_smoke=PASS")
        return 0
    finally:
        try:
            device.off("child-added", on_child_added)
        except Exception:
            pass
        executor.shutdown(wait=True)
        if parent_pid > 0:
            try:
                os.kill(parent_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except Exception:
                pass
        for session in sessions:
            try:
                session.detach()
            except Exception:
                pass
        if parent_session is not None:
            try:
                parent_session.detach()
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
