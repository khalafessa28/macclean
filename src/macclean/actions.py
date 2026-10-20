"""Closing a program the user picked, and logging every action this tool takes.

Only programs running under the user's own account are touched, and only after the caller
has asked the user. Nothing here deletes files.
"""

from __future__ import annotations

import json
import os
import signal
import time
from datetime import datetime

from macclean.store import LOGS_DIR
from macclean.util import run

ACTIONS_LOG = LOGS_DIR / "actions.log"

# Asks a running app to quit, like Cmd+Q. Never launches an app that isn't running.
QUIT_BY_ID = ["on run argv", "set target to item 1 of argv",
              "if application id target is running then tell application id target to quit", "end run"]
QUIT_BY_NAME = ["on run argv", "set target to item 1 of argv",
                "if application target is running then tell application target to quit", "end run"]


def log(action: str, **details) -> None:
    """Append one JSON line per action to ~/Library/Logs/macclean/actions.log."""
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    entry = {"time": datetime.now().astimezone().isoformat(timespec="seconds"), "action": action, **details}
    with open(ACTIONS_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def still_running(group: dict) -> list[int]:
    """Pids of the group still running the same program under this account.

    Checked right before every action, so a pid macOS has reused for another program is never touched.
    """
    expected = {pid: path for pid, path in group["procs"] if pid > 1 and pid != os.getpid()}
    if not expected:
        return []
    r = run(["ps", "-o", "pid=,uid=,stat=,comm=", "-p", ",".join(map(str, expected))], timeout=10,
            env={"LC_ALL": "C"})
    alive = []
    for line in r.out.splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4 and parts[0].isdigit() and parts[1].isdigit():
            pid, uid, state, path = int(parts[0]), int(parts[1]), parts[2], parts[3].strip()
            # A zombie ("Z") has already exited and only waits for its parent to notice.
            if uid == os.getuid() and expected.get(pid) == path and not state.startswith("Z"):
                alive.append(pid)
    return alive


def quit_app(group: dict) -> str:
    """Ask the app to quit. Returns "asked", "waiting" (it may be asking to save), "cancelled",
    "not-allowed" (macOS blocked the request) or "failed"."""
    target = group["bundle_id"] or group["name"]
    lines = QUIT_BY_ID if group["bundle_id"] else QUIT_BY_NAME
    args = ["osascript"]
    for line in lines:
        args += ["-e", line]
    r = run([*args, target], timeout=20)
    if r.ok:
        return "asked"
    if r.code == 124:
        return "waiting"
    if "-128" in r.err:
        return "cancelled"
    if "-1743" in r.err or "-10004" in r.err:
        return "not-allowed"
    return "failed"


def send(pids: list[int], sig: int = signal.SIGTERM) -> list[int]:
    """Send a signal to each pid. Returns the pids it was not allowed to signal."""
    refused = []
    for pid in pids:
        try:
            os.kill(pid, sig)
        except ProcessLookupError:
            pass
        except PermissionError:
            refused.append(pid)
    return refused


def wait_gone(group: dict, timeout: float) -> list[int]:
    """Wait until the group's processes exit. Returns the ones still running."""
    deadline = time.monotonic() + timeout
    while True:
        alive = still_running(group)
        if not alive or time.monotonic() >= deadline:
            return alive
        time.sleep(0.5)
