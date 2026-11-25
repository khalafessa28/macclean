"""Low free-space alert: turning it on and off.

A small background job (a macOS LaunchAgent) runs low_space_check.py every 30 minutes. When free space
drops below the chosen limit, it shows a notification and opens Terminal with a scan, so the scan runs
with Terminal's Full Disk Access.
"""

from __future__ import annotations

import os
import plistlib
import re
import shlex
import shutil
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

from macclean import low_space_check, rules, system
from macclean.low_space_check import free_bytes, read_json, write_json
from macclean.store import APP_DIR, LOGS_DIR
from macclean.util import HOME, run

LABEL = "com.macclean.lowspace"
PLIST = Path(HOME, "Library/LaunchAgents", f"{LABEL}.plist")

DEFAULT_BELOW_GB = 20
MIN_GB, MAX_GB = 1, 2000
CHECK_EVERY = 30 * 60  # seconds
LATE_AFTER = timedelta(hours=2)  # a check older than this means the background job isn't running


def _config() -> Path:
    return APP_DIR / "config.json"


def _state() -> Path:
    return APP_DIR / "watch-state.json"


def _check_script() -> Path:
    return APP_DIR / "low_space_check.py"


def _scan_script() -> Path:
    return APP_DIR / "low-space-scan.command"


def _watch_config() -> dict:
    cfg = read_json(_config()).get("watch")
    return cfg if isinstance(cfg, dict) else {}


def settings() -> dict:
    cfg = _watch_config()
    below = cfg.get("below_gb")
    return {"enabled": bool(cfg.get("enabled")), "below_gb": below if valid_limit(below) else DEFAULT_BELOW_GB,
            "terminal": cfg.get("terminal") or "Terminal"}


def valid_limit(below) -> bool:
    return isinstance(below, (int, float)) and not isinstance(below, bool) and MIN_GB <= below <= MAX_GB


def _save_settings(**changes) -> None:
    cfg = read_json(_config())
    cfg["watch"] = {**settings(), "title": rules.LOW_SPACE_TITLE, "message": rules.LOW_SPACE_MESSAGE, **changes}
    write_json(_config(), cfg)


# --- the background job ------------------------------------------------------------

def launch_agent(python: str | None = None) -> dict:
    # The real Python file, not a project's virtual environment: that may sit on the Desktop, which
    # background jobs can't read. -I and -S keep it from loading anything but the standard library.
    python = python or os.path.realpath(sys.executable)
    return {
        "Label": LABEL,
        "ProgramArguments": [python, "-I", "-S", str(_check_script()), str(APP_DIR)],
        "StartInterval": CHECK_EVERY,
        "RunAtLoad": True,
        # Normal priority on purpose. The check takes a fraction of a second, but at the lowest priority
        # it didn't start at all while the Mac was busy (measured: 27 seconds instead of 4).
        "StandardOutPath": str(LOGS_DIR / "watch.log"),
        "StandardErrorPath": str(LOGS_DIR / "watch.log"),
    }


def scan_script(python: str | None = None) -> str:
    return ("#!/bin/zsh\n"
            "# Opened by macclean when free disk space is low. Safe to delete; it is recreated when needed.\n"
            "clear\n"
            f"{shlex.quote(python or sys.executable)} -m macclean scan --low-space\n")


def _write_scripts() -> None:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(low_space_check.__file__, _check_script())
    _scan_script().write_text(scan_script(), encoding="utf-8")
    _scan_script().chmod(0o755)


def _domain() -> str:
    return f"gui/{os.getuid()}"


def is_loaded() -> bool:
    return run(["launchctl", "print", f"{_domain()}/{LABEL}"], timeout=10).ok


def has_failed() -> bool:
    """The job ran and ended with an error, or isn't registered. Being slow to start isn't a failure."""
    r = run(["launchctl", "print", f"{_domain()}/{LABEL}"], timeout=10)
    if not r.ok:
        return True
    m = re.search(r"^\s*last exit code = (\d+)", r.out, re.MULTILINE)
    return bool(m) and m.group(1) != "0"


def last_check() -> datetime | None:
    try:
        return datetime.fromisoformat(read_json(_state()).get("last_check") or "")
    except (ValueError, TypeError):
        return None


def is_working(now: datetime | None = None) -> bool:
    """The job is registered, and it really ran lately (macOS can stop a job without saying so)."""
    checked = last_check()
    return bool(checked) and (now or datetime.now().astimezone()) - checked < LATE_AFTER and is_loaded()


def is_starting(now: datetime | None = None) -> bool:
    """Turned on a short while ago, and the first check hasn't finished yet."""
    try:
        since = datetime.fromisoformat(_watch_config().get("enabled_at") or "")
    except (ValueError, TypeError):
        return False
    return (settings()["enabled"] and not last_check() and is_loaded()
            and (now or datetime.now().astimezone()) - since < LATE_AFTER)


def _wait_for_first_check(seconds: float = 30) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if last_check():
            return True
        time.sleep(0.5)
    return False


def enable(below_gb: float) -> tuple[bool, str]:
    """Turn the alert on (or change its limit). Returns (ok, error message)."""
    app = system.terminal_app_name()
    _save_settings(enabled=True, below_gb=below_gb, terminal=app if app in ("Terminal", "iTerm") else "Terminal",
                   enabled_at=datetime.now().astimezone().isoformat(timespec="seconds"))
    _state().unlink(missing_ok=True)  # a fresh start: alert on the next check if space is already low
    _write_scripts()
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    PLIST.parent.mkdir(parents=True, exist_ok=True)
    PLIST.write_bytes(plistlib.dumps(launch_agent()))
    run(["launchctl", "bootout", f"{_domain()}/{LABEL}"], timeout=20)
    r = run(["launchctl", "bootstrap", _domain(), str(PLIST)], timeout=20)
    if not r.ok and not is_loaded():
        disable()
        return False, (r.err or r.out).strip()
    if not _wait_for_first_check() and has_failed():
        disable()
        return False, f"the background check didn't work. Details: {LOGS_DIR / 'watch.log'}"
    return True, ""


def disable() -> None:
    _save_settings(enabled=False)
    run(["launchctl", "bootout", f"{_domain()}/{LABEL}"], timeout=20)
    for path in (PLIST, _scan_script(), _check_script(), _state()):
        path.unlink(missing_ok=True)


def try_alert() -> bool:
    """Show the alert now, as if space were low."""
    _write_scripts()
    return low_space_check.alert(APP_DIR, {"title": rules.LOW_SPACE_TITLE, "message": rules.LOW_SPACE_MESSAGE,
                                           "terminal": settings()["terminal"]}, free_bytes())


def check(now: datetime | None = None) -> str:
    """The same check the background job runs."""
    return low_space_check.check(APP_DIR, now)
