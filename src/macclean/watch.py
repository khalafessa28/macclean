"""Low free-space alert.

A small background job (a macOS LaunchAgent) checks free space every 30 minutes. When it drops
below the chosen limit, it shows a notification and opens Terminal with a scan, so the scan runs
with Terminal's Full Disk Access. The check itself only reads the free-space number.
"""

from __future__ import annotations

import json
import os
import plistlib
import shutil
import sys
from datetime import datetime, timedelta
from pathlib import Path

from macclean import rules, system
from macclean.rules import GB
from macclean.store import APP_DIR, LOGS_DIR
from macclean.util import DATA_VOLUME, HOME, human, run

LABEL = "com.macclean.lowspace"
PLIST = Path(HOME, "Library/LaunchAgents", f"{LABEL}.plist")
CONFIG = APP_DIR / "config.json"
STATE = APP_DIR / "watch-state.json"
SCAN_SCRIPT = APP_DIR / "low-space-scan.command"

DEFAULT_BELOW_GB = 20
CHECK_EVERY = 30 * 60  # seconds
REMIND_AFTER = timedelta(hours=24)  # while space stays low, alert again at most once a day


def _read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")


def settings() -> dict:
    cfg = _read_json(CONFIG).get("watch", {})
    return {"enabled": bool(cfg.get("enabled")), "below_gb": cfg.get("below_gb", DEFAULT_BELOW_GB),
            "terminal": cfg.get("terminal", "Terminal")}


def _save_settings(**changes) -> None:
    cfg = _read_json(CONFIG)
    cfg["watch"] = {**settings(), **changes}
    _write_json(CONFIG, cfg)


def free_bytes() -> int:
    return shutil.disk_usage(DATA_VOLUME if os.path.isdir(DATA_VOLUME) else "/").free


def should_alert(free: int, below: int, last_alert: str | None, now: datetime) -> bool:
    if free >= below:
        return False
    if not last_alert:
        return True
    try:
        return now - datetime.fromisoformat(last_alert) >= REMIND_AFTER
    except ValueError:
        return True


# --- the background job ------------------------------------------------------------

def launch_agent(python: str = sys.executable) -> dict:
    return {
        "Label": LABEL,
        "ProgramArguments": [python, "-m", "macclean", "watch", "check"],
        "StartInterval": CHECK_EVERY,
        "RunAtLoad": True,
        "ProcessType": "Background",
        "LowPriorityIO": True,
        "Nice": 10,
        "StandardOutPath": str(LOGS_DIR / "watch.log"),
        "StandardErrorPath": str(LOGS_DIR / "watch.log"),
    }


def scan_script(python: str = sys.executable) -> str:
    q = python.replace('"', '\\"')
    return ("#!/bin/zsh\n"
            "# Opened by macclean when free disk space is low. Safe to delete; it is recreated when needed.\n"
            "clear\n"
            f'"{q}" -m macclean scan --low-space\n')


def _domain() -> str:
    return f"gui/{os.getuid()}"


def is_loaded() -> bool:
    return run(["launchctl", "print", f"{_domain()}/{LABEL}"], timeout=10).ok


def enable(below_gb: float) -> tuple[bool, str]:
    """Turn the alert on (or change its limit). Returns (ok, error message)."""
    app = system.terminal_app_name()
    _save_settings(enabled=True, below_gb=below_gb, terminal=app if app in ("Terminal", "iTerm") else "Terminal")
    STATE.unlink(missing_ok=True)  # a fresh start: alert on the next check if space is already low
    SCAN_SCRIPT.write_text(scan_script(), encoding="utf-8")
    SCAN_SCRIPT.chmod(0o755)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    PLIST.parent.mkdir(parents=True, exist_ok=True)
    PLIST.write_bytes(plistlib.dumps(launch_agent()))
    run(["launchctl", "bootout", f"{_domain()}/{LABEL}"], timeout=20)
    r = run(["launchctl", "bootstrap", _domain(), str(PLIST)], timeout=20)
    if not r.ok and not is_loaded():
        disable()
        return False, (r.err or r.out).strip()
    return True, ""


def disable() -> None:
    _save_settings(enabled=False)
    run(["launchctl", "bootout", f"{_domain()}/{LABEL}"], timeout=20)
    PLIST.unlink(missing_ok=True)
    SCAN_SCRIPT.unlink(missing_ok=True)


def notify(title: str, message: str) -> None:
    script = ["osascript", "-e", "on run argv",
              "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run"]
    run([*script, title, message], timeout=15)


def open_scan(terminal: str = "Terminal") -> bool:
    if not SCAN_SCRIPT.exists():
        SCAN_SCRIPT.write_text(scan_script(), encoding="utf-8")
        SCAN_SCRIPT.chmod(0o755)
    return run(["open", "-a", terminal, str(SCAN_SCRIPT)], timeout=30).ok


def alert(free: int, terminal: str) -> None:
    notify(rules.LOW_SPACE_TITLE, rules.LOW_SPACE_MESSAGE.format(free=human(free)))
    open_scan(terminal)


def check(now: datetime | None = None) -> str:
    """Run by the background job. Returns what happened: off, ok, waiting or alerted."""
    cfg = settings()
    if not cfg["enabled"]:
        return "off"
    now = now or datetime.now().astimezone()
    free, below = free_bytes(), int(cfg["below_gb"] * GB)
    state = _read_json(STATE)
    if free >= below:
        if state.get("last_alert"):
            _write_json(STATE, {})
        return "ok"
    if not should_alert(free, below, state.get("last_alert"), now):
        return "waiting"
    _write_json(STATE, {"last_alert": now.isoformat(timespec="seconds"), "free": free})
    alert(free, cfg["terminal"])
    return "alerted"
