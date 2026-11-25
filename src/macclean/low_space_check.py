"""The small background check behind the low-space alert (watch.py).

When the alert is turned on, this file is copied to ~/Library/Application Support/macclean and macOS
runs that copy every 30 minutes. It must work on its own: only Python's standard library, and nothing
from the project folder, because macOS does not let background jobs read the Desktop or Documents.
It reads the free-space number, and nothing else on the disk.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path

DATA_VOLUME = "/System/Volumes/Data"
GB = 1000**3
REMIND_AFTER = timedelta(hours=24)  # while space stays low, alert again at most once a day


def read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    temporary.replace(path)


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


def _ok(args: list[str], timeout: float) -> bool:
    try:
        return subprocess.run(args, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def notify(title: str, message: str) -> bool:
    return _ok(["osascript", "-e", "on run argv",
                "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run",
                title, message], 15)


def open_scan(folder: Path, terminal: str) -> bool:
    return _ok(["open", "-a", terminal, str(folder / "low-space-scan.command")], 30)


def alert(folder: Path, cfg: dict, free: int) -> bool:
    """Show the notification and open the scan. False when neither worked."""
    message = str(cfg.get("message", "{free}")).replace("{free}", f"{free / GB:.1f} GB")
    shown = notify(str(cfg.get("title", "macclean")), message)
    opened = open_scan(folder, str(cfg.get("terminal", "Terminal")))
    return shown or opened


def check(folder: Path, now: datetime | None = None) -> str:
    """One check. Returns what happened: off, ok, waiting, alerted or failed."""
    cfg = read_json(folder / "config.json").get("watch")
    if not isinstance(cfg, dict) or not cfg.get("enabled"):
        return "off"
    now = now or datetime.now().astimezone()
    limit = cfg.get("below_gb")
    free, below = free_bytes(), int((limit if isinstance(limit, (int, float)) else 20) * GB)
    state_file = folder / "watch-state.json"
    last_alert = read_json(state_file).get("last_alert")
    if free >= below:
        result, last_alert = "ok", None
    elif not should_alert(free, below, last_alert, now):
        result = "waiting"
    elif alert(folder, cfg, free):
        result, last_alert = "alerted", now.isoformat(timespec="seconds")
    else:
        result = "failed"  # try again at the next check
    # last_check lets `macclean watch status` say whether the background job really runs.
    write_json(state_file, {"last_check": now.isoformat(timespec="seconds"), "result": result, "free": free,
                            "last_alert": last_alert})
    return result


if __name__ == "__main__":
    print(f"{datetime.now().astimezone().isoformat(timespec='seconds')} {check(Path(sys.argv[1]))}")
