"""Saving scan results over time and comparing them."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from macclean.rules import MB
from macclean.util import HOME

APP_DIR = Path(HOME, "Library/Application Support/macclean")
SCANS_DIR = APP_DIR / "scans"
LOGS_DIR = Path(HOME, "Library/Logs/macclean")

GROWTH_MIN = 100 * MB


def save_scan(scan: dict) -> Path:
    SCANS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.fromisoformat(scan["created"]).strftime("%Y-%m-%d_%H-%M-%S")
    path = SCANS_DIR / f"scan-{stamp}.json"
    path.write_text(json.dumps(scan, ensure_ascii=False, indent=1), encoding="utf-8")
    return path


def list_scans() -> list[Path]:
    if not SCANS_DIR.is_dir():
        return []
    return sorted(SCANS_DIR.glob("scan-*.json"))


def load_scan(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def latest_scans(n: int = 2) -> list[dict]:
    """The n most recent scans, newest first."""
    return [load_scan(p) for p in reversed(list_scans()[-n:])]


def compare(prev: dict, cur: dict) -> dict:
    """What changed between two scans, in terms a person cares about."""
    before = {f["id"]: f for f in prev["findings"]}
    grown, new = [], []
    for f in cur["findings"]:
        old = before.get(f["id"])
        size = f["size"] or 0
        if old is None:
            if size >= GROWTH_MIN:
                new.append({"title": f["title"], "size": size, "level": f["level"]})
        elif size - (old["size"] or 0) >= GROWTH_MIN:
            grown.append({"title": f["title"], "size": size, "delta": size - (old["size"] or 0), "level": f["level"]})
    days = (datetime.fromisoformat(cur["created"]) - datetime.fromisoformat(prev["created"])).days
    return {
        "since": prev["created"],
        "days": days,
        "free_delta": cur["disk"]["free"] - prev["disk"]["free"],
        "grown": sorted(grown, key=lambda g: -g["delta"])[:5],
        "new": sorted(new, key=lambda g: -g["size"])[:5],
    }
