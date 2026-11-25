"""Local history in one SQLite file: every scan, every cleanup, and every file that was removed.

The database answers "was this deleted, when, and can I get it back?". A plain-text log in
~/Library/Logs/macclean is written as well, as a second record that is easy to read by hand.
"""

from __future__ import annotations

import json
import sqlite3
import traceback
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from macclean.rules import MB, REVIEW, SAFE
from macclean.util import HOME, unique_ids

APP_DIR = Path(HOME, "Library/Application Support/macclean")
DB_PATH = APP_DIR / "macclean.db"
SCANS_DIR = APP_DIR / "scans"  # JSON files from version 0.1, imported into the database once
LOGS_DIR = Path(HOME, "Library/Logs/macclean")

GROWTH_MIN = 100 * MB

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    created TEXT NOT NULL,
    duration INTEGER,
    disk_total INTEGER,
    disk_used INTEGER,
    disk_free INTEGER,
    full_disk INTEGER,
    admin INTEGER,
    safe_total INTEGER,
    review_total INTEGER,
    data TEXT NOT NULL                  -- the whole scan, as JSON
);
CREATE TABLE IF NOT EXISTS cleanups (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER REFERENCES scans(id),
    started TEXT NOT NULL,
    finished TEXT,                      -- empty: stopped before the end
    practice INTEGER NOT NULL DEFAULT 0, -- 1: practice run, nothing was touched
    free_before INTEGER,
    free_after INTEGER
);
CREATE TABLE IF NOT EXISTS actions (    -- one row per item the user approved
    id INTEGER PRIMARY KEY,
    cleanup_id INTEGER NOT NULL REFERENCES cleanups(id),
    finding_id TEXT,
    title TEXT,
    title_en TEXT,
    path TEXT NOT NULL,
    level TEXT,
    app TEXT,
    method TEXT NOT NULL,               -- trash | permanent | command
    command TEXT,
    size INTEGER,                       -- size in the scan
    status TEXT NOT NULL DEFAULT 'running',  -- done | partial | failed | skipped | practice
    reason TEXT,                        -- why not done: gone | refused | no-password | error
    error TEXT,                         -- the message from macOS, as is
    created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS moves (      -- one row per file or folder actually touched
    id INTEGER PRIMARY KEY,
    action_id INTEGER NOT NULL REFERENCES actions(id),
    path TEXT NOT NULL,
    size INTEGER,
    trash_path TEXT,                    -- where it landed in the Trash, when known
    status TEXT NOT NULL,               -- done | failed | skipped | practice
    reason TEXT,
    error TEXT,
    created TEXT NOT NULL,
    restored TEXT                       -- when it was put back from the Trash
);
CREATE INDEX IF NOT EXISTS moves_action ON moves(action_id);
CREATE INDEX IF NOT EXISTS actions_cleanup ON actions(cleanup_id);
"""

_ready: set[str] = set()


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


@contextmanager
def _db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=30)
    con.row_factory = sqlite3.Row
    try:
        con.execute("PRAGMA foreign_keys = ON")
        if str(DB_PATH) not in _ready:
            con.executescript(SCHEMA)
            _import_json_scans(con)
            _ready.add(str(DB_PATH))
        yield con
        con.commit()
    finally:
        con.close()


def _insert_scan(con: sqlite3.Connection, scan: dict) -> int:
    disk, totals = scan["disk"], scan.get("totals", {})
    scan = {k: v for k, v in scan.items() if k != "scan_id"}
    cur = con.execute(
        "INSERT INTO scans (created, duration, disk_total, disk_used, disk_free, full_disk, admin,"
        " safe_total, review_total, data) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (scan["created"], scan.get("duration"), disk.get("total"), disk.get("used"), disk.get("free"),
         int(scan.get("access", {}).get("full_disk", False)), int(scan.get("access", {}).get("admin", False)),
         totals.get(SAFE), totals.get(REVIEW), json.dumps(scan, ensure_ascii=False)))
    return cur.lastrowid


def _import_json_scans(con: sqlite3.Connection) -> None:
    """Scans saved as JSON files by version 0.1 move into the database (the files stay)."""
    if con.execute("SELECT 1 FROM scans LIMIT 1").fetchone() or not SCANS_DIR.is_dir():
        return
    for path in sorted(SCANS_DIR.glob("scan-*.json")):
        try:
            _insert_scan(con, json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError, KeyError):
            continue


def log(line: str) -> None:
    """One line in the plain-text log. Never stops the cleanup if the log can't be written."""
    try:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        with open(LOGS_DIR / "cleanup.log", "a", encoding="utf-8") as f:
            f.write(f"{now()}  {line}\n")
    except OSError:
        pass


def log_error(error: BaseException) -> Path:
    """The technical details of an unexpected error, kept in a file instead of on the screen."""
    path = LOGS_DIR / "error.log"
    try:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(f"--- {now()}\n{''.join(traceback.format_exception(error))}\n")
    except OSError:
        pass
    return path


# --- scans -------------------------------------------------------------------------

def save_scan(scan: dict) -> int:
    with _db() as con:
        scan_id = _insert_scan(con, scan)
    scan["scan_id"] = scan_id
    return scan_id


def _scan_from_row(row: sqlite3.Row) -> dict:
    scan = json.loads(row["data"])
    scan["scan_id"] = row["id"]
    # Scans saved before ids were made unique could list two items under one id.
    for f, unique in zip(scan["findings"], unique_ids([f["id"] for f in scan["findings"]])):
        f["id"] = unique
    return scan


def latest_scans(n: int = 2) -> list[dict]:
    """The n most recent scans, newest first."""
    with _db() as con:
        rows = con.execute("SELECT id, data FROM scans ORDER BY created DESC, id DESC LIMIT ?", (n,)).fetchall()
    return [_scan_from_row(r) for r in rows]


def get_scan(scan_id: int) -> dict | None:
    with _db() as con:
        row = con.execute("SELECT id, data FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return _scan_from_row(row) if row else None


def scan_before(scan: dict) -> dict | None:
    """The scan that came just before this one, to show what changed."""
    with _db() as con:
        row = con.execute("SELECT id, data FROM scans WHERE created < ? ORDER BY created DESC, id DESC LIMIT 1",
                          (scan["created"],)).fetchone()
    return _scan_from_row(row) if row else None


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


# --- cleanups ----------------------------------------------------------------------

def start_cleanup(scan_id: int | None, practice: bool, free_before: int | None) -> int:
    with _db() as con:
        cur = con.execute("INSERT INTO cleanups (scan_id, started, practice, free_before) VALUES (?,?,?,?)",
                          (scan_id, now(), int(practice), free_before))
        return cur.lastrowid


def finish_cleanup(cleanup_id: int, free_after: int | None) -> None:
    with _db() as con:
        con.execute("UPDATE cleanups SET finished = ?, free_after = ? WHERE id = ?", (now(), free_after, cleanup_id))


def add_action(cleanup_id: int, finding: dict, method: str) -> int:
    with _db() as con:
        cur = con.execute(
            "INSERT INTO actions (cleanup_id, finding_id, title, title_en, path, level, app, method, command, size,"
            " created) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (cleanup_id, finding.get("id"), finding.get("title"), finding.get("title_en"), finding["path"],
             finding.get("level"), finding.get("app"), method, finding.get("command"), finding.get("size"), now()))
        return cur.lastrowid


def finish_action(action_id: int, status: str, reason: str | None = None, error: str | None = None) -> None:
    with _db() as con:
        con.execute("UPDATE actions SET status = ?, reason = ?, error = ? WHERE id = ?",
                    (status, reason, error, action_id))


def add_move(action_id: int, path: str, size: int | None, status: str, trash_path: str | None = None,
             reason: str | None = None, error: str | None = None) -> int:
    with _db() as con:
        cur = con.execute(
            "INSERT INTO moves (action_id, path, size, trash_path, status, reason, error, created)"
            " VALUES (?,?,?,?,?,?,?,?)", (action_id, path, size, trash_path, status, reason, error, now()))
        return cur.lastrowid


def mark_restored(move_id: int) -> None:
    with _db() as con:
        con.execute("UPDATE moves SET restored = ? WHERE id = ?", (now(), move_id))


def _actions(con: sqlite3.Connection, where: str, args: tuple) -> list[dict]:
    rows = con.execute(
        "SELECT a.*, c.started, c.practice FROM actions a JOIN cleanups c ON c.id = a.cleanup_id"
        f" WHERE {where} ORDER BY a.id", args).fetchall()
    actions = [dict(r) for r in rows]
    for a in actions:
        a["moves"] = [dict(m) for m in con.execute("SELECT * FROM moves WHERE action_id = ? ORDER BY id", (a["id"],))]
    return actions


def get_action(action_id: int) -> dict | None:
    with _db() as con:
        found = _actions(con, "a.id = ?", (action_id,))
    return found[0] if found else None


def get_cleanup(cleanup_id: int) -> dict | None:
    with _db() as con:
        row = con.execute("SELECT * FROM cleanups WHERE id = ?", (cleanup_id,)).fetchone()
        if not row:
            return None
        cleanup = dict(row)
        cleanup["actions"] = _actions(con, "a.cleanup_id = ?", (cleanup_id,))
    return cleanup


def recent_cleanups(limit: int = 10) -> list[dict]:
    """The most recent cleanups, newest first, each with its actions."""
    with _db() as con:
        ids = [r["id"] for r in con.execute("SELECT id FROM cleanups ORDER BY id DESC LIMIT ?", (limit,))]
    return [c for c in (get_cleanup(i) for i in ids) if c]


def find_actions(text: str, limit: int = 50) -> list[dict]:
    """Actions whose name or path (or the path of anything they removed) contains `text`."""
    like = f"%{text}%"
    with _db() as con:
        found = _actions(
            con, "a.title LIKE ? OR a.title_en LIKE ? OR a.path LIKE ?"
                 " OR a.id IN (SELECT action_id FROM moves WHERE path LIKE ?)", (like, like, like, like))
    return found[-limit:][::-1]


def deleted_finding_ids(scan_id: int) -> set[str]:
    """Items of this scan that a real (not practice) cleanup already removed."""
    with _db() as con:
        rows = con.execute(
            "SELECT DISTINCT a.finding_id FROM actions a JOIN cleanups c ON c.id = a.cleanup_id"
            " WHERE c.scan_id = ? AND c.practice = 0 AND a.status IN ('done', 'partial')", (scan_id,)).fetchall()
    return {r["finding_id"] for r in rows if r["finding_id"]}
