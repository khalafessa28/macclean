"""Deleting what the user approved, one item at a time, with every step recorded.

Rules (docs/SPEC.md):
- Only items found by a scan are ever deleted, and 🔴 items never are.
- Everything goes to the Trash (/usr/bin/trash) so it can be restored. Deletion is permanent only
  for items that need the Mac password (other users' folders, system caches) and for a few fixed,
  known commands (Homebrew cleanup, old simulators, emptying the Trash). The user is told first.
- Cache folders are emptied, not removed. Protected or separately listed sub-folders are skipped.
- Every path is checked again right before it is touched.
- Every step goes to the local database (store.py) and the plain-text log.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
from functools import lru_cache
from pathlib import Path

from macclean import rules, store, system
from macclean.rules import KEEP, SAFE
from macclean.scanner import protected_app
from macclean.util import HOME, allocated_size, du, is_under, run

TRASH_BIN = "/usr/bin/trash"
TRASH, PERMANENT, COMMAND, MANUAL, NONE = "trash", "permanent", "command", "manual", "none"

EMPTY_TRASH = next(r.command for r in rules.RULES if r.id == "trash")
# The only commands the cleanup runs. Any other command is shown to the user, never run.
RUNNABLE = {
    "brew cleanup --prune=all",
    "xcrun simctl delete unavailable",
    "tmutil thinlocalsnapshots / 999999999999 4",
    EMPTY_TRASH,
}
RUNTIME_DELETE = re.compile(r"^xcrun simctl runtime delete [0-9A-Fa-f-]{36}$")

# Folders whose contents are emptied, but which are never removed themselves.
KEEP_NAMES = (".DS_Store", ".localized")

PROCESS_PATTERNS = {
    "Xcode": r"/Xcode[^/]*\.app/Contents/MacOS/",
    "Claude": r"/Claude\.app/Contents/MacOS/",
    "PyCharm": r"/PyCharm[^/]*\.app/Contents/MacOS/",
}


class CleanError(Exception):
    pass


def trash_dir() -> Path:
    return Path(HOME, ".Trash")


def allowed_roots() -> list[str]:
    return [HOME, "/Users", "/Library/Caches", "/Library/Application Support/com.apple.idleassetsd", "/Volumes"]


def never_paths() -> set[str]:
    """Folders that are never deleted themselves, even if something inside them may be."""
    home_folders = ("Library", "Library/Caches", "Library/Application Support", "Library/Containers",
                    "Library/Group Containers", "Library/Logs", "Library/Developer", "Library/Mobile Documents",
                    "Desktop", "Documents", "Downloads", "Pictures", "Movies", "Music", "Public", "Applications",
                    ".Trash", ".cache", ".config", ".local", ".ssh")
    return {"/", "/Users", "/Users/Shared", "/Volumes", "/Library", "/Library/Caches", HOME,
            *(f"{HOME}/{name}" for name in home_folders)}


# --- what will happen to an item ------------------------------------------------------

def runnable(command: str | None) -> bool:
    return bool(command) and (command in RUNNABLE or bool(RUNTIME_DELETE.match(command)))


def method(f: dict) -> str:
    if f["level"] == KEEP:
        return NONE
    if runnable(f.get("command")):
        return COMMAND
    if f["mode"] in ("item", "contents") or (f["mode"] == "items" and f.get("items")):
        return PERMANENT if f.get("admin") else TRASH
    return MANUAL


def can_delete(f: dict) -> bool:
    return method(f) in (TRASH, PERMANENT, COMMAND)


def is_permanent(f: dict) -> bool:
    return method(f) in (PERMANENT, COMMAND)


def describe(f: dict) -> str:
    """What the cleanup will do with this item, in plain English."""
    m = method(f)
    if m == TRASH:
        if f["mode"] == "contents":
            return "Move everything inside it to the Trash (the folder itself stays). You can restore it later."
        if f["mode"] == "items":
            return f"Move these {len(f['items'])} items to the Trash. You can restore them later."
        return "Move it to the Trash. You can restore it later."
    if m == PERMANENT:
        what = "everything inside it" if f["mode"] == "contents" else "it"
        return f"Delete {what} forever, using your Mac password. It can't be restored, not even from the Trash."
    if m == COMMAND:
        if f["command"] == EMPTY_TRASH:
            return ("Empty the Trash. Everything already in it is deleted forever, including items from earlier "
                    "cleanups. This is done first, so what this cleanup moves to the Trash can still be put back.")
        return f"Run this command: {f['command']}  What it removes can't be restored."
    if m == MANUAL:
        how = f"How to do it yourself: {f['command']}" if f.get("command") else "Do it from inside the app, as explained above."
        return f"This one can't be deleted from here. {how}"
    return "Shown for information only. It is never deleted."


def running_app(f: dict) -> str | None:
    """The name of the app that uses this item, if that app is open right now."""
    if f.get("app") in PROCESS_PATTERNS:
        name, pattern = f["app"], PROCESS_PATTERNS[f["app"]]
    elif f.get("app_path"):
        name = Path(f["app_path"]).stem
        pattern = re.sub(r"([.^$*+?()\[\]{}|\\])", r"\\\1", f["app_path"]) + "/Contents/MacOS/"
    else:
        return None
    return name if system.app_running(pattern) else None


@lru_cache(maxsize=1)
def account_home_paths() -> frozenset[str]:
    return frozenset(system.account_homes().values())


def check_path(path: str, allow_protected: bool = False) -> str | None:
    """Why this path must not be deleted, or None when it is fine."""
    if not os.path.isabs(path) or os.path.normpath(path) != path:
        return "it is not a clean, full path"
    if path in never_paths():
        return "it is an important folder that is never deleted"
    if not any(is_under(path, root) and path != root for root in allowed_roots()):
        return "it is outside the places this tool knows"
    if any(is_under(path, h) for h in account_home_paths() if not is_under(path, HOME)):
        return "it belongs to another account on this Mac"
    parent = os.path.dirname(path)
    if os.path.realpath(parent) != parent:
        return "it is inside a shortcut (symlink) that points somewhere else"
    app = protected_app(path)
    if app and not allow_protected:
        return f"it belongs to {app}, which is protected"
    return None


# --- doing it ---------------------------------------------------------------------------

def _tail(text: str, lines: int = 3) -> str:
    return "\n".join(text.strip().splitlines()[-lines:])


def _trash_listing() -> set[str] | None:
    try:
        return set(os.listdir(trash_dir()))
    except OSError:  # no Full Disk Access: the Trash can't be listed
        return None


def move_to_trash(path: str) -> str | None:
    """Move to the Trash. Returns where it landed inside the Trash, when that can be seen."""
    before = _trash_listing()
    if os.path.exists(TRASH_BIN):
        r = run([TRASH_BIN, path], timeout=600)
    else:
        r = run(["osascript", "-e", "on run argv", "-e",
                 'tell application "Finder" to delete (POSIX file (item 1 of argv) as alias)', "-e", "end run", path],
                timeout=600)
    if os.path.lexists(path):
        raise CleanError(_tail(r.err or r.out) or "macOS did not move it to the Trash")
    after = _trash_listing()
    if before is None or after is None:
        return None
    new = after - before
    return str(trash_dir() / new.pop()) if len(new) == 1 else None


def _targets(f: dict) -> list[tuple[str, int | None]]:
    """The paths to remove for this item, with their sizes."""
    if f["mode"] == "item":
        return [(f["path"], f.get("size"))]
    if f["mode"] == "items":
        return [(i["path"], i.get("size")) for i in f["items"]]
    # contents: every child, except protected and separately listed ones
    base = f["path"]
    if not os.path.isdir(base):
        return []
    try:
        names = os.listdir(base)
    except OSError:
        if not f.get("admin"):
            raise
        out = run(["sudo", "-n", "find", base, "-mindepth", "1", "-maxdepth", "1", "-print0"]).out
        names = [Path(p).name for p in out.split("\0") if p]
    sizes = du(base, 1, sudo=bool(f.get("admin"))).sizes
    excluded = f.get("excluded") or []
    targets = []
    for name in sorted(names):
        child = f"{base}/{name}"
        if name in KEEP_NAMES or any(is_under(e, child) for e in excluded):
            continue
        if protected_app(child) and not f.get("app"):
            continue
        size = sizes.get(child)
        targets.append((child, size if size is not None else allocated_size(child)))
    return targets


def _remove(action_id: int, path: str, size: int | None, how: str, practice: bool,
            allow_protected: bool) -> tuple[str, str | None, str | None]:
    """Remove one path and record it. Returns (status, reason, error)."""
    refused = check_path(path, allow_protected)
    if refused:
        status, trash_path, reason, error = "skipped", None, "refused", f"Not deleted because {refused}."
    elif not os.path.lexists(path):
        status, trash_path, reason, error = "skipped", None, "gone", None
    elif practice:
        status, trash_path, reason, error = "practice", None, None, None
    elif how == TRASH:
        try:
            status, trash_path, reason, error = "done", move_to_trash(path), None, None
        except CleanError as e:
            status, trash_path, reason, error = "failed", None, "error", str(e)
    else:
        r = run(["sudo", "-n", "rm", "-rf", "--", path], timeout=3600)
        if os.path.lexists(path):
            status, trash_path, reason, error = "failed", None, "error", _tail(r.err or r.out) or "Not deleted."
        else:
            status, trash_path, reason, error = "done", None, None, None
    store.add_move(action_id, path, size, status, trash_path, reason, error)
    store.log(f"{status:<8} {how:<9} {path}" + (f"  -> {trash_path}" if trash_path else "") + (f"  ({error})" if error else ""))
    return status, reason, error


def _run_command(action_id: int, f: dict, practice: bool) -> tuple[str, str | None, str | None]:
    if practice:
        status, error = "practice", None
    else:
        argv, env = shlex.split(f["command"]), None
        if argv[0] == "brew":
            argv[0], env = system.brew_path() or "brew", system.BREW_ENV
        r = run(argv, timeout=1800, env=env)
        status, error = ("done", None) if r.ok else ("failed", _tail(r.err or r.out) or f"Exit code {r.code}")
    reason = "error" if status == "failed" else None
    store.add_move(action_id, f["path"], f.get("size"), status, reason=reason, error=error)
    store.log(f"{status:<8} command   {f['command']}" + (f"  ({error})" if error else ""))
    return status, reason, error


def _overall(statuses: list[str]) -> str:
    if not statuses:
        return "skipped"
    if all(s == "practice" for s in statuses):
        return "practice"
    done, failed = statuses.count("done"), statuses.count("failed")
    if done and failed:
        return "partial"
    if done:
        return "done"
    return "failed" if failed else "skipped"


def run_order(approved: list[dict]) -> list[dict]:
    """Emptying the Trash first (so this cleanup's items stay restorable), then deeper paths first
    (so an item listed inside another selected item is handled on its own)."""
    return sorted(approved, key=lambda f: (f.get("command") != EMPTY_TRASH, -len(f["path"])))


def start(scan_id: int | None, practice: bool = False) -> int:
    cleanup_id = store.start_cleanup(scan_id, practice, system.free_space())
    store.log(f"--- cleanup #{cleanup_id} started" + (" (practice run, nothing is touched)" if practice else ""))
    return cleanup_id


def execute(cleanup_id: int, f: dict, practice: bool = False, admin_ok: bool = True) -> dict:
    """Delete one approved item and record what happened. Returns the recorded action."""
    how = method(f)
    action_id = store.add_action(cleanup_id, f, how)
    results: list[tuple[str, str | None, str | None]] = []
    reason = error = None
    protected_inside = next((p for e in f.get("excluded") or [] if (p := protected_app(e))), None)
    try:
        if how in (MANUAL, NONE):
            reason, error = "refused", describe(f)
        elif how == PERMANENT and not admin_ok and not practice:
            reason = "no-password"
        elif f["mode"] == "item" and protected_inside and not f.get("app"):
            reason, error = "refused", f"Not deleted because it contains files of {protected_inside}, which is protected."
        elif how == COMMAND:
            results = [_run_command(action_id, f, practice)]
        else:
            targets = _targets(f)
            if not targets:
                reason = "gone"
            results = [_remove(action_id, p, s, how, practice, bool(f.get("app"))) for p, s in targets]
    except OSError as e:
        results, reason, error = [("failed", "error", str(e))], "error", str(e)
    status = _overall([r[0] for r in results])
    if status in ("failed", "partial", "skipped"):
        # Explain the item with the first thing that went wrong in it.
        first = next((r for r in results if r[0] in ("failed", "skipped")), (None, None, None))
        reason, error = reason or first[1] or "error", error or first[2]
    store.finish_action(action_id, status, reason if status not in ("done", "practice") else None, error)
    store.log(f"{status:<8} item      {f.get('title_en') or f['path']}")
    return store.get_action(action_id)


def finish(cleanup_id: int) -> dict:
    store.finish_cleanup(cleanup_id, system.free_space())
    store.log(f"--- cleanup #{cleanup_id} finished")
    return store.get_cleanup(cleanup_id)


def empty_trash_item() -> dict:
    """The Trash as an item, so emptying it at the end is approved and recorded like the rest."""
    path = str(trash_dir())
    size = du(path).sizes.get(path)
    return {"id": "trash", "title": "سلة المهملات", "title_en": "Trash", "path": path, "size": size,
            "level": SAFE, "mode": "item", "command": EMPTY_TRASH, "category": "caches"}


# --- after the fact: where is it now, and putting it back --------------------------------

def action_state(a: dict) -> str:
    """Where an item is now: in-trash | partly-in-trash | trash-unknown | gone | restored |
    deleted | command | practice | failed | skipped."""
    if a["status"] in ("practice", "failed", "skipped"):
        return a["status"]
    done = [m for m in a["moves"] if m["status"] == "done"]
    if not done:  # "running": stopped before anything was removed
        return "failed"
    if a["method"] == PERMANENT:
        return "deleted"
    if a["method"] == COMMAND:
        return "command"
    left = [m for m in done if not m["restored"]]
    if not left:
        return "restored"
    present = sum(1 for m in left if m["trash_path"] and os.path.lexists(m["trash_path"]))
    if present == len(left):
        return "in-trash"
    if present:
        return "partly-in-trash"
    if all(not m["trash_path"] for m in left):
        return "trash-unknown"
    return "gone"


def action_size(a: dict) -> int:
    """Bytes this action removed (or would have, in a practice run)."""
    moves = [m for m in a["moves"] if m["status"] in ("done", "practice")]
    if not moves:
        return 0
    if a["method"] == COMMAND:
        return a["size"] or 0
    return sum(m["size"] or 0 for m in moves)


def summarize(cleanup: dict) -> dict:
    """Totals for the end-of-cleanup summary (terminal and report)."""
    acts = cleanup["actions"]
    done = [a for a in acts if a["status"] in ("done", "partial")]
    emptied = [a["id"] for a in done if a["command"] == EMPTY_TRASH]
    trashed = [a for a in done if a["method"] == TRASH]
    permanent = [a for a in done if a["method"] == PERMANENT]
    practice = [a for a in acts if a["status"] == "practice"]
    return {
        "trashed": len(trashed), "trashed_size": sum(action_size(a) for a in trashed),
        "permanent": len(permanent), "permanent_size": sum(action_size(a) for a in permanent),
        "commands": sum(1 for a in done if a["method"] == COMMAND),
        "failed": sum(1 for a in acts if a["status"] in ("failed", "partial")),
        "skipped": sum(1 for a in acts if a["status"] == "skipped"),
        "practice": len(practice), "practice_size": sum(action_size(a) for a in practice),
        # The Trash was emptied after everything this cleanup moved there.
        "emptied_trash": bool(emptied) and all(a["id"] < max(emptied) for a in done if a["method"] == TRASH),
    }


def can_restore(a: dict) -> bool:
    return a["method"] == TRASH and action_state(a) in ("in-trash", "partly-in-trash")


def restore(action_id: int) -> list[tuple[str, bool, str]]:
    """Put back from the Trash everything this action moved there. Returns (path, ok, message)."""
    a = store.get_action(action_id)
    if not a:
        return []
    results = []
    for m in a["moves"]:
        if a["method"] != TRASH or m["status"] != "done" or m["restored"]:
            continue
        path, trashed = m["path"], m["trash_path"]
        if not trashed:
            results.append((path, False, "I don't know where it is in the Trash. Open the Trash and drag it back."))
        elif not os.path.lexists(trashed):
            results.append((path, False, "It is no longer in the Trash (the Trash was emptied)."))
        elif os.path.lexists(path):
            results.append((path, False, "Something with the same name is already in its place. Nothing was changed."))
        elif not os.path.isdir(os.path.dirname(path)):
            results.append((path, False, "The folder it was in is gone. Restore that folder first."))
        else:
            try:
                shutil.move(trashed, path)
            except OSError as e:
                results.append((path, False, f"Could not put it back: {e}"))
                continue
            store.mark_restored(m["id"])
            store.log(f"restored  {path}  <- {trashed}")
            results.append((path, True, "Restored"))
    return results
