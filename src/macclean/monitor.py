"""Read-only look at memory, CPU and the programs using them.

Nothing in this module closes or changes anything; closing lives in actions.py.
"""

from __future__ import annotations

import ctypes
import fnmatch
import os
import plistlib
import re
import time
from collections import Counter
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from macclean import rules
from macclean.rules import KEEP, REVIEW, SAFE
from macclean.scanner import protected_app
from macclean.util import HOME, run

# Apps the user opens. Bundles anywhere else under /System are part of macOS.
APP_FOLDERS = ("/Applications/", f"{HOME}/Applications/", "/System/Applications/",
               "/System/Volumes/Preboot/Cryptexes/App/System/Applications/")
SYSTEM_PREFIXES = ("/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/", "/Library/Apple/",
                   "/private/var/db/", "/private/var/run/")
# Xcode's simulators run hundreds of programs, many with the same names as macOS's own.
SIMULATOR_PARTS = ("/Developer/CoreSimulator/", ".simruntime/", "/CoreSimulator.framework/")
SIMULATOR = "iPhone Simulator"
SHELLS = {"zsh", "bash", "sh", "fish", "tmux", "screen"}

TOP_BY_MEMORY = 12
TOP_BY_CPU = 5
BUSY_CPU = 3.0  # % of one core; below this a program isn't listed for its CPU use

# Commands are parsed in English; a Mac set to another language may print decimal commas.
C_LOCALE = {"LC_ALL": "C"}

_UNITS = {"": 1, "B": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}


# --- parsing -------------------------------------------------------------------

def parse_size(text: str) -> int:
    """Sizes as top and sysctl print them: 1520K, 120M+, 2.5G, 2048.00M."""
    m = re.match(r"\s*([\d.]+)\s*([BKMGT]?)", text)
    return int(float(m.group(1)) * _UNITS[m.group(2)]) if m else 0


def parse_etime(text: str) -> int:
    """`ps` elapsed time ([[dd-]hh:]mm:ss) in seconds."""
    days = 0
    if "-" in text:
        d, text = text.split("-", 1)
        days = int(d)
    parts = [int(p) for p in text.split(":") if p.isdigit()]
    parts = [0] * (3 - len(parts)) + parts
    h, m, s = parts[-3:]
    return days * 86400 + h * 3600 + m * 60 + s


def parse_ps(out: str) -> list[dict]:
    """Output of `ps -axo pid=,ppid=,uid=,etime=,rss=,%cpu=,comm=`."""
    procs = []
    for line in out.splitlines():
        parts = line.split(None, 6)
        if len(parts) < 7 or not parts[0].isdigit():
            continue
        pid, ppid, uid, etime, rss, cpu, comm = parts
        try:
            procs.append({"pid": int(pid), "ppid": int(ppid), "uid": int(uid), "age": parse_etime(etime),
                          "mem": int(rss) * 1024, "cpu": float(cpu), "path": comm.strip()})
        except ValueError:
            continue
    return procs


def parse_top(out: str) -> tuple[dict, dict[int, tuple[float, int]]]:
    """CPU totals and per-process (CPU %, memory) from the last sample of `top -l 2 -stats pid,cpu,mem`.

    The first sample of `top -l` has no CPU history, so only the last one is meaningful.
    Memory is the same "footprint" Activity Monitor shows.
    """
    last = re.split(r"(?m)^Processes:", out)[-1]
    totals = {}
    m = re.search(r"CPU usage:\s*([\d.]+)% user,\s*([\d.]+)% sys,\s*([\d.]+)% idle", last)
    if m:
        totals = {"user": float(m.group(1)), "sys": float(m.group(2)), "idle": float(m.group(3))}
    stats, in_table = {}, False
    for line in last.splitlines():
        parts = line.split()
        if parts[:1] == ["PID"]:
            in_table = True
        elif in_table and len(parts) >= 3 and parts[0].isdigit():
            try:
                stats[int(parts[0])] = (float(parts[1]), parse_size(parts[2]))
            except ValueError:
                continue
    return totals, stats


def parse_vm_stat(out: str) -> tuple[int, dict[str, int]]:
    """Page size and page counts from `vm_stat`, keyed by lower-case label."""
    m = re.search(r"page size of (\d+) bytes", out)
    page = int(m.group(1)) if m else 4096
    pages = {}
    for line in out.splitlines():
        m = re.match(r'^"?([^":]+)"?:\s+(\d+)\.?$', line.strip())
        if m:
            pages[m.group(1).strip().lower()] = int(m.group(2))
    return page, pages


def parse_swap(text: str) -> tuple[int, int]:
    """(total, used) from `sysctl vm.swapusage`: total = 2048.00M  used = 1045.25M  free = ..."""
    values = dict(re.findall(r"(total|used) = ([\d.]+[BKMGT]?)", text))
    return parse_size(values.get("total", "0")), parse_size(values.get("used", "0"))


# --- facts ---------------------------------------------------------------------

def _sysctl(name: str) -> str:
    return run(["sysctl", "-n", name], timeout=10, env=C_LOCALE).out.strip()


def _sysctl_int(name: str) -> int | None:
    value = _sysctl(name)
    return int(value) if value.isdigit() else None


def memory_status(pressure: int | None, free_pct: int | None) -> str:
    """ok / warn / bad, using the same pressure level as Activity Monitor's memory graph."""
    if pressure in (1, 2, 4):
        return {1: "ok", 2: "warn", 4: "bad"}[pressure]
    if free_pct is None:
        return "ok"
    return "ok" if free_pct >= 25 else "warn" if free_pct >= 10 else "bad"


def memory_info() -> dict:
    """Memory in the terms Activity Monitor uses (app memory, wired, compressed, cached, swap)."""
    total = _sysctl_int("hw.memsize") or 0
    page, p = parse_vm_stat(run(["vm_stat"], timeout=10, env=C_LOCALE).out)

    def size(label: str) -> int:
        return p.get(label, 0) * page

    wired, compressed, purgeable = size("pages wired down"), size("pages occupied by compressor"), size("pages purgeable")
    if "anonymous pages" in p:
        app = max(size("anonymous pages") - purgeable, 0)
        cached = size("file-backed pages") + purgeable
    else:
        app = max(total - size("pages free") - size("pages inactive") - wired - compressed, 0)
        cached = size("pages inactive")
    used = app + wired + compressed
    swap_total, swap_used = parse_swap(_sysctl("vm.swapusage"))
    pressure, free_pct = _sysctl_int("kern.memorystatus_vm_pressure_level"), _sysctl_int("kern.memorystatus_level")
    return {"total": total, "used": min(used, total) if total else used, "app": app, "wired": wired,
            "compressed": compressed, "cached": cached, "swap_total": swap_total, "swap_used": swap_used,
            "free_pct": free_pct, "status": memory_status(pressure, free_pct)}


def cpu_status(busy: float | None, load: float | None, cores: int) -> str:
    if busy is None:
        if load is None:
            return "ok"
        busy = load / cores * 100
    return "ok" if busy < 60 else "warn" if busy < 85 else "bad"


def cpu_info(totals: dict) -> dict:
    cores = _sysctl_int("hw.ncpu") or os.cpu_count() or 1
    load = [float(x) for x in re.findall(r"\d+\.\d+", _sysctl("vm.loadavg"))[:3]]
    busy = round(totals["user"] + totals["sys"], 1) if totals else None
    return {"model": _sysctl("machdep.cpu.brand_string"), "cores": cores, "busy": busy, "load": load,
            "status": cpu_status(busy, load[0] if load else None, cores)}


def uptime_days() -> int | None:
    m = re.search(r"sec = (\d+)", _sysctl("kern.boottime"))
    return int((time.time() - int(m.group(1))) // 86400) if m else None


@lru_cache(maxsize=1)
def _libproc():
    return ctypes.CDLL("/usr/lib/libproc.dylib")


def program_path(pid: int) -> str | None:
    """Where the program really is. `ps` shows the name it was started with, which can be any text:
    a simulator's program may show as /usr/libexec/pkd, exactly like the one that belongs to macOS."""
    try:
        buffer = ctypes.create_string_buffer(4096)
        length = _libproc().proc_pidpath(pid, buffer, len(buffer))
    except (OSError, AttributeError):  # not a Mac
        return None
    return buffer.raw[:length].decode(errors="replace") if length > 0 else None


# --- grouping programs -------------------------------------------------------------

def app_bundle(path: str) -> str | None:
    """The outermost .app a program lives in, unless it sits inside a framework (like Python.app)."""
    parts = path.split("/")
    for i, part in enumerate(parts):
        if part.endswith(".framework"):
            return None
        if part.endswith(".app"):
            return "/".join(parts[: i + 1])
    return None


def bundle_info(bundle: str) -> dict:
    try:
        with open(f"{bundle}/Contents/Info.plist", "rb") as f:
            info = plistlib.load(f)
    except (OSError, plistlib.InvalidFileException, ValueError):
        info = {}
    return {"bundle_id": str(info.get("CFBundleIdentifier", "")),
            "electron": os.path.isdir(f"{bundle}/Contents/Frameworks/Electron Framework.framework")}


def ancestors(procs: list[dict], pid: int) -> list[int]:
    """pid, its parent, grandparent... (stops before launchd)."""
    parent = {p["pid"]: p["ppid"] for p in procs}
    chain, cur = [], pid
    while cur in parent and cur > 1 and cur not in chain:
        chain.append(cur)
        cur = parent[cur]
    return chain


def _from_terminal(proc: dict, by_pid: dict[int, dict]) -> bool:
    cur, seen = by_pid.get(proc["ppid"]), set()
    while cur and cur["pid"] > 1 and cur["pid"] not in seen:
        seen.add(cur["pid"])
        if Path(cur["path"]).name.lstrip("-") in SHELLS:
            return True
        cur = by_pid.get(cur["ppid"])
    return False


def _rule_for(keys: set[str], path: str) -> rules.ProcessRule | None:
    for rule in rules.PROCESS_RULES:
        for pattern in (n.lower() for n in rule.names):
            if "/" in pattern and fnmatch.fnmatchcase(path.lower(), pattern):
                return rule
            if "/" not in pattern and any(fnmatch.fnmatchcase(k, pattern) for k in keys):
                return rule
    return None


def is_simulator(path: str) -> bool:
    return any(part in path for part in SIMULATOR_PARTS)


@lru_cache(maxsize=4096)
def _protected_path(path: str) -> str | None:
    """The protected app (Xcode, Claude, PyCharm) this program is part of."""
    bundle = app_bundle(path)
    if bundle:
        return protected_app(bundle) or next((a for a in rules.PROTECTED_APPS if Path(bundle).stem.startswith(a)), None)
    rule = _rule_for({Path(path).name.lower()}, path)
    return protected_app(path) or (rule.app if rule else None)


def protected_owner(proc: dict, by_pid: dict[int, dict]) -> str | None:
    """The protected app this program is part of, or that started it (like a server Claude runs)."""
    cur, seen = proc, set()
    while cur and cur["pid"] > 1 and cur["pid"] not in seen:
        seen.add(cur["pid"])
        app = _protected_path(cur["path"])
        if app:
            return app
        cur = by_pid.get(cur["ppid"])
    return None


def classify(g: dict, my_uid: int) -> dict:
    """Decide what a group of processes is, how safe it is to close, and how to explain it."""
    bundle, path = g["bundle"], g["path"]
    if g["self"]:
        kind = "self"
    elif g["simulator"]:
        kind = "simulator"
    elif g["uids"] != {my_uid}:
        kind = "other"
    elif bundle:
        system_bundle = bundle.startswith(("/System/", "/Library/Apple/")) and not (bundle + "/").startswith(APP_FOLDERS)
        kind = "system" if system_bundle else "app"
    elif path.startswith(SYSTEM_PREFIXES) or not path.startswith("/"):  # an unknown place is never offered
        kind = "system"
    else:
        kind = "background"

    keys = {g["name"].lower(), Path(path).name.lower(), g["bundle_id"].lower()} - {""}
    rule = _rule_for(keys, path)
    level = {"app": SAFE, "background": REVIEW, "simulator": REVIEW}.get(kind, KEEP)
    action = {"app": "quit", "background": "stop"}.get(kind)
    if action == "quit" and not g["quittable"]:  # no id of its own: asking it to quit could reach another app
        level, action = REVIEW, "stop"
    if rule and not rule.closable and kind != "simulator":
        level, action = KEEP, None
    app = (rule.app if rule else None) or g["owner"]
    if app and level == SAFE:
        level = REVIEW

    why, effect = (s.format(name=g["name"]) for s in rules.PROC_GENERIC[kind])
    if rule and (action or not rule.closable) and kind != "self":
        why, effect = rule.why, rule.effect
    notes = []
    if len(g["pids"]) > 1:
        notes.append(rules.PROC_NOTES["many"].format(count=len(g["pids"])))
    if g["electron"]:
        notes.append(rules.PROC_NOTES["electron"])
    if g["terminal"] and kind == "background":
        notes.append(rules.PROC_NOTES["terminal"])

    name = rule.title if rule and rule.title.isascii() and rule.title else g["name"]
    return {
        "id": g["key"], "name": name, "title": (rule.title if rule else "") or name, "path": path,
        "bundle_id": g["bundle_id"], "pids": g["pids"], "procs": g["procs"], "count": len(g["pids"]),
        "cpu": round(g["cpu"], 1), "mem": g["mem"], "age": g["age"], "kind": kind, "level": level,
        "action": action, "app": app, "why": why, "effect": effect, "tip": rule.tip if rule else "",
        "notes": notes,
    }


def build_groups(procs: list[dict], my_uid: int, self_pids: set[int]) -> list[dict]:
    """One entry per app (all its helper processes together) or per program name."""
    by_pid = {p["pid"]: p for p in procs}
    groups: dict[str, dict] = {}
    for p in procs:
        path = p["path"]
        simulator = is_simulator(path)
        bundle = None if simulator else app_bundle(path)
        owner = "Xcode" if simulator else _protected_path(path) if bundle else protected_owner(p, by_pid)
        # Programs are told apart by their file, never by name alone: different programs share names.
        key = SIMULATOR if simulator else bundle or (f"{path} ({owner})" if owner else path)
        g = groups.get(key)
        if g is None:
            info = bundle_info(bundle) if bundle else {"bundle_id": "", "electron": False}
            name = Path(bundle).stem if bundle else (Path(path).name.lstrip("-") or path)  # "-zsh" is a login shell
            if simulator:
                name, info["bundle_id"] = SIMULATOR, "com.apple.iphonesimulator"
            g = groups[key] = {"key": key, "name": name, "owner": owner, "simulator": simulator,
                               "path": bundle or path, "bundle": bundle, **info, "pids": [], "procs": [],
                               "uids": set(), "cpu": 0.0, "mem": 0, "age": 0, "self": False, "terminal": False}
        g["pids"].append(p["pid"])
        g["procs"].append([p["pid"], p.get("comm") or path])
        g["uids"].add(p["uid"])
        g["cpu"] += p["cpu"]
        g["mem"] += p["mem"]
        g["age"] = max(g["age"], p["age"])
        g["self"] = g["self"] or p["pid"] in self_pids
        g["terminal"] = g["terminal"] or _from_terminal(p, by_pid)
    ids = Counter(g["bundle_id"] for g in groups.values())
    for g in groups.values():
        g["quittable"] = bool(g["bundle_id"]) and ids[g["bundle_id"]] == 1
    return sorted((classify(g, my_uid) for g in groups.values()), key=lambda g: -g["mem"])


def pick_top(groups: list[dict]) -> list[dict]:
    """The biggest memory users plus the busiest CPU users, numbered in memory order."""
    by_cpu = sorted((g for g in groups if g["cpu"] >= BUSY_CPU), key=lambda g: -g["cpu"])[:TOP_BY_CPU]
    chosen = {g["id"] for g in groups[:TOP_BY_MEMORY] + by_cpu}
    top = [g for g in groups if g["id"] in chosen]
    for i, g in enumerate(top, 1):
        g["number"] = i
    return top


def snapshot() -> dict:
    """Memory, CPU and the programs using them right now (takes about 2 seconds)."""
    top = run(["top", "-l", "2", "-s", "1", "-n", "3000", "-stats", "pid,cpu,mem"], timeout=30, env=C_LOCALE)
    totals, stats = parse_top(top.out) if top.ok else ({}, {})
    procs = parse_ps(run(["ps", "-axo", "pid=,ppid=,uid=,etime=,rss=,%cpu=,comm="], timeout=30, env=C_LOCALE).out)
    procs = [p for p in procs if p["ppid"] != os.getpid()]  # the ps command itself
    for p in procs:
        p["comm"], p["path"] = p["path"], program_path(p["pid"]) or p["path"]
        if p["pid"] in stats:
            p["cpu"], p["mem"] = stats[p["pid"]]
    if 0 in stats and not any(p["pid"] == 0 for p in procs):  # ps doesn't list the kernel
        procs.append({"pid": 0, "ppid": 0, "uid": 0, "age": 0, "cpu": stats[0][0], "mem": stats[0][1],
                      "path": "kernel_task"})
    groups = build_groups(procs, os.getuid(), set(ancestors(procs, os.getpid())))
    return {
        "created": datetime.now().astimezone().isoformat(timespec="seconds"),
        "memory": memory_info(),
        "cpu": cpu_info(totals),
        "uptime_days": uptime_days(),
        "process_count": len(procs),
        "groups": groups,
        "top": pick_top(groups),
    }
