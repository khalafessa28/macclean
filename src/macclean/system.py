"""Read-only facts about this Mac: disk, accounts, permissions, installed apps."""

from __future__ import annotations

import json
import os
import plistlib
import re
import shutil
from pathlib import Path

from macclean.util import HOME, run

TCC_DB = "/Library/Application Support/com.apple.TCC/TCC.db"
FDA_SETTINGS_URL = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"


def disk_overview() -> dict:
    """Container capacity/free and the space each APFS volume uses."""
    info = plistlib.loads(run(["diskutil", "info", "-plist", "/"]).out.encode())
    container = info["APFSContainerReference"]
    apfs = plistlib.loads(run(["diskutil", "apfs", "list", "-plist", container]).out.encode())
    c = apfs["Containers"][0]
    volumes = [
        {"name": v.get("Name", ""), "role": (v.get("Roles") or ["None"])[0], "used": v.get("CapacityInUse", 0)}
        for v in c["Volumes"]
    ]
    total, free = c["CapacityCeiling"], c["CapacityFree"]
    return {"total": total, "free": free, "used": total - free, "volumes": volumes}


def free_space() -> int | None:
    """Free space right now, measured the same way as the scan."""
    try:
        return disk_overview()["free"]
    except Exception:  # diskutil missing or its output changed
        try:
            return shutil.disk_usage(HOME).free
        except OSError:
            return None


def local_snapshots() -> list[str]:
    r = run(["tmutil", "listlocalsnapshots", "/"])
    return [line.strip() for line in r.out.splitlines() if line.strip().startswith("com.apple.")]


def account_homes() -> dict[str, str]:
    """Account name -> home folder, for every account known to the system."""
    homes = {}
    for line in run(["dscl", ".", "-list", "/Users", "NFSHomeDirectory"]).out.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            # A few system accounts list two homes ("/var/root /private/var/root").
            homes[parts[0]] = parts[1].split()[0]
    return homes


def user_folders() -> dict[str, list[str]]:
    """Sort the folders in /Users into: mine, other accounts, orphaned (no account), special."""
    homes = {os.path.realpath(h) for h in account_homes().values()}
    result = {"mine": [], "others": [], "orphaned": [], "special": []}
    for entry in sorted(Path("/Users").iterdir()):
        if entry.name.startswith(".") or not entry.is_dir() or entry.is_symlink():
            continue
        path = str(entry)
        if entry.name in ("Shared", "Deleted Users", "Guest"):
            result["special"].append(path)
        elif os.path.realpath(path) == os.path.realpath(HOME):
            result["mine"].append(path)
        elif os.path.realpath(path) in homes:
            result["others"].append(path)
        else:
            result["orphaned"].append(path)
    return result


def has_full_disk_access() -> bool:
    """Only processes with Full Disk Access can read the privacy database."""
    try:
        with open(TCC_DB, "rb") as f:
            f.read(1)
        return True
    except OSError:
        return False


def terminal_app_name() -> str:
    """The app macOS will ask Full Disk Access for (the one running this tool)."""
    names = {
        "Apple_Terminal": "Terminal",
        "iTerm.app": "iTerm",
        "vscode": "Visual Studio Code",
        "WarpTerminal": "Warp",
        "ghostty": "Ghostty",
        "PyCharm": "PyCharm",
    }
    prog = os.environ.get("TERM_PROGRAM", "")
    if os.environ.get("TERMINAL_EMULATOR", "").startswith("JetBrains"):
        return "PyCharm"
    return names.get(prog, prog or "Terminal")


def app_running(pattern: str) -> bool:
    """Whether a running program's command line matches `pattern` (an extended regex)."""
    return run(["pgrep", "-f", pattern], timeout=10).ok


def admin_ready() -> bool:
    """True when sudo can run without asking for a password right now."""
    return run(["sudo", "-n", "true"], timeout=10).ok


def installed_apps() -> list[dict]:
    """Name and bundle id of every .app in the usual application folders."""
    roots = ["/Applications", "/Applications/Utilities", f"{HOME}/Applications",
             "/System/Applications", "/System/Applications/Utilities"]
    apps, seen = [], set()
    for root in roots:
        base = Path(root)
        if not base.is_dir():
            continue
        candidates = list(base.glob("*.app")) + list(base.glob("*/*.app"))
        for app in candidates:
            if app in seen:
                continue
            seen.add(app)
            bundle_id = ""
            try:
                with open(app / "Contents" / "Info.plist", "rb") as f:
                    bundle_id = plistlib.load(f).get("CFBundleIdentifier", "")
            except (OSError, plistlib.InvalidFileException, ValueError):
                pass
            apps.append({"name": app.stem, "bundle_id": bundle_id, "path": str(app)})
    return apps


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def find_app(folder_name: str, apps: list[dict]) -> dict | None:
    """Best-effort match between a data folder name and an installed app."""
    name = folder_name.lower()
    if name.count(".") >= 2:  # looks like a bundle id, e.g. com.openai.atlas
        for app in apps:
            bid = app["bundle_id"].lower()
            if bid and (bid == name or bid.startswith(name + ".") or name.startswith(bid + ".")):
                return app
        return None
    key = _norm(folder_name)
    if len(key) < 3:
        return None
    for app in apps:
        app_key = _norm(app["name"])
        if len(app_key) < 3:  # e.g. names written only in Arabic letters
            continue
        if app_key == key or (len(key) >= 4 and (app_key.startswith(key) or key.startswith(app_key))):
            return app
    return None


def tool_installed(apps: list[dict], app_names: tuple[str, ...] = (), clis: tuple[str, ...] = ()) -> bool | None:
    """Whether a tool looks installed. None when we have nothing to check against."""
    if not app_names and not clis:
        return None
    if any(shutil.which(c) or Path(HOME, ".local/bin", c).exists() for c in clis):
        return True
    wanted = [_norm(n) for n in app_names]
    return any(_norm(a["name"]).startswith(w) for a in apps for w in wanted)


_RUNTIME_VARIANT = re.compile(r"\.SimRuntime\.[A-Za-z]+(?:-\d+)+-([A-Za-z].*)$")


def simulator_runtimes() -> list[dict]:
    """Every simulator system on disk, once. simctl can list the same one under several ids."""
    r = run(["xcrun", "simctl", "runtime", "list", "-j"], timeout=60)
    if not r.ok:
        return []
    try:
        data = json.loads(r.out)
    except json.JSONDecodeError:
        return []
    runtimes, seen = [], set()
    # The usable entry comes first, so it is the one kept when several point to the same files.
    for rid, info in sorted(data.items(), key=lambda kv: kv[1].get("state") != "Ready"):
        path = info.get("path", "")
        if path and path in seen:
            continue
        seen.add(path)
        platform = info.get("platformIdentifier", "").replace("com.apple.platform.", "")
        platform = {"iphonesimulator": "iOS", "watchsimulator": "watchOS", "appletvsimulator": "tvOS",
                    "xrsimulator": "visionOS"}.get(platform, platform)
        # Some are made for one device model: "...SimRuntime.iOS-27-2-iPhone19-4" -> "iPhone19,4".
        variant = _RUNTIME_VARIANT.search(info.get("runtimeIdentifier") or "")
        runtimes.append({
            "id": rid,
            "platform": platform,
            "version": info.get("version", ""),
            "build": info.get("build", ""),
            "variant": variant.group(1).replace("-", ",") if variant else "",
            "size": info.get("sizeBytes") or 0,
            "path": path,
            "last_used": info.get("lastUsedAt"),
        })
    return runtimes


def unavailable_simulators() -> int:
    r = run(["xcrun", "simctl", "list", "devices", "unavailable", "-j"], timeout=60)
    try:
        devices = json.loads(r.out).get("devices", {})
    except json.JSONDecodeError:
        return 0
    return sum(len(v) for v in devices.values())


_BREW_FREE = re.compile(r"free approximately ([\d.,]+)\s*([KMGT]?B)")


BREW_ENV = {"HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ENV_HINTS": "1"}


def brew_path() -> str | None:
    return shutil.which("brew") or ("/opt/homebrew/bin/brew" if Path("/opt/homebrew/bin/brew").exists() else None)


def homebrew_cleanup_estimate() -> tuple[int, str] | None:
    """Bytes `brew cleanup --prune=all` would free, and the cache folder it uses."""
    brew = brew_path()
    if not brew:
        return None
    r = run([brew, "cleanup", "-n", "--prune=all"], timeout=180, env=BREW_ENV)
    cache = run([brew, "--cache"], timeout=30, env=BREW_ENV).out.strip()
    m = _BREW_FREE.search(r.out)
    size = 0
    if m:
        units = {"B": 1, "KB": 1024, "MB": 1024**2, "GB": 1024**3, "TB": 1024**4}
        size = int(float(m.group(1).replace(",", "")) * units[m.group(2)])
    return size, cache


def current_node_version() -> str | None:
    node = shutil.which("node")
    if not node:
        return None
    m = re.search(r"/versions/node/([^/]+)/", os.path.realpath(node))
    return m.group(1) if m else None
