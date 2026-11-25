"""Low-level helpers: running commands, measuring sizes with du, formatting."""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

HOME = str(Path.home())
DATA_VOLUME = "/System/Volumes/Data"


@dataclass
class CmdResult:
    code: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.code == 0


def run(args: list[str], timeout: float | None = 120, env: dict | None = None, input: str | None = None,
        cwd: str | None = None) -> CmdResult:
    """Run a command and capture its output. Never raises for common failures."""
    try:
        p = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env={**os.environ, **env} if env else None,
            input=input,
            stdin=subprocess.DEVNULL if input is None else None,
            cwd=cwd,
        )
        return CmdResult(p.returncode, p.stdout, p.stderr)
    except FileNotFoundError:
        return CmdResult(127, "", f"{args[0]}: command not found")
    except subprocess.TimeoutExpired:
        return CmdResult(124, "", "timeout")


# --- du -------------------------------------------------------------------

_DU_DENIED = re.compile(r"^du: (.+): (Operation not permitted|Permission denied)$")


@dataclass
class DuTree:
    """Sizes (bytes) of a directory tree as reported by `du`, plus unreadable paths."""

    sizes: dict[str, int] = field(default_factory=dict)
    denied: list[str] = field(default_factory=list)

    def merge(self, other: DuTree) -> None:
        self.sizes.update(other.sizes)
        self.denied.extend(other.denied)

    def is_partial(self, path: str) -> bool:
        prefix = path.rstrip("/") + "/"
        return any(d == path or d.startswith(prefix) for d in self.denied)

    def children(self, path: str) -> dict[str, int]:
        """Direct children of `path` that appear in the tree."""
        prefix = path.rstrip("/") + "/"
        return {
            p: s for p, s in self.sizes.items() if p.startswith(prefix) and "/" not in p[len(prefix):]
        }


def parse_du(out: str, err: str) -> DuTree:
    tree = DuTree()
    for line in out.splitlines():
        kb, _, path = line.partition("\t")
        if path and kb.isdigit():
            tree.sizes[path] = int(kb) * 1024
    for line in err.splitlines():
        m = _DU_DENIED.match(line.strip())
        if m:
            tree.denied.append(m.group(1))
    return tree


def du(path: str, depth: int = 0, sudo: bool = False, timeout: float = 1800) -> DuTree:
    """Measure `path` (not crossing volumes). depth > 0 also reports sub-folders."""
    args = ["du", "-k", "-x", "-d", str(depth), path]
    if sudo:
        args = ["sudo", "-n", *args]
    r = run(args, timeout=timeout)
    return parse_du(r.out, r.err)


def allocated_size(path: str) -> int:
    """Real space a single file takes on disk (sparse/iCloud-evicted files count as small)."""
    try:
        return os.lstat(path).st_blocks * 512
    except OSError:
        return 0


def to_data_path(path: str) -> str:
    """Map a firmlinked path (/Library/...) to its real location on the Data volume."""
    if path.startswith(DATA_VOLUME) or path.startswith(HOME):
        return path
    return DATA_VOLUME + path


def is_under(path: str, parent: str) -> bool:
    parent = parent.rstrip("/")
    return path == parent or path.startswith(parent + "/")


def unique_ids(ids: list[str]) -> list[str]:
    """The same ids in the same order, with "#2", "#3"... added to any that repeat."""
    seen: set[str] = set()
    out = []
    for base in ids:
        new, n = base, 2
        while new in seen:
            new, n = f"{base}#{n}", n + 1
        seen.add(new)
        out.append(new)
    return out


# --- formatting -------------------------------------------------------------

def human(n: int | None) -> str:
    """Decimal units, like Finder shows them."""
    if n is None:
        return "غير معروف"
    if n < 1000**2:
        return f"{max(n, 0) / 1000:.0f} KB"
    if n < 1000**3:
        return f"{n / 1000**2:.0f} MB"
    if n < 1000**4:
        return f"{n / 1000**3:.1f} GB"
    return f"{n / 1000**4:.2f} TB"


def tilde(path: str) -> str:
    return "~" + path[len(HOME):] if is_under(path, HOME) else path


def human_memory(n: int) -> str:
    """Memory in binary units, like Activity Monitor (16 GB of RAM shows as 16 GB, not 17.2)."""
    if n < 1024**3:
        return f"{max(n, 0) / 1024**2:.0f} MB"
    return f"{n / 1024**3:.1f} GB"
