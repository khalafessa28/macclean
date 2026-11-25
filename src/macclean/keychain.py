"""The user's own Claude API key, kept in the macOS Keychain.

Not in ~/.zshrc: a key there is readable text, and Claude Code would find it too and charge it instead
of using the Claude subscription. The key never appears on screen, in a command line or in a log.
"""

from __future__ import annotations

import re

from macclean.util import run

SERVICE, ACCOUNT = "macclean", "claude-api-key"
_KEY = re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")


def looks_right(key: str) -> bool:
    return bool(_KEY.fullmatch(key))


def find_in(text: str) -> str | None:
    """The key inside what was pasted, which may have spaces, quotes or a whole export line around it."""
    m = _KEY.search(text)
    return m.group(0) if m else None


def get() -> str | None:
    r = run(["security", "find-generic-password", "-s", SERVICE, "-a", ACCOUNT, "-w"], timeout=15)
    return r.out.strip() or None if r.ok else None


def exists() -> bool:
    """Whether a key is saved, without reading it."""
    return run(["security", "find-generic-password", "-s", SERVICE, "-a", ACCOUNT], timeout=15).ok


def save(key: str) -> bool:
    if not looks_right(key):
        return False
    # Given through standard input, so the key is never part of a command other programs can see.
    command = f"add-generic-password -U -s {SERVICE} -a {ACCOUNT} -l macclean-claude-api-key -w {key}\n"
    run(["security", "-i"], timeout=30, input=command)
    return get() == key


def remove() -> bool:
    run(["security", "delete-generic-password", "-s", SERVICE, "-a", ACCOUNT], timeout=15)
    return not exists()
