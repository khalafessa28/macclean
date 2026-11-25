"""Smart assistant: explains a file, folder or running program in plain words.

Claude only ever sees the facts gathered here (name, place, size, dates, type, which app it belongs
to, the site it was downloaded from, the names of the biggest things in a folder, which programs use
it), never what is inside a file. Nothing is sent before the user asks a question. Answers come through the Claude API when an API key is
set up, otherwise through the Claude Code command if it is installed. Without either, the facts
and this tool's own knowledge are still shown.
"""

from __future__ import annotations

import importlib.util
import json
import os
import plistlib
import re
import shlex
import shutil
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from macclean import keychain, rules, system
from macclean.rules import KEEP, REVIEW, SAFE
from macclean.scanner import protected_app
from macclean.store import APP_DIR
from macclean.util import HOME, allocated_size, du, human, human_memory, is_under, run, tilde

MODEL = "claude-opus-5-5"

SYSTEM_PROMPT = """\
You help the owner of a Mac understand the files, folders and running programs on their computer. \
The owner is not a programmer.

Your replies appear in the macOS Terminal, which cannot display Arabic, so reply in plain, simple \
English unless a message asks for Arabic.

You only get facts collected by a read-only tool: name, location, size, dates, type, which app it \
belongs to. You never see what is inside a file. Base your answer on these facts and on what you \
know about macOS and common apps. When you are not sure, say so instead of guessing.

Some questions are about the whole Mac; then the facts are its disk space, folder counts and the \
last scan. Answer them from those facts. You can't open, move, close or delete anything yourself. \
This tool's menu can: 1 scan and clean up, 2 clean up using the last scan, 4 put items back from the \
Trash, 6 memory and CPU, 7 look at or open a file or folder (by typing its name). If the facts don't \
answer the question, say so and say where to look.

For a file or folder, explain what it is, which app or part of macOS uses it, and whether deleting \
it is safe and what would happen. For a running program, explain what it does, why it may use \
memory or CPU, what happens if it is closed, and the safest way to close it or stop it from \
starting again.

The owner relies on Xcode, Claude and PyCharm. When the facts show that something belongs to one \
of them, never call it safe to delete; say it needs a careful, separate decision. Prefer moving \
things to the Trash over deleting them permanently, and the app's own settings over Terminal \
commands. If you mention a command, say exactly what it does.

Keep each answer under about 150 words: short paragraphs or simple lists starting with "- ". \
No headings, tables, bold text or code blocks."""

FIRST_QUESTION = {
    "file": "What is this, what is it used for, and is it safe to delete? What would happen if I deleted it?",
    "mac": "What should I know about the space on this Mac, and what is the best thing to do next?",
    "program": ("What is this program, why might it use this much memory or CPU, and what happens if I close "
                "it? What is the safest way to close it or stop it from starting again?"),
}

ARABIC_REQUEST = ("Write the explanation from this conversation again in simple Arabic for a page in my "
                  "browser, covering every question I asked. Use plain paragraphs and simple lists starting "
                  "with \"- \", with no other formatting. Keep app names, file names and commands in "
                  "English letters, but use the Arabic names macOS itself shows for its places and settings, "
                  "such as سلة المهملات for the Trash.")

LEVEL_EN = {SAFE: "Safe to delete", REVIEW: "Needs your decision", KEEP: "Do not touch"}
SCAN_LEVEL_EN = {SAFE: "safe", REVIEW: "your decision", KEEP: "keep"}
PROC_LEVEL_EN = {SAFE: "Can close", REVIEW: "Close with care", KEEP: "Don't close"}
KIND_EN = {"app": "an app you opened", "background": "a background program", "system": "part of macOS",
           "other": "runs for macOS or another user", "simulator": "Xcode's iPhone simulator",
           "self": "the window running this tool"}

# Library sub-folders whose entries are named after the app that owns them.
LIBRARY_DIRS = ("Application Support", "Caches", "Containers", "Group Containers", "Preferences", "Logs",
                "Saved Application State", "HTTPStorages", "WebKit", "LaunchAgents", "LaunchDaemons", "Cookies")


class AssistantError(Exception):
    """A problem worth showing the user in one plain sentence."""


# --- facts about a file or folder ------------------------------------------------------

def clean_path(text: str) -> str:
    """A path typed or dragged into Terminal: drop quotes, undo backslash escapes, expand ~."""
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        text = text[1:-1]
    else:
        text = re.sub(r"\\(.)", r"\1", text)
    text = os.path.abspath(os.path.expanduser(text)) if text else text
    return text


def _iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds") if ts else None


def known_rule(path: str) -> dict | None:
    """The most specific location this tool knows about that contains `path`."""
    best = None
    for r in rules.RULES:
        base = os.path.expanduser(r.path)
        if is_under(path, base) and (best is None or len(base) > len(best[0])):
            best = (base, r)
    if not best:
        return None
    base, r = best
    level = r.level
    if level == SAFE and protected_app(path):
        level = REVIEW
    return {"title": r.title, "level": level, "why": r.why, "effect": r.effect, "exact": base == path}


def owner_app(path: str, apps: list[dict]) -> tuple[str, bool | None] | None:
    """(app name, installed?) for app data folders, app bundles and things inside them."""
    bundle = next((part for part in path.split("/") if part.endswith(".app")), None)
    if bundle:
        return Path(bundle).stem, True
    for lib in (f"{HOME}/Library", "/Library"):
        for sub in LIBRARY_DIRS:
            base = f"{lib}/{sub}/"
            if path.startswith(base):
                name = path[len(base):].split("/")[0]
                name = re.sub(r"(\.plist|\.savedState|\.binarycookies)$", "", name)
                name = re.sub(r"^(group\.|[A-Z0-9]{10}\.)", "", name)
                if not name:
                    return None
                if name.startswith("com.apple."):
                    return "macOS", True
                app = system.find_app(name, apps)
                return (app["name"], True) if app else (name, False)
    if is_under(path, HOME) and path != HOME:
        top = path[len(HOME) + 1:].split("/")[0]
        if top in rules.DOT_TOOLS:
            display, _, app_names, clis = rules.DOT_TOOLS[top]
            return display, system.tool_installed(apps, app_names, clis)
    return None


def _spotlight(path: str) -> dict:
    r = run(["mdls", "-name", "kMDItemKind", "-name", "kMDItemLastUsedDate", "-name", "kMDItemWhereFroms", path],
            timeout=15)
    out = {}
    m = re.search(r'kMDItemKind\s+=\s+"([^"]*)"', r.out)
    if m:
        out["spotlight_kind"] = m.group(1)
    m = re.search(r"kMDItemLastUsedDate\s+=\s+(\d{4}-\d\d-\d\d)", r.out)
    if m:
        out["last_opened"] = m.group(1)
    m = re.search(r'kMDItemWhereFroms\s+=\s+\(\s*"([^"]+)"', r.out)
    if m:
        host = urlparse(m.group(1)).hostname
        if host:
            out["downloaded_from"] = host  # only the site, never the full link
    return out


def _in_use_by(path: str) -> list[str]:
    pids = run(["lsof", "-t", "--", path], timeout=15).out.split()
    if not pids:
        return []
    names = run(["ps", "-o", "comm=", "-p", ",".join(pids)], timeout=10).out.splitlines()
    return sorted({_program_name(n.strip()) for n in names if n.strip()})


def _program_name(path: str) -> str:
    bundle = next((p for p in path.split("/") if p.endswith(".app")), None)
    return Path(bundle).stem if bundle else Path(path).name


def file_facts(raw_path: str, apps: list[dict] | None = None) -> dict:
    """Read-only facts about a file or folder. Never reads what is inside a file."""
    path = clean_path(raw_path)
    facts: dict = {"subject": "file", "path": path, "name": os.path.basename(path) or path,
                   "exists": os.path.lexists(path)}
    if not facts["exists"]:
        return facts
    st = os.lstat(path)
    if os.path.islink(path):
        kind = "link"
        facts["link_target"] = os.readlink(path)
    elif os.path.isdir(path):
        kind = "app" if path.endswith(".app") else "folder"
    else:
        kind = "file"
    facts.update(kind=kind, hidden=facts["name"].startswith("."), owner_is_me=st.st_uid == os.getuid(),
                 created=_iso(getattr(st, "st_birthtime", None)), modified=_iso(st.st_mtime))

    if kind in ("folder", "app"):
        tree = du(path, 1, timeout=180)
        facts["size"] = tree.sizes.get(path)
        facts["partial"] = tree.is_partial(path) or facts["size"] is None
        try:
            facts["items"] = sum(1 for _ in os.scandir(path))
        except OSError:
            facts["items"] = None
        children = sorted(tree.children(path).items(), key=lambda kv: -kv[1])[:5]
        facts["largest"] = [[os.path.basename(p), s] for p, s in children if s > 0]
    else:
        facts["size"] = allocated_size(path)
    if kind == "file":
        # Only the general type ("text/plain"): the full description repeats text from inside the file.
        facts["type"] = run(["file", "-b", "--mime-type", "--", path], timeout=15).out.strip()[:100] or None
        facts["in_use_by"] = _in_use_by(path)
    if kind == "app":
        info = {}
        try:
            with open(f"{path}/Contents/Info.plist", "rb") as f:
                info = plistlib.load(f)
        except (OSError, ValueError):
            pass
        facts["bundle_id"] = info.get("CFBundleIdentifier")
        facts["version"] = info.get("CFBundleShortVersionString")
    if kind != "link":
        facts.update(_spotlight(path))

    apps = system.installed_apps() if apps is None else apps
    owner = owner_app(path, apps)
    if owner:
        facts["belongs_to"], facts["belongs_installed"] = owner
    facts["protected"] = protected_app(path)
    facts["known"] = known_rule(path)
    return facts


def program_facts(group: dict) -> dict:
    """Facts about a running program, from a monitor.snapshot() group."""
    return {"subject": "program", "name": group["name"], "path": group["path"], "bundle_id": group["bundle_id"],
            "processes": group["count"], "memory": group["mem"], "cpu": group["cpu"], "running_for": group["age"],
            "group_kind": group["kind"], "protected": group["app"],
            "known": {"title": group["title"], "level": group["level"], "why": group["why"],
                      "effect": group["effect"], "tip": group["tip"]}}


# --- what was typed ------------------------------------------------------------------------

def understand(text: str) -> tuple[str | None, str | None]:
    """(path, question) from what was typed: a place, a question, or a place with a question about it."""
    text = text.strip()
    if not text:
        return None, None
    whole = clean_path(text)
    if os.path.lexists(whole):
        return whole, None
    try:
        words = shlex.split(text)
    except ValueError:  # an apostrophe, like "what's in ~/Downloads"
        words = text.split()
    for i, word in enumerate(words):
        if word.startswith(("/", "~")):
            for candidate in (word, word.rstrip("?؟.,!،")):
                path = os.path.abspath(os.path.expanduser(candidate))
                if os.path.lexists(path):
                    return path, " ".join(words[:i] + words[i + 1:]) or None
    if text.startswith(("/", "~/", "'/", '"/')):
        return whole, None  # a place that isn't there
    return None, text


# Words that are part of a question, not the name of something to look for.
COMMON_WORDS = set("""
a about all am an and any app apps are at be big biggest can close computer could cpu data delete deleted directory
disk do does drive empty file files find folder folders for free from full get gigabytes go have help how i in inside
is it item items large largest list locate look mac macbook make many me memory more most much my name need new of old
on open or please program programs remove safe see should show size slow small some space storage take takes tell than
that the them there these thing things this to trash up use used uses using want what what's whats when where where's
which who why will with you your
كم ما ماذا هل أين اين كيف لماذا متى من في على عن الى إلى هذا هذه ملف ملفات مجلد مجلدات المجلد المجلدات الملف الملفات
افتح فتح احذف حذف جهاز الجهاز جهازي الكمبيوتر كمبيوتر ماك مساحة المساحة القرص عندي لدي يوجد اسم اكبر أكبر حجم
""".split())


def names_in(question: str) -> list[str]:
    """Possible file or folder names in a question, longest first."""
    names = [m for pair in re.findall(r'"([^"]+)"|«([^»]+)»', question) for m in pair if m]
    words = [w.strip(".'") for w in re.findall(r"[^\s?؟!،,;:\"«»()]+", question)]
    own = [bool(w) and w.lower() not in COMMON_WORDS for w in words]
    run_of_words: list[str] = []
    for i, word in enumerate([*words, ""]):
        # "Mac" in "Mac Cleaning" is part of a name; "mac" in "on my mac" isn't.
        part_of_name = word[:1].isupper() and i > 0 and any(own[max(i - 1, 0):i + 2])
        if word and (own[i] or part_of_name):
            run_of_words.append(word)
            continue
        if run_of_words:
            names.append(" ".join(run_of_words))
            if len(run_of_words) > 1:
                names += run_of_words
        run_of_words = []
    return [n for n in dict.fromkeys(names) if len(n) >= 3][:6]


def find_by_name(question: str, limit: int = 6) -> list[str]:
    """Files and folders of yours named in the question, found by Spotlight on this Mac. Nothing is sent."""
    found: dict[str, None] = {}
    for name in names_in(question):
        safe = re.sub(r'[\\"*]', "", name)
        out = run(["mdfind", "-0", "-onlyin", HOME, f'kMDItemFSName == "{safe}"cd'], timeout=15).out
        for path in filter(None, out.split("\0")):
            inside = path[len(HOME) + 1:].split("/")
            if inside[0] != "Library" and not any(p.startswith(".") or p == "node_modules" for p in inside):
                found[path] = None
    return sorted(found, key=lambda p: (p.count("/"), p.lower()))[:limit]


# --- facts about the whole Mac ----------------------------------------------------------------

MAIN_FOLDERS = ("Desktop", "Documents", "Downloads", "Pictures", "Movies", "Music")
PACKAGES = (".app", ".photoslibrary", ".bundle", ".framework", ".xcodeproj", ".fcpbundle")


def count_folders(seconds: float = 8) -> dict:
    """How many folders and files are in the user's main folders (hidden ones and app internals left out)."""
    deadline = time.monotonic() + seconds
    result = {"folders": 0, "files": 0, "complete": True, "places": {}}
    for name in MAIN_FOLDERS:
        base = f"{HOME}/{name}"
        direct = total = 0
        for path, dirs, files in os.walk(base):
            dirs[:] = [d for d in dirs if not d.startswith(".") and not d.endswith(PACKAGES)]
            direct = direct if path != base else len(dirs)
            total += len(dirs)
            result["files"] += sum(1 for f in files if not f.startswith("."))
            if time.monotonic() > deadline:
                result["complete"] = False
                break
        if os.path.isdir(base):
            result["places"][name] = [direct, total]
        result["folders"] += total
        if not result["complete"]:
            break
    return result


def mac_facts(scan: dict | None) -> dict:
    """Disk space, folder counts and the biggest results of the last scan. Read-only."""
    facts: dict = {"subject": "mac", "name": "Mac", "path": "/", "counts": count_folders(), "known": None}
    try:
        disk = system.disk_overview()
        facts["total"], facts["free"] = disk["total"], disk["free"]
    except Exception:  # diskutil's output changed: answer without it
        pass
    if scan:
        facts["scan_date"], facts["totals"] = scan["created"], scan["totals"]
        biggest = sorted(scan["findings"], key=lambda f: -(f.get("size") or 0))[:10]
        facts["biggest"] = [[f.get("title_en") or os.path.basename(f["path"]), f.get("size") or 0, f["level"]]
                            for f in biggest]
    return facts


# --- facts as plain English lines --------------------------------------------------------

def ago(iso: str | None) -> str | None:
    if not iso:
        return None
    try:
        then = datetime.fromisoformat(iso)
    except ValueError:
        return iso
    if then.tzinfo is None:
        then = then.astimezone()
    days = (datetime.now().astimezone() - then).days
    when = "today" if days <= 0 else "yesterday" if days == 1 else f"{days} days ago"
    return f"{then.date().isoformat()} ({when})"


def duration(seconds: int) -> str:
    if seconds >= 86400:
        n, unit = seconds // 86400, "day"
    elif seconds >= 3600:
        n, unit = seconds // 3600, "hour"
    else:
        n, unit = max(seconds // 60, 1), "minute"
    return f"{n} {unit}{'s' if n != 1 else ''}"


def fact_lines(facts: dict) -> list[tuple[str, str]]:
    """Short English label/value pairs, shown in Terminal and sent to Claude."""
    lines = []
    known = facts.get("known")
    if facts["subject"] == "mac":
        if facts.get("total"):
            full = 1 - facts["free"] / facts["total"]
            lines.append(("Disk", f"{human(facts['free'])} free of {human(facts['total'])} ({full:.0%} full)"))
        counts = facts["counts"]
        least = "" if counts["complete"] else "at least "
        lines.append(("Your folders", f"{least}{counts['folders']:,} folders and {counts['files']:,} files "
                                      "(hidden and system folders not counted)"))
        lines.append(("Folders in each", "; ".join(f"{name}: {direct:,} folders directly inside, {total:,} in all"
                                                 for name, (direct, total) in counts["places"].items())))
        if facts.get("scan_date"):
            lines.append(("Last scan", ago(facts["scan_date"])))
            lines.append(("Safe to delete", human(facts["totals"][SAFE])))
            lines.append(("Needs your decision", human(facts["totals"][REVIEW])))
            lines.append(("Biggest results", "; ".join(f"{name} ({human(size)}, {SCAN_LEVEL_EN[level]})"
                                                       for name, size, level in facts["biggest"])))
        return lines
    if facts["subject"] == "program":
        count = facts["processes"]
        lines.append(("Program", f"{facts['name']}" + (f" ({count} processes)" if count > 1 else "")))
        lines.append(("Location", tilde(facts["path"])))
        if facts.get("bundle_id"):
            lines.append(("App id", facts["bundle_id"]))
        lines.append(("Memory", human_memory(facts["memory"])))
        lines.append(("CPU", f"{facts['cpu']:g}% of one core"))
        if facts.get("running_for"):
            lines.append(("Running for", duration(facts["running_for"])))
        lines.append(("What it is", KIND_EN.get(facts["group_kind"], facts["group_kind"])))
        if facts.get("protected"):
            lines.append(("Protected app", facts["protected"]))
        if known:
            lines.append(("Our rating", PROC_LEVEL_EN[known["level"]]))
        return lines

    lines.append(("Location", tilde(facts["path"])))
    kind = facts["kind"]
    what = {"file": "File", "folder": "Folder", "app": "App", "link": "Shortcut (link)"}[kind]
    if kind == "folder" and facts.get("items") is not None:
        what += f" with {facts['items']} items"
    if facts.get("hidden"):
        what += ", hidden"
    lines.append(("What it is", what))
    if facts.get("type"):
        lines.append(("File type", facts["type"]))
    elif facts.get("spotlight_kind"):
        lines.append(("File type", facts["spotlight_kind"]))
    if facts.get("link_target"):
        lines.append(("Points to", tilde(facts["link_target"])))
    if facts.get("bundle_id"):
        lines.append(("App id", f"{facts['bundle_id']}" + (f", version {facts['version']}" if facts.get("version") else "")))
    if facts.get("size") is not None:
        lines.append(("Size", human(facts["size"]) + (" (maybe more: some parts can't be read)" if facts.get("partial") else "")))
    if facts.get("largest"):
        lines.append(("Biggest inside", ", ".join(f"{n} ({human(s)})" for n, s in facts["largest"][:3])))
    for key, label in (("created", "Created"), ("modified", "Last changed"), ("last_opened", "Last opened")):
        if facts.get(key):
            lines.append((label, ago(facts[key])))
    if facts.get("downloaded_from"):
        lines.append(("Downloaded from", facts["downloaded_from"]))
    if facts.get("belongs_to"):
        installed = facts.get("belongs_installed")
        note = "" if installed is None or facts["belongs_to"] == "macOS" else (
            " (installed)" if installed else " (not installed, probably left over)")
        lines.append(("Belongs to", facts["belongs_to"] + note))
    if facts.get("in_use_by"):
        lines.append(("In use right now by", ", ".join(facts["in_use_by"])))
    if not facts.get("owner_is_me", True):
        lines.append(("Owner", "another account or the system"))
    if facts.get("protected"):
        lines.append(("Protected app", facts["protected"]))
    if known:
        lines.append(("Our rating", LEVEL_EN[known["level"]]))
    return lines


def facts_message(facts: dict, question: str) -> str:
    text = "\n".join(f"{label}: {value}" for label, value in fact_lines(facts))
    known = facts.get("known")
    if known:
        text += (f"\nThis tool's own note (in Arabic): {known['title']}. {known['why']} {known['effect']}"
                 + (f" {known['tip']}" if known.get("tip") else ""))
    about = "my Mac" if facts["subject"] == "mac" else f"this {facts['subject']} (you cannot see inside it)"
    return (f"Facts my read-only tool collected about {about}:\n\n"
            f"{text}\n\nMy question: {question}")


# --- talking to Claude -------------------------------------------------------------------

class ApiChat:
    """A conversation through the Claude API. The history is only ever appended to."""

    label = "Claude API"

    def __init__(self, client=None):
        import anthropic

        if client is None:
            key = keychain.get()
            client = anthropic.Anthropic(api_key=key) if key else anthropic.Anthropic()
        self.client = client
        self.messages: list[dict] = []

    def send(self, text: str) -> str:
        import anthropic

        self.messages.append({"role": "user", "content": text})
        try:
            response = self.client.beta.messages.create(
                model=MODEL,
                max_tokens=16000,
                system=SYSTEM_PROMPT,
                messages=self.messages,
                output_config={"effort": "medium"},
                # If a safety check declines the request, the API retries it on a recommended model.
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except anthropic.AuthenticationError:
            self.messages.pop()
            raise AssistantError("Claude did not accept the API key. You can change or remove it in menu 9.")
        except anthropic.PermissionDeniedError:
            self.messages.pop()
            raise AssistantError("This API key is not allowed to use Claude.")
        except anthropic.BadRequestError as e:
            self.messages.pop()
            if "credit" in str(e).lower():
                raise AssistantError("This API key has no credit left. Add credit in the Claude Console, or remove "
                                     "the key (menu 9) to use Claude Code instead.")
            raise AssistantError("Claude couldn't read this question.")
        except anthropic.RateLimitError:
            self.messages.pop()
            raise AssistantError("Claude is busy right now. Try again in a minute.")
        except anthropic.APIStatusError as e:
            self.messages.pop()
            raise AssistantError(f"Claude returned an error ({e.status_code}). Try again later.")
        except anthropic.APIConnectionError:
            self.messages.pop()
            raise AssistantError("Couldn't reach Claude. Check your internet connection.")
        except anthropic.AnthropicError:
            self.messages.pop()
            raise AssistantError("The Claude API couldn't be used. Check the key in menu 9.")
        if response.stop_reason == "refusal":
            self.messages.pop()
            raise AssistantError("Claude declined to answer this question.")
        self.messages.append({"role": "assistant", "content": response.content})
        return "".join(b.text for b in response.content if b.type == "text").strip()


SIGN_IN = ("Claude Code isn't signed in. Sign in by typing this in Terminal: claude auth login   "
           "Or add your own Claude API key in menu 9.")
_SIGNED_OUT = re.compile(r"authenticat|oauth|log(ged)? ?in\b|sign(ed)? ?in\b", re.IGNORECASE)


def _claude_code_error(detail: str) -> AssistantError:
    if _SIGNED_OUT.search(detail):
        return AssistantError(SIGN_IN)
    return AssistantError("Claude Code didn't answer" + (f": {detail[:200]}" if detail else "."))


class ClaudeCodeChat:
    """A conversation through the Claude Code command (`claude -p`), using its existing sign-in.

    Every tool, skill and MCP server is turned off, so it can only read the facts it is given.
    Each call is independent and nothing is saved to Claude Code's history: earlier questions
    and answers are sent again with every new question.
    """

    label = "Claude Code"

    def __init__(self, claude: str, runner=run):
        self.claude = claude
        self.runner = runner
        self.history: list[tuple[str, str]] = []
        self.workdir = APP_DIR / "assistant"  # an empty folder, away from your projects' settings

    def prompt(self, text: str) -> str:
        if not self.history:
            return text
        earlier = "\n\n".join(f"Me: {q}\n\nYou: {a}" for q, a in self.history)
        return f"Our conversation so far:\n\n{earlier}\n\nMy next message: {text}"

    def send(self, text: str) -> str:
        self.workdir.mkdir(parents=True, exist_ok=True)
        args = [self.claude, "-p", "--output-format", "json", "--no-session-persistence", "--tools", "",
                "--disable-slash-commands", "--strict-mcp-config", "--system-prompt", SYSTEM_PROMPT]
        r = self.runner(args, timeout=300, input=self.prompt(text), cwd=str(self.workdir))
        try:
            data = json.loads(r.out)
        except ValueError:
            detail = (r.err or r.out).strip().splitlines()
            raise _claude_code_error(detail[-1] if detail else "")
        if data.get("is_error"):
            raise _claude_code_error(str(data.get("result", "")))
        answer = str(data.get("result", "")).strip()
        self.history.append((text, answer))
        return answer


def find_claude_code() -> str | None:
    candidates = [shutil.which("claude"), f"{HOME}/.local/bin/claude", f"{HOME}/.claude/local/claude",
                  "/opt/homebrew/bin/claude", "/usr/local/bin/claude"]
    return next((c for c in candidates if c and os.access(c, os.X_OK)), None)


def has_api_credentials() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")
                or Path(HOME, ".config/anthropic").is_dir() or keychain.exists())


def api_library_installed() -> bool:
    return importlib.util.find_spec("anthropic") is not None


def install_command() -> str:
    return f"uv tool install --reinstall --editable {shlex.quote(str(Path(__file__).resolve().parents[2]))}"


def claude_code_signed_in(claude: str | None = None) -> bool | None:
    """Whether Claude Code has an account to answer with. None when it can't say."""
    claude = claude or find_claude_code()
    if not claude:
        return False
    try:
        status = json.loads(run([claude, "auth", "status"], timeout=20).out)
        return bool(status["loggedIn"])
    except (ValueError, KeyError, TypeError):  # an older Claude Code: the answer itself will tell
        return None


def engine() -> str:
    """Where answers come from right now, in a few words."""
    if has_api_credentials() and api_library_installed():
        return ApiChat.label
    return ClaudeCodeChat.label if find_claude_code() else "off"


def check_key() -> None:
    """Ask Claude whether the saved key works. Costs nothing. Raises AssistantError when it doesn't."""
    import anthropic

    try:
        anthropic.Anthropic(api_key=keychain.get()).models.retrieve(MODEL)
    except (anthropic.AuthenticationError, anthropic.PermissionDeniedError):
        raise AssistantError("Claude did not accept this key.")
    except anthropic.APIConnectionError:
        raise AssistantError("Couldn't reach Claude to check it. Check your internet connection.")
    except anthropic.AnthropicError:
        raise AssistantError("Claude couldn't check it right now.")


def open_chat() -> ApiChat | ClaudeCodeChat | None:
    if has_api_credentials():
        try:
            return ApiChat()
        except Exception:  # SDK missing or no usable credentials: try Claude Code instead
            pass
    claude = find_claude_code()
    return ClaudeCodeChat(claude) if claude else None


class Conversation:
    """One subject (file or program), its facts, and the questions asked about it."""

    def __init__(self, facts: dict, chat):
        self.facts = facts
        self.chat = chat
        self.turns: list[tuple[str, str]] = []

    def ask(self, question: str | None = None) -> str:
        question = question or FIRST_QUESTION[self.facts["subject"]]
        text = facts_message(self.facts, question) if not self.turns else question
        answer = self.chat.send(text)
        self.turns.append((question, answer))
        return answer

    def arabic(self) -> str:
        return self.chat.send(ARABIC_REQUEST)
