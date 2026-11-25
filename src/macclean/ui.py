"""What the user sees in the terminal: short, plain English.

macOS Terminal cannot display Arabic reliably (letters get dropped or reordered), so the
terminal shows the menu, progress, the list of items (browser.py), the cleanup history and
short summaries. The full explanation, in Arabic, is the HTML report (report.py).
"""

from __future__ import annotations

from datetime import datetime

from rich.console import Console
from rich.padding import Padding
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text

from macclean import cleaner
from macclean.rules import KEEP, MB, PROC_LEVELS, REVIEW, SAFE
from macclean.util import human, human_memory, tilde

console = Console(highlight=False)

# Digits typed on an Arabic keyboard layout are accepted too.
DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")

STEP_LABELS = {
    "disk": "Reading disk info and permissions",
    "home": "Measuring your home folder (the longest step)",
    "system": "Measuring apps and system folders",
    "large": "Looking for very large files",
    "dev": "Checking developer tools and Homebrew",
    "analyze": "Sorting the results",
}


def say(text: str = "", style: str = "") -> None:
    """Print one line. When it is too long for the window, the rest stays under its own start."""
    start = len(text) - len(text.lstrip(" "))
    line = Text(text[start:], style=style)
    console.print(Padding.indent(line, start) if start and "\n" not in text else Text(text, style=style))


def header(subtitle: str = "") -> None:
    console.print()
    say("  Disk Space Checker", "bold cyan")
    if subtitle:
        say(f"  {subtitle}", "grey62")
    console.print()


# --- questions ---------------------------------------------------------------

def ask(prompt: str, digits: bool = True) -> str:
    """Read one line. Arabic digits become 0-9 unless digits=False (paths and free text)."""
    console.print(Text(prompt, style="bold"), end=" ")
    try:
        answer = input().strip()
    except EOFError:
        return ""
    return answer.translate(DIGITS) if digits else answer


def ask_yes_no(question: str, default: bool = True) -> bool:
    say(question, "bold")
    hint = "Type 1 for yes or 2 for no, then press Enter"
    hint += " (just Enter = yes):" if default else " (just Enter = no):"
    while True:
        answer = ask(f"  {hint}").lower()
        if answer == "":
            return default
        if answer in ("1", "y", "yes", "ن", "نعم"):
            return True
        if answer in ("2", "n", "no", "ل", "لا"):
            return False
        say("  Please type 1 or 2.", "yellow")


def pause(prompt: str = "Press Enter to go back to the menu...") -> None:
    console.print()
    ask(prompt)


# --- progress while scanning ---------------------------------------------------

class ProgressReporter:
    """Shows each scan step with a spinner that turns into a check mark."""

    def __init__(self) -> None:
        self.progress = Progress(
            TextColumn("  "),
            SpinnerColumn(finished_text="[green]✓[/]"),
            TextColumn("{task.description}"),
            TimeElapsedColumn(),
            console=console,
        )
        self.tasks: dict[str, int] = {}

    def __enter__(self):
        self.progress.start()
        return self

    def __exit__(self, *exc) -> None:
        self.progress.stop()

    def step(self, key: str) -> None:
        self.tasks[key] = self.progress.add_task(STEP_LABELS.get(key, key), total=1)

    def done(self, key: str) -> None:
        self.progress.update(self.tasks[key], completed=1)


# --- messages ------------------------------------------------------------------

def fda_help(app: str) -> None:
    say(f"! Full Disk Access is turned off for {app}.", "bold yellow")
    say("  Without it, some folders (Photos, Mail, iPhone backups) can't be measured,")
    say("  so the results will be incomplete.")
    console.print()
    say("  To turn it on:", "bold")
    say("    1. Open System Settings")
    say("    2. Go to Privacy & Security, then Full Disk Access")
    say(f"    3. Turn on the switch next to {app}")
    say(f"    4. Quit {app}, open it again, and run the scan again")
    console.print()


def summary(scan: dict, diff: dict | None) -> None:
    disk = scan["disk"]
    pct = disk["used"] / disk["total"] if disk["total"] else 0
    console.print()
    say("  Scan finished. Nothing was deleted.", "bold green")
    console.print()
    say(f"  Disk:  {human(disk['used'])} used of {human(disk['total'])} ({pct:.0%} full)   ·   "
        f"{human(disk['free'])} free")
    if diff:
        delta = diff["free_delta"]
        when = "today" if diff["days"] == 0 else f"{diff['days']} days ago"
        if abs(delta) < 200 * MB:
            change = "about the same free space"
        elif delta > 0:
            change = f"{human(delta)} more free space"
        else:
            change = f"{human(-delta)} less free space"
        say(f"  Since the last scan ({when}): {change}", "cyan")
    console.print()
    say(f"  🟢 Safe to delete:      {human(scan['totals'][SAFE]):>9}", "green")
    say(f"  🟡 Needs your decision: {human(scan['totals'][REVIEW]):>9}", "yellow")
    if not scan["access"]["full_disk"]:
        console.print()
        say("  ! Results are incomplete: Full Disk Access is off (the report explains how to fix it).", "yellow")


def report_opened(path: str) -> None:
    console.print()
    say("  The full report (in Arabic) is open in your browser.", "bold")
    say(f"  Saved at: {path}", "grey62")


def unexpected(log_path: str) -> None:
    console.print()
    say("  Sorry, something went wrong and the tool had to stop.", "bold yellow")
    say(f"  Technical details were saved at: {log_path}", "grey62")


def list_failed(log_path: str) -> None:
    console.print()
    say("  Sorry, something went wrong and the list had to close.", "bold yellow")
    say("  If a cleanup had already started, what it did is in the history (menu 3).")
    say(f"  Technical details were saved at: {log_path}", "grey62")


# --- cleanups and history -------------------------------------------------------

STATE_TEXT = {
    "in-trash": ("In the Trash - can be put back", "green"),
    "partly-in-trash": ("Partly in the Trash - the rest can be put back", "green"),
    "trash-unknown": ("Moved to the Trash (put it back from the Trash yourself)", "green"),
    "gone": ("Trash emptied - gone for good", "grey62"),
    "restored": ("Put back", "cyan"),
    "deleted": ("Deleted forever", "grey62"),
    "command": ("Cleaned with a command", "grey62"),
    "practice": ("Practice run - nothing deleted", "cyan"),
    "failed": ("Not deleted", "red"),
    "skipped": ("Skipped", "yellow"),
}

REASON_TEXT = {
    "gone": "it was already gone",
    "no-password": "the Mac password was not given",
}


def when(iso: str) -> str:
    d = datetime.fromisoformat(iso)
    return f"{d:%a %d %b %Y}, {d.hour % 12 or 12}:{d.minute:02d} {'AM' if d.hour < 12 else 'PM'}"


def state_text(a: dict) -> Text:
    label, style = STATE_TEXT[cleaner.action_state(a)]
    text = Text(label, style=style)
    detail = REASON_TEXT.get(a["reason"]) or a["error"]
    if a["status"] == "partial":
        failed = sum(1 for m in a["moves"] if m["status"] == "failed")
        detail = f"{failed} part(s) could not be deleted" + (f": {a['error']}" if a["error"] else "")
    if detail and a["status"] in ("failed", "skipped", "partial"):
        text.append(f" ({detail.splitlines()[0]})", style="grey62")
    return text


def action_title(a: dict) -> str:
    return a["title_en"] or tilde(a["path"])


def actions_table(actions: list[dict], with_date: bool = False) -> Table:
    table = Table(box=None, show_header=False, padding=(0, 1), pad_edge=False)
    table.add_column(style="bold cyan", justify="right", no_wrap=True)
    if with_date:
        table.add_column(style="grey62", no_wrap=True)
    table.add_column(justify="right", no_wrap=True)
    table.add_column(ratio=1)
    table.add_column(ratio=1)
    for a in actions:
        row = [f"{a['id']}"]
        if with_date:
            row.append(when(a["started"]))
        size = cleaner.action_size(a) or a["size"]
        row += [human(size) if size else "", action_title(a), state_text(a)]
        table.add_row(*row)
    return table


def cleanup_heading(c: dict) -> Text:
    line = Text(f"  Cleanup #{c['id']}   ", style="bold") + Text(when(c["started"]), style="grey62")
    if c["practice"]:
        line.append("   (practice run)", style="cyan")
    if not c["finished"]:
        line.append("   (stopped before the end)", style="yellow")
    elif c["free_before"] is not None and c["free_after"] is not None:
        line.append(f"   Free space: {human(c['free_before'])} -> {human(c['free_after'])}", style="grey62")
    return line


def history(cleanups: list[dict]) -> None:
    if not cleanups:
        say("  No cleanups yet.", "yellow")
        return
    for c in cleanups:
        console.print(cleanup_heading(c))
        if c["actions"]:
            console.print(Padding(actions_table(c["actions"]), (0, 0, 0, 4)))
        else:
            say("     Nothing was approved.", "grey62")
        console.print()
    say("  The number on the left is what you type to put an item back (menu 4).", "grey62")


def found_actions(text: str, actions: list[dict]) -> None:
    if not actions:
        say(f'  Nothing whose name or place contains "{text}" was ever deleted by this tool.', "green")
        return
    say(f'  Items whose name or place contains "{text}":', "bold")
    console.print(Padding(actions_table(actions, with_date=True), (0, 0, 0, 4)))


def summary_lines(cleanup: dict) -> list[Text]:
    """The end-of-cleanup summary, shared by the list screen and the plain terminal."""
    t = cleaner.summarize(cleanup)
    lines: list[Text] = []
    if cleanup["practice"]:
        lines.append(Text("Practice run finished. Nothing was deleted.", style="bold cyan"))
        lines.append(Text(f"  Would have deleted:   {t['practice']} item(s) · {human(t['practice_size'])}"))
    else:
        lines.append(Text("Done.", style="bold green"))
    if t["trashed"]:
        lines.append(Text(f"  Moved to the Trash:   {t['trashed']} item(s) · {human(t['trashed_size'])}") +
                     Text("   (you can put them back)", style="grey62"))
    if t["permanent"]:
        lines.append(Text(f"  Deleted forever:      {t['permanent']} item(s) · {human(t['permanent_size'])}"))
    if t["commands"]:
        lines.append(Text(f"  Cleaned by command:   {t['commands']} item(s)"))
    if t["failed"]:
        lines.append(Text(f"  Not fully deleted:    {t['failed']} item(s) (see the messages above)", style="red"))
    if t["skipped"]:
        lines.append(Text(f"  Skipped:              {t['skipped']} item(s)", style="yellow"))
    before, after = cleanup.get("free_before"), cleanup.get("free_after")
    if before is not None and after is not None and not cleanup["practice"]:
        lines.append(Text(f"  Free space:           {human(before)} -> {human(after)}"))
    if t["trashed"] and not t["emptied_trash"]:
        lines.append(Text(f"  {human(t['trashed_size'])} is in the Trash now. That space comes back when the Trash "
                          "is emptied.", style="yellow"))
    lines.append(Text(f"  Saved as cleanup #{cleanup['id']}. History: menu 3. Put something back: menu 4.",
                      style="grey62"))
    return lines


def cleanup_summary(cleanup: dict) -> None:
    console.print()
    for line in summary_lines(cleanup):
        console.print(Text("  ") + line)


def restorable_list(actions: list[dict]) -> None:
    say("  Items you can put back from the Trash:", "bold")
    console.print(Padding(actions_table(actions, with_date=True), (0, 0, 0, 4)))


def waiting(text: str):
    """Spinner shown while something slow runs: `with waiting("..."):`."""
    return console.status(Text(f"  {text}"))


def answer(text: str) -> None:
    console.print()
    console.print(Padding(Text(text), (0, 2)))


def facts(lines: list[tuple[str, str]]) -> None:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="grey62", no_wrap=True)
    table.add_column()
    for label, value in lines:
        table.add_row(f"{label}:", Text(value))
    console.print(Padding.indent(table, 2))


def assistant_status(engine: str, key_saved: bool, signed_in: bool | None = None) -> None:
    if engine == "off":
        say("  Smart answers are off. Add a Claude API key, or install Claude Code and sign in.", "yellow")
        return
    if engine == "Claude Code" and signed_in is False:
        say("  Smart answers don't work yet: Claude Code is installed, but not signed in.", "yellow")
        say("  Sign in by typing this in Terminal: claude auth login")
        say("  Or add your own Claude API key (menu 9, or: macclean key set).")
        say(f"  API key in the Keychain: {'yes' if key_saved else 'no'}", "grey62")
        return
    say(f"  Answers come from: {engine}", "green")
    if engine == "Claude API":
        say("  Each answer is charged to your API key, usually a few cents or less.", "grey62")
    else:
        say("  It uses your Claude subscription, so an API key isn't required.", "grey62")
    say(f"  API key in the Keychain: {'yes' if key_saved else 'no'}", "grey62")


# --- memory and CPU ----------------------------------------------------------------

STATUS_STYLE = {"ok": "green", "warn": "yellow", "bad": "bold red"}
MEMORY_WORDS = {"ok": "memory is fine", "warn": "memory is under pressure, so your Mac may feel slow",
                "bad": "memory is under heavy pressure, so your Mac is likely slow"}
CPU_WORDS = {"ok": "the processor is relaxed", "warn": "the processor is busy", "bad": "the processor is very busy"}
PROC_LEVEL_WORDS = {SAFE: "can close", REVIEW: "close with care", KEEP: "don't close"}


def memory_cpu(snap: dict) -> None:
    m, c = snap["memory"], snap["cpu"]
    if m["total"]:
        line = Text(f"  Memory:  {human_memory(m['used'])} used of {human_memory(m['total'])}   ·   ")
        line.append(MEMORY_WORDS[m["status"]], style=STATUS_STYLE[m["status"]])
        console.print(line)
        if m["swap_used"] >= 1024**3:
            say(f"           Also using {human_memory(m['swap_used'])} of disk as extra memory (slower).", "yellow")
    if c["busy"] is not None:
        line = Text(f"  CPU:     {c['busy']:.0f}% busy   ·   ")
        line.append(CPU_WORDS[c["status"]], style=STATUS_STYLE[c["status"]])
        console.print(line)
    cores = f"{c['model']}, {c['cores']} cores" if c["model"] else f"{c['cores']} cores"
    say(f"           {cores}", "grey62")
    days = snap["uptime_days"]
    if days is not None:
        when = "today" if days == 0 else "1 day ago" if days == 1 else f"{days} days ago"
        tip = " - restarting every couple of weeks frees memory" if days >= 14 else ""
        say(f"  Last restart: {when}{tip}", "grey62")
    console.print()


def programs(top: list[dict]) -> None:
    say("  Programs using the most memory and CPU right now:", "bold")
    table = Table(box=None, padding=(0, 1), show_edge=False, header_style="grey62", pad_edge=False)
    table.add_column("", justify="right", style="bold cyan", min_width=5)
    table.add_column("Program", max_width=36, no_wrap=True, overflow="ellipsis")
    table.add_column("Memory", justify="right")
    table.add_column("CPU", justify="right")
    table.add_column("")
    for g in top:
        name = g["name"] + (f" ({g['count']})" if g["count"] > 1 else "")
        level = f"{PROC_LEVELS[g['level']]['icon']} {PROC_LEVEL_WORDS[g['level']]}"
        if g["kind"] == "simulator":
            level = f"{PROC_LEVELS[g['level']]['icon']} close it in the Simulator app"
        elif g["app"] and g["level"] != KEEP:
            level += f", protected ({g['app']})"
        # Text() so names like "[x]" are shown as typed, not read as color codes
        table.add_row(str(g["number"]), Text(name), human_memory(g["mem"]), f"{g['cpu']:.0f}%", Text(level))
    console.print(table)
    say("  (n) = number of processes. 100% CPU = one core fully busy.", "grey62")


# --- low-space alert -----------------------------------------------------------------

def low_space(free: int, below: int) -> None:
    say(f"! Free disk space is low: {human(free)} left (your alert is set below {human(below)}).", "bold yellow")
    say("  Scanning now to show what you can free up.")
    console.print()


def watch_status(cfg: dict, free: int, working: bool, checked: datetime | None, starting: bool = False) -> None:
    if cfg["enabled"] and working:
        say(f"  Low-space alert: ON. You'll be alerted when free space drops below {cfg['below_gb']:g} GB.", "green")
    elif starting:
        say("  Low-space alert: turned on. Your Mac is busy, so its first check hasn't finished yet. "
            "Look again in a few minutes: macclean watch status", "yellow")
    elif cfg["enabled"]:
        say("  Low-space alert: turned on, but its background check isn't running. Turn it on again to fix.",
            "yellow")
    else:
        say("  Low-space alert: OFF.")
    if cfg["enabled"] and checked:
        say(f"  Last check: {when(checked.isoformat())}", "grey62")
    say(f"  Free space right now: {human(free)}", "grey62")


def wait_to_close() -> None:
    console.print()
    say("  To pick what to delete, type macclean and choose 2.")
    ask("Press Enter to close this window...")
