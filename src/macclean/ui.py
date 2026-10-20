"""What the user sees in the terminal: short, plain English.

macOS Terminal cannot display Arabic reliably (letters get dropped or reordered), so the
terminal only shows a menu, progress and a short summary. The full explanation, in Arabic,
is the HTML report (report.py).
"""

from __future__ import annotations

from rich.console import Console
from rich.padding import Padding
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text

from macclean.rules import KEEP, MB, PROC_LEVELS, REVIEW, SAFE
from macclean.util import human, human_memory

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
    console.print(Text(text, style=style))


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


def pause() -> None:
    console.print()
    ask("Press Enter to go back to the menu...")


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
    say("  Done. Nothing was deleted.", "bold green")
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


def waiting(text: str):
    """Spinner shown while something slow runs: `with waiting("..."):`."""
    return console.status(Text(f"  {text}"))


def answer(text: str) -> None:
    console.print()
    console.print(Padding(Text(text), (0, 2)))


def facts(lines: list[tuple[str, str]]) -> None:
    width = max((len(label) for label, _ in lines), default=0) + 1
    for label, value in lines:
        console.print(Text(f"  {label + ':':<{width}}  ", style="grey62") + Text(value))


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
        if g["app"] and g["level"] != KEEP:
            level += ", protected"
        # Text() so names like "[x]" are shown as typed, not read as color codes
        table.add_row(str(g["number"]), Text(name), human_memory(g["mem"]), f"{g['cpu']:.0f}%", Text(level))
    console.print(table)
    say("  (n) = number of processes. 100% CPU = one core fully busy.", "grey62")


# --- low-space alert -----------------------------------------------------------------

def low_space(free: int, below: int) -> None:
    say(f"! Free disk space is low: {human(free)} left (your alert is set below {human(below)}).", "bold yellow")
    say("  Scanning now to show what you can free up.")
    console.print()


def watch_status(cfg: dict, free: int, loaded: bool) -> None:
    if cfg["enabled"] and loaded:
        say(f"  Low-space alert: ON. You'll be alerted when free space drops below {cfg['below_gb']:g} GB.", "green")
    elif cfg["enabled"]:
        say("  Low-space alert: turned on, but its background check isn't running. Turn it on again to fix.",
            "yellow")
    else:
        say("  Low-space alert: OFF.")
    say(f"  Free space right now: {human(free)}", "grey62")


def wait_to_close() -> None:
    console.print()
    ask("Press Enter to close this window...")
