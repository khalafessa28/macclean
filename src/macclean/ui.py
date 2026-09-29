"""What the user sees in the terminal: short, plain English.

macOS Terminal cannot display Arabic reliably (letters get dropped or reordered), so the
terminal only shows a menu, progress and a short summary. The full explanation, in Arabic,
is the HTML report (report.py).
"""

from __future__ import annotations

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.text import Text

from macclean.rules import MB, REVIEW, SAFE
from macclean.util import human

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

def ask(prompt: str) -> str:
    console.print(Text(prompt, style="bold"), end=" ")
    try:
        return input().strip().translate(DIGITS)
    except EOFError:
        return ""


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
