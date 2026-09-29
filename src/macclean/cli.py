"""Entry point: a numbered menu for everyday use, plus sub-commands for advanced use."""

from __future__ import annotations

import argparse
import subprocess
import sys

from rich.text import Text

from macclean import __version__, report, store, system, ui
from macclean.scanner import Scanner
from macclean.ui import console, say

SUDO_PROMPT = "  Your Mac password (nothing appears while you type - that's normal): "


def interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def check_full_disk_access(ask: bool) -> bool:
    """Returns False if the user chose to stop and turn the permission on first."""
    if system.has_full_disk_access():
        return True
    ui.fda_help(system.terminal_app_name())
    if not ask:
        return True
    if ui.ask_yes_no("Open that settings page for you now?"):
        subprocess.run(["open", system.FDA_SETTINGS_URL], check=False)
        say("\n  Opened. After turning the switch on, quit Terminal, open it again, and scan again.", "cyan")
        return False
    say("  OK, continuing with a partial scan.\n", "grey62")
    return True


def get_admin(ask: bool) -> bool:
    if system.admin_ready():
        return True
    if not ask:
        return False
    question = ("Some system folders and other users' folders can only be measured with your\n"
                "Mac password. Enter it now? The scan stays read-only and deletes nothing.")
    if not ui.ask_yes_no(question):
        say("  OK, scanning without it.\n", "grey62")
        return False
    ok = subprocess.run(["sudo", "-v", "-p", SUDO_PROMPT], check=False).returncode == 0
    if not ok:
        say("  The password didn't work. Continuing without it.\n", "yellow")
    return ok


def cmd_scan(no_admin: bool = False, assume_yes: bool = False, open_report: bool = True) -> int:
    ask = interactive() and not assume_yes
    ui.header("Read-only scan. Nothing will be deleted. Takes about a minute.")

    if not check_full_disk_access(ask):
        return 0
    use_admin = False if no_admin else get_admin(ask)

    previous = store.latest_scans(1)
    with ui.ProgressReporter() as reporter:
        scan = Scanner(use_admin=use_admin, reporter=reporter).run()
    store.save_scan(scan)
    diff = store.compare(previous[0], scan) if previous else None
    path = report.write_report(scan, diff)

    ui.summary(scan, diff)
    if open_report:
        report.open_report(path)
        ui.report_opened(str(path))
    return 0


def cmd_last() -> int:
    scans = store.latest_scans(2)
    if not scans:
        say("  There is no scan yet. Choose 1 to scan your Mac first.", "yellow")
        return 1
    diff = store.compare(scans[1], scans[0]) if len(scans) > 1 else None
    path = report.write_report(scans[0], diff)
    report.open_report(path)
    ui.report_opened(str(path))
    return 0


MENU = [
    ("1", "Scan my Mac now", "read-only, deletes nothing"),
    ("2", "Open the last report", ""),
    ("0", "Exit", ""),
]


def menu() -> int:
    while True:
        ui.header("What would you like to do?")
        for key, label, hint in MENU:
            line = Text(f"    {key}   ", style="bold cyan") + Text(label, style="bold")
            if hint:
                line.append(f"   ({hint})", style="grey62")
            console.print(line)
        console.print()
        choice = ui.ask("  Type a number and press Enter:")
        if choice == "1":
            cmd_scan()
            ui.pause()
        elif choice == "2":
            cmd_last()
            ui.pause()
        elif choice in ("0", "q", "exit"):
            say("  Bye!")
            return 0
        else:
            say("  That number isn't in the menu. Try again.", "yellow")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="macclean",
        description="Disk Space Checker: scans your Mac and explains what you can delete. "
                    "Run it with no options to get the menu.",
    )
    parser.add_argument("--version", action="version", version=f"macclean {__version__}")
    sub = parser.add_subparsers(dest="command")
    p_scan = sub.add_parser("scan", help="scan now (read-only) and open the report")
    p_scan.add_argument("--no-admin", action="store_true", help="don't ask for the Mac password")
    p_scan.add_argument("--yes", action="store_true", help="ask no questions (for automatic runs)")
    p_scan.add_argument("--no-open", action="store_true", help="don't open the report in the browser")
    sub.add_parser("last", help="open the last report")
    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            return cmd_scan(no_admin=args.no_admin, assume_yes=args.yes, open_report=not args.no_open)
        if args.command == "last":
            return cmd_last()
        return menu()
    except KeyboardInterrupt:
        say("\n\n  Stopped. Nothing was deleted.", "yellow")
        return 130
