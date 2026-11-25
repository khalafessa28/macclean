"""Entry point: a numbered menu for everyday use, plus sub-commands for advanced use."""

from __future__ import annotations

import argparse
import subprocess
import sys

from rich.text import Text

from macclean import __version__, cleaner, report, store, system, ui
from macclean.scanner import Scanner
from macclean.ui import console, say
from macclean.util import human, tilde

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


def browse(scan: dict, diff: dict | None, practice: bool, open_report: bool = True) -> int:
    """The list in the terminal. After a cleanup, the Arabic report of what was done opens."""
    from macclean.browser import CleanupApp  # Textual loads only when the list is shown

    app = CleanupApp(scan, diff, practice)
    cleanup_id = app.run()
    if app.return_code:
        ui.list_failed(str(store.LOGS_DIR / "error.log"))
        if open_report:
            path = report.write_report(scan, diff)
            report.open_report(path)
            ui.report_opened(str(path))
        return 1
    if not cleanup_id:
        say("\n  Nothing was deleted.", "bold")
        return 0
    cleanup = store.get_cleanup(cleanup_id)
    path = report.write_cleanup_report(scan, cleanup, diff)
    ui.cleanup_summary(cleanup)
    if open_report:
        report.open_report(path)
        ui.report_opened(str(path))
    return 0


def cmd_scan(no_admin: bool = False, assume_yes: bool = False, open_report: bool = True,
             practice: bool = False) -> int:
    ask = interactive() and not assume_yes
    ui.header("Step 1 of 2: a read-only scan. Nothing is deleted. Takes about a minute.")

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
    if ask:
        return browse(scan, diff, practice, open_report)
    if open_report:
        report.open_report(path)
        ui.report_opened(str(path))
    return 0


def cmd_clean(practice: bool = False) -> int:
    """Pick and delete items from the last scan, without scanning again."""
    scans = store.latest_scans(1)
    if not scans:
        say("  There is no scan yet. Choose 1 to scan your Mac first.", "yellow")
        return 1
    if not interactive():
        say("  This needs a Terminal window to pick items in.", "yellow")
        return 1
    scan = scans[0]
    prev = store.scan_before(scan)
    return browse(scan, store.compare(prev, scan) if prev else None, practice)


def cmd_last() -> int:
    path = report.latest_report()
    if path is None:
        scans = store.latest_scans(1)
        if not scans:
            say("  There is no scan yet. Choose 1 to scan your Mac first.", "yellow")
            return 1
        prev = store.scan_before(scans[0])
        path = report.write_report(scans[0], store.compare(prev, scans[0]) if prev else None)
    report.open_report(path)
    ui.report_opened(str(path))
    return 0


def cmd_history(find: str | None = None) -> int:
    ui.header("Cleanup history: what was deleted, when, and where it is now.")
    if find:
        ui.found_actions(find, store.find_actions(find))
    else:
        ui.history(store.recent_cleanups(10))
    return 0


def cmd_restore(action_id: int | None = None, assume_yes: bool = False) -> int:
    ui.header("Put items back from the Trash.")
    if action_id is None:
        restorable = [a for c in store.recent_cleanups(50) for a in c["actions"] if cleaner.can_restore(a)]
        if not restorable:
            say("  There is nothing in the Trash that this tool can put back.", "yellow")
            say("  (Items are gone for good once the Trash is emptied.)", "grey62")
            return 0
        ui.restorable_list(restorable)
        console.print()
        answer = ui.ask("  Type the number of the item to put back (or just Enter to go back):")
        if not answer:
            return 0
        if not answer.isdigit():
            say("  That isn't a number from the list.", "yellow")
            return 1
        action_id = int(answer)

    a = store.get_action(action_id)
    if not a:
        say(f"  There is no item number {action_id}. Choose 3 in the menu to see the history.", "yellow")
        return 1
    if not cleaner.can_restore(a):
        label = ui.STATE_TEXT[cleaner.action_state(a)][0]
        say(f"  {ui.action_title(a)} can't be put back by this tool. Where it is now: {label}.", "yellow")
        return 1

    say(f"  {ui.action_title(a)}  ({human(cleaner.action_size(a))})", "bold")
    say(f"  It goes back to: {tilde(a['path'])}", "grey62")
    if interactive() and not assume_yes and not ui.ask_yes_no("Put it back now?"):
        say("  OK, nothing was changed.")
        return 0
    results = cleaner.restore(action_id)
    console.print()
    for path, ok, message in results:
        line = Text("  ✓ " if ok else "  ✗ ", style="green" if ok else "red") + Text(tilde(path))
        if not ok:
            line.append(f"  {message}", style="yellow")
        console.print(line)
    put_back = sum(1 for _, ok, _ in results if ok)
    console.print()
    say(f"  Put back {put_back} of {len(results)}.", "bold green" if put_back == len(results) else "bold yellow")
    return 0 if put_back == len(results) else 1


MENU = [
    ("1", "Scan my Mac and clean up", "the scan only reads; nothing is deleted without your OK"),
    ("2", "Clean up using the last scan", "no new scan"),
    ("3", "Cleanup history", "what was deleted, and when"),
    ("4", "Put items back from the Trash", "undo a cleanup"),
    ("5", "Open the last report", "in Arabic, in your browser"),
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
        actions = {"1": cmd_scan, "2": cmd_clean, "3": cmd_history, "4": cmd_restore, "5": cmd_last}
        if choice in actions:
            actions[choice]()
            ui.pause()
        elif choice in ("0", "q", "exit"):
            say("  Bye!")
            return 0
        else:
            say("  That number isn't in the menu. Try again.", "yellow")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="macclean",
        description="Disk Space Checker: scans your Mac, explains what you can delete, and deletes what you "
                    "approve (to the Trash first). Run it with no options to get the menu.",
    )
    parser.add_argument("--version", action="version", version=f"macclean {__version__}")
    sub = parser.add_subparsers(dest="command")
    p_scan = sub.add_parser("scan", help="scan now (read-only), then pick what to delete")
    p_scan.add_argument("--no-admin", action="store_true", help="don't ask for the Mac password")
    p_scan.add_argument("--yes", action="store_true", help="ask no questions and don't show the list (automatic runs)")
    p_scan.add_argument("--no-open", action="store_true", help="don't open the report in the browser")
    p_scan.add_argument("--practice", "--dry-run", action="store_true",
                        help="go through every step, but delete nothing")
    p_clean = sub.add_parser("clean", help="pick what to delete from the last scan")
    p_clean.add_argument("--practice", "--dry-run", action="store_true",
                         help="go through every step, but delete nothing")
    p_history = sub.add_parser("history", help="what was deleted, when, and where it is now")
    p_history.add_argument("--find", metavar="TEXT", help="only items whose name or place contains TEXT")
    p_restore = sub.add_parser("restore", help="put an item back from the Trash")
    p_restore.add_argument("number", nargs="?", type=int, help="the item number shown in the history")
    p_restore.add_argument("--yes", action="store_true", help="don't ask before putting it back")
    sub.add_parser("last", help="open the last report")
    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            return cmd_scan(no_admin=args.no_admin, assume_yes=args.yes, open_report=not args.no_open,
                            practice=args.practice)
        if args.command == "clean":
            return cmd_clean(practice=args.practice)
        if args.command == "history":
            return cmd_history(find=args.find)
        if args.command == "restore":
            return cmd_restore(args.number, assume_yes=args.yes)
        if args.command == "last":
            return cmd_last()
        return menu()
    except KeyboardInterrupt:
        say("\n\n  Stopped. Anything already done is saved in the history (menu 3).", "yellow")
        return 130
