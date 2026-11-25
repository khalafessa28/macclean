"""Entry point: a numbered menu for everyday use, plus sub-commands for advanced use."""

from __future__ import annotations

import argparse
import re
import signal
import subprocess
import sys

from rich.text import Text

from macclean import __version__, actions, assistant, cleaner, monitor, report, store, system, ui, watch
from macclean.rules import GB
from macclean.scanner import Scanner
from macclean.ui import console, say
from macclean.util import human, human_memory, tilde

SUDO_PROMPT = "  Your Mac password (nothing appears while you type - that's normal): "
ARABIC_WORDS = ("ar", "arabic", "عربي", "ع")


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
             practice: bool = False, low_space: bool = False) -> int:
    if low_space:  # opened by the low-space alert: may run while nobody is watching
        no_admin = assume_yes = True
    ask = interactive() and not assume_yes
    ui.header("Step 1 of 2: a read-only scan. Nothing is deleted. Takes about a minute.")
    if low_space:
        ui.low_space(watch.free_bytes(), int(watch.settings()["below_gb"] * GB))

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
    if low_space and interactive():
        ui.wait_to_close()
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


# --- memory and CPU ------------------------------------------------------------------

def close_program(g: dict) -> None:
    """Close one program the user picked, asking first, gently before forcefully, and logging it."""
    console.print()
    if not g["action"]:
        if g["kind"] == "self":
            say(f"  {g['name']} is the window running this tool, so it isn't closed from here.", "yellow")
        elif g["kind"] == "simulator":
            say("  Simulators are closed from the Simulator app (Cmd+Q), or by typing this in Terminal:", "yellow")
            say("  xcrun simctl shutdown all", "yellow")
        else:
            say(f"  {g['name']} is part of macOS or runs for the system. Closing it can freeze your Mac,", "yellow")
            say("  so this tool doesn't offer it. The page in your browser explains what it does.", "yellow")
        return
    if not actions.still_running(g):
        say(f"  {g['name']} has already closed.")
        return

    count = f"{g['count']} processes, " if g["count"] > 1 else ""
    say(f"  {g['name']}: {count}{human_memory(g['mem'])} of memory, {g['cpu']:.0f}% CPU.", "bold")
    if g["action"] == "quit":
        say("  Closing works like pressing Cmd+Q: the app asks you to save your work first.")
    elif g["kind"] == "app":
        say("  This app can't be asked to quit, so it is stopped directly. Anything unsaved in it is lost.", "yellow")
    else:
        say("  It runs in the background. Stopping it ends whatever it is doing right now.")
    if g["app"]:
        say(f"  ! This belongs to {g['app']}, one of your protected apps.", "bold yellow")
        if not ui.ask_yes_no(f"Are you sure you want to close {g['name']}?", default=False):
            say("  OK, left it running.")
            return
    if not ui.ask_yes_no(f"Close {g['name']} now?", default=False):
        say("  OK, left it running.")
        return

    steps: list[str] = []
    result = "interrupted"  # what the log says if Control+C stops us half way
    try:
        result = _close(g, steps)
    finally:
        actions.log("close-program", name=g["name"], path=g["path"], pids=g["pids"], memory=g["mem"], steps=steps,
                    result=result)
    if result == "still running":
        say("  It is still running. You can close it from its own window or menu.", "yellow")
    elif result == "closed":
        say(f"  Closed. It was using about {human_memory(g['mem'])} of memory.", "green")


def _close(g: dict, steps: list[str]) -> str:
    """Each step is noted just before it happens. Returns closed, still running or kept open."""
    if g["action"] == "quit":
        steps.append("quit")
        outcome = actions.quit_app(g)
        steps[-1] = f"quit:{outcome}"
        if outcome == "cancelled":
            say("  The app stayed open (Cancel was chosen).")
            return "kept open"
        if outcome in ("not-allowed", "failed"):
            if outcome == "not-allowed":
                say("  macOS didn't let this tool ask the app to quit. To allow it: System Settings >", "yellow")
                say("  Privacy & Security > Automation, then turn on the app under Terminal.", "yellow")
            else:
                say("  Couldn't ask the app to quit.", "yellow")
            if not ui.ask_yes_no("Stop it directly instead? Anything unsaved in it will be lost.", default=False):
                say("  OK, left it running. You can quit it from its own menu.")
                return "kept open"
            steps.append("stop")
            actions.send(actions.still_running(g))
    else:
        steps.append("stop")
        actions.send(actions.still_running(g))

    with ui.waiting("Waiting for it to close..."):
        left = actions.wait_gone(g, 15)
    if not left:
        return "closed"
    if g["action"] == "quit":
        say("  It's still open. It may be asking you to save something - check its window.", "yellow")
    else:
        say("  It's still running.", "yellow")
    if not ui.ask_yes_no("Force it to close? Anything unsaved will be lost.", default=False):
        return "still running"
    steps.append("force")
    # Checked again: minutes may have passed at the question, and macOS reuses process numbers.
    actions.send(actions.still_running(g), signal.SIGKILL)
    with ui.waiting("Waiting for it to close..."):
        left = actions.wait_gone(g, 5)
    return "still running" if left else "closed"


def cmd_top(open_report: bool = True) -> int:
    first = True
    while True:
        ui.header("Memory and CPU check. Nothing is closed unless you choose it.")
        with ui.waiting("Measuring memory and CPU (a few seconds)..."):
            snap = monitor.snapshot()
        ui.memory_cpu(snap)
        ui.programs(snap["top"])
        path = report.write_processes_report(snap)
        if open_report and first:
            report.open_report(path)
            ui.report_opened(str(path))
        first = False
        if not interactive():
            return 0

        top = snap["top"]
        while True:
            console.print()
            say("  Type a number to close that program, or a and a number to ask about it (like a3).", "bold")
            choice = ui.ask("  r = refresh the list, just Enter = go back:").lower().replace(" ", "")
            if choice == "":
                return 0
            if choice == "r":
                break
            m = re.fullmatch(r"(a?)(\d+)", choice)
            if not m or not 1 <= int(m.group(2)) <= len(top):
                say("  That isn't in the list. Try again.", "yellow")
                continue
            g = top[int(m.group(2)) - 1]
            if m.group(1):
                explain(assistant.program_facts(g))
            else:
                close_program(g)
                say("  Type r to see the updated list.", "grey62")


# --- smart assistant -------------------------------------------------------------------

def _arabic_page(convo: assistant.Conversation) -> None:
    text = None
    try:
        with ui.waiting("Writing the Arabic version..."):
            if not convo.turns:
                convo.ask()
            text = convo.arabic()
    except assistant.AssistantError as e:
        say(f"  {e}", "yellow")
    path = report.write_answer_page(convo.facts, text, convo.chat.label)
    report.open_report(path)
    say("  Opened in your browser.", "green")


def explain(facts: dict) -> None:
    """Show the facts, then let the user ask Claude about them."""
    console.print()
    ui.facts(assistant.fact_lines(facts))
    chat = assistant.open_chat()
    console.print()
    if chat is None:
        say("  Smart answers are off: Claude Code isn't installed and no Claude API key is set.", "yellow")
        say("  The README explains how to turn them on.", "grey62")
        if interactive() and ui.ask_yes_no("Open what this tool knows about it (in Arabic) in your browser?"):
            report.open_report(report.write_answer_page(facts, None, None))
        return
    convo = assistant.Conversation(facts, chat)
    if not interactive():
        say("  To ask about it, run this in a Terminal window. Nothing was sent.", "grey62")
        return
    say(f"  Answers come from {chat.label}. Only the facts above are sent, never what's inside.", "grey62")
    question = ui.ask("  Type a question, or ? for a general explanation (just Enter = go back, nothing is sent):",
                      digits=False)
    if not question:
        return
    while True:
        if question.lower() in ARABIC_WORDS:
            _arabic_page(convo)
        else:
            try:
                with ui.waiting("Thinking..."):
                    answer = convo.ask(None if question in ("?", "؟") else question)
                ui.answer(answer)
            except assistant.AssistantError as e:
                say(f"  {e}", "yellow")
        console.print()
        say("  Ask another question, or type ar to read the answers in Arabic in your browser.", "bold")
        question = ui.ask("  Just Enter = finish:", digits=False)
        if not question:
            return


def cmd_ask(path: str | None = None) -> int:
    ui.header("Ask about a file or folder. The assistant sees its name, place, size and dates - never what's inside.")
    if not path:
        if not interactive():
            say("  Say which file or folder, like: macclean ask ~/Downloads", "yellow")
            return 1
        say("  Drag a file or folder into this window (or type where it is), then press Enter.")
        path = ui.ask("  >", digits=False)
        if not path:
            return 0
    with ui.waiting("Looking at it..."):
        facts = assistant.file_facts(path)
    if not facts["exists"]:
        say(f"  I can't find {facts['path']}. Check the name and try again.", "yellow")
        return 1
    explain(facts)
    return 0


# --- low-space alert -----------------------------------------------------------------

def _turn_on(below: float | None) -> int:
    below = watch.settings()["below_gb"] if below is None else below
    if not watch.valid_limit(below):
        say(f"  Please choose a number of GB between {watch.MIN_GB} and {watch.MAX_GB}.", "yellow")
        return 1
    with ui.waiting("Setting up the background check..."):
        ok, err = watch.enable(below)
    if not ok:
        say(f"  Couldn't turn it on: {err}", "yellow")
        return 1
    say("  Done. Your Mac checks free space every 30 minutes. When it's low you'll get a notification", "green")
    say("  and a scan opens in Terminal. macOS may show a note that a background item was added.", "green")
    return 0


def cmd_watch(action: str = "status", below: float | None = None) -> int:
    if action == "check":  # run by the background job
        print(f"{watch.check()} (free {watch.free_bytes()} bytes)")
        return 0
    code = 0
    if action == "on":
        code = _turn_on(below)
    elif action == "off":
        watch.disable()
        say("  Low-space alert is off.")
    elif action == "test":
        say("  Showing the alert now, as if free space were low...")
        if not watch.try_alert():
            say("  Neither the notification nor the scan could be opened.", "yellow")
            code = 1
    ui.watch_status(watch.settings(), watch.free_bytes(), watch.is_working(), watch.last_check())
    return code


def watch_menu() -> None:
    ui.header("Low-space alert")
    say("  When free disk space drops below a limit you choose, your Mac shows a notification")
    say("  and opens a scan in Terminal that shows what you can delete.")
    console.print()
    ui.watch_status(watch.settings(), watch.free_bytes(), watch.is_working(), watch.last_check())
    console.print()
    enabled = watch.settings()["enabled"]
    say(f"    1   {'Change the limit' if enabled else 'Turn it on'}", "bold")
    if enabled:
        say("    2   Turn it off", "bold")
        say("    3   Try it now (shows the alert and opens the scan)", "bold")
    console.print()
    choice = ui.ask("  Type a number, or just Enter to go back:")
    if choice == "1":
        default = watch.settings()["below_gb"]
        while True:
            text = ui.ask(f"  Alert me when free space is below how many GB? (just Enter = {default:g}):")
            try:
                below = float(text) if text else float(default)
            except ValueError:
                below = 0
            if watch.valid_limit(below):
                break
            say("  Please type a number of GB, like 20.", "yellow")
        _turn_on(below)
    elif choice == "2" and enabled:
        cmd_watch("off")
    elif choice == "3" and enabled:
        cmd_watch("test")


# --- menu ----------------------------------------------------------------------------

def menu_items() -> list[tuple[str, str, str]]:
    cfg = watch.settings()
    alert = f"on, below {cfg['below_gb']:g} GB" if cfg["enabled"] else "off"
    return [
        ("1", "Scan my Mac and clean up", "the scan only reads; nothing is deleted without your OK"),
        ("2", "Clean up using the last scan", "no new scan"),
        ("3", "Cleanup history", "what was deleted, and when"),
        ("4", "Put items back from the Trash", "undo a cleanup"),
        ("5", "Open the last report", "in Arabic, in your browser"),
        ("6", "Check memory and CPU", "see what slows your Mac down"),
        ("7", "Ask about a file or folder", "smart assistant"),
        ("8", "Low-space alert", alert),
        ("0", "Exit", ""),
    ]


def menu() -> int:
    while True:
        ui.header("What would you like to do?")
        for key, label, hint in menu_items():
            line = Text(f"    {key}   ", style="bold cyan") + Text(label, style="bold")
            if hint:
                line.append(f"   ({hint})", style="grey62")
            console.print(line)
        console.print()
        choice = ui.ask("  Type a number and press Enter:")
        actions_by_key = {"1": cmd_scan, "2": cmd_clean, "3": cmd_history, "4": cmd_restore, "5": cmd_last,
                          "6": cmd_top, "7": cmd_ask, "8": watch_menu}
        if choice in actions_by_key:
            actions_by_key[choice]()
            if choice != "6":  # it already waits for Enter before going back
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
    p_scan.add_argument("--low-space", action="store_true", help=argparse.SUPPRESS)
    p_clean = sub.add_parser("clean", help="pick what to delete from the last scan")
    p_clean.add_argument("--practice", "--dry-run", action="store_true",
                         help="go through every step, but delete nothing")
    p_history = sub.add_parser("history", help="what was deleted, when, and where it is now")
    p_history.add_argument("--find", metavar="TEXT", help="only items whose name or place contains TEXT")
    p_restore = sub.add_parser("restore", help="put an item back from the Trash")
    p_restore.add_argument("number", nargs="?", type=int, help="the item number shown in the history")
    p_restore.add_argument("--yes", action="store_true", help="don't ask before putting it back")
    sub.add_parser("last", help="open the last report")
    p_top = sub.add_parser("top", help="check memory and CPU, and close programs you choose")
    p_top.add_argument("--no-open", action="store_true", help="don't open the explanation in the browser")
    p_ask = sub.add_parser("ask", help="ask the smart assistant about a file or folder")
    p_ask.add_argument("path", nargs="*", help="the file or folder (you can drag it into Terminal)")
    p_watch = sub.add_parser("watch", help="get alerted when free disk space is low")
    p_watch.add_argument("action", nargs="?", default="status", choices=["on", "off", "status", "test", "check"])
    p_watch.add_argument("--below", type=float, metavar="GB", help="alert when free space is below this (default 20)")
    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            return cmd_scan(no_admin=args.no_admin, assume_yes=args.yes, open_report=not args.no_open,
                            practice=args.practice, low_space=args.low_space)
        if args.command == "clean":
            return cmd_clean(practice=args.practice)
        if args.command == "history":
            return cmd_history(find=args.find)
        if args.command == "restore":
            return cmd_restore(args.number, assume_yes=args.yes)
        if args.command == "last":
            return cmd_last()
        if args.command == "top":
            return cmd_top(open_report=not args.no_open)
        if args.command == "ask":
            return cmd_ask(" ".join(args.path) or None)
        if args.command == "watch":
            return cmd_watch(args.action, args.below)
        return menu()
    except KeyboardInterrupt:
        say("\n\n  Stopped. Anything already done is saved in the history (menu 3).", "yellow")
        return 130
    except Exception as e:  # shown as one plain sentence; the code and data go to the log
        ui.unexpected(str(store.log_error(e)))
        return 1
