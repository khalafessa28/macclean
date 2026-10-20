"""Entry point: a numbered menu for everyday use, plus sub-commands for advanced use."""

from __future__ import annotations

import argparse
import re
import signal
import subprocess
import sys

from rich.text import Text

from macclean import __version__, actions, assistant, monitor, report, store, system, ui, watch
from macclean.rules import GB
from macclean.scanner import Scanner
from macclean.ui import console, say
from macclean.util import human_memory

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


def cmd_scan(no_admin: bool = False, assume_yes: bool = False, open_report: bool = True,
             low_space: bool = False) -> int:
    if low_space:  # opened by the low-space alert: may run while nobody is watching
        no_admin = assume_yes = True
    ask = interactive() and not assume_yes
    ui.header("Read-only scan. Nothing will be deleted. Takes about a minute.")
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
    if open_report:
        report.open_report(path)
        ui.report_opened(str(path))
    if low_space and interactive():
        ui.wait_to_close()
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


# --- memory and CPU ------------------------------------------------------------------

def close_program(g: dict) -> None:
    """Close one program the user picked, asking first, gently before forcefully, and logging it."""
    console.print()
    if not g["action"]:
        if g["kind"] == "self":
            say(f"  {g['name']} is the window running this tool, so it isn't closed from here.", "yellow")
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
    else:
        say("  It runs in the background. Stopping it ends whatever it is doing right now.")
    if g["app"]:
        say(f"  ! This is {g['app']}, one of your protected apps.", "bold yellow")
        if not ui.ask_yes_no(f"Are you sure you want to close {g['name']}?", default=False):
            say("  OK, left it running.")
            return
    if not ui.ask_yes_no(f"Close {g['name']} now?", default=False):
        say("  OK, left it running.")
        return

    steps = []
    if g["action"] == "quit":
        outcome = actions.quit_app(g)
        steps.append(f"quit:{outcome}")
        if outcome == "cancelled":
            actions.log("close-program", name=g["name"], path=g["path"], pids=g["pids"], steps=steps,
                        result="kept open")
            say("  The app stayed open (Cancel was chosen).")
            return
        if outcome in ("not-allowed", "failed"):
            if outcome == "not-allowed":
                say("  macOS didn't let this tool ask the app to quit. To allow it: System Settings >", "yellow")
                say("  Privacy & Security > Automation, then turn on the app under Terminal.", "yellow")
            else:
                say("  Couldn't ask the app to quit.", "yellow")
            if not ui.ask_yes_no("Stop it directly instead? Anything unsaved in it will be lost.", default=False):
                actions.log("close-program", name=g["name"], path=g["path"], pids=g["pids"], steps=steps,
                            result="kept open")
                say("  OK, left it running. You can quit it from its own menu.")
                return
            actions.send(actions.still_running(g))
            steps.append("stop")
    else:
        actions.send(actions.still_running(g))
        steps.append("stop")

    with ui.waiting("Waiting for it to close..."):
        left = actions.wait_gone(g, 15)
    if left:
        if g["action"] == "quit":
            say("  It's still open. It may be asking you to save something - check its window.", "yellow")
        else:
            say("  It's still running.", "yellow")
        if ui.ask_yes_no("Force it to close? Anything unsaved will be lost.", default=False):
            actions.send(left, signal.SIGKILL)
            steps.append("force")
            with ui.waiting("Waiting for it to close..."):
                left = actions.wait_gone(g, 5)
    result = "still running" if left else "closed"
    actions.log("close-program", name=g["name"], path=g["path"], pids=g["pids"], memory=g["mem"], steps=steps,
                result=result)
    if left:
        say("  It is still running. You can close it from its own window or menu.", "yellow")
    else:
        say(f"  Closed. It was using about {human_memory(g['mem'])} of memory.", "green")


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
    say(f"  Answers come from {chat.label}. It only sees the facts above, never what's inside.", "grey62")
    question = ui.ask("  Type your question, or just press Enter for a general explanation:", digits=False) \
        if interactive() else ""
    while True:
        if question.lower() in ARABIC_WORDS:
            _arabic_page(convo)
        else:
            try:
                with ui.waiting("Thinking..."):
                    answer = convo.ask(question or None)
                ui.answer(answer)
            except assistant.AssistantError as e:
                say(f"  {e}", "yellow")
        if not interactive():
            return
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
    with ui.waiting("Setting up the background check..."):
        ok, err = watch.enable(below or watch.settings()["below_gb"])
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
        watch.alert(watch.free_bytes(), watch.settings()["terminal"])
    ui.watch_status(watch.settings(), watch.free_bytes(), watch.is_loaded())
    return code


def watch_menu() -> None:
    ui.header("Low-space alert")
    say("  When free disk space drops below a limit you choose, your Mac shows a notification")
    say("  and opens a scan in Terminal that shows what you can delete.")
    console.print()
    ui.watch_status(watch.settings(), watch.free_bytes(), watch.is_loaded())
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
            if 1 <= below <= 2000:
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
        ("1", "Scan my Mac now", "read-only, deletes nothing"),
        ("2", "Open the last report", ""),
        ("3", "Check memory and CPU", "see what slows your Mac down"),
        ("4", "Ask about a file or folder", "smart assistant"),
        ("5", "Low-space alert", alert),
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
        if choice == "1":
            cmd_scan()
            ui.pause()
        elif choice == "2":
            cmd_last()
            ui.pause()
        elif choice == "3":
            cmd_top()
        elif choice == "4":
            cmd_ask()
            ui.pause()
        elif choice == "5":
            watch_menu()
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
    p_scan.add_argument("--low-space", action="store_true", help=argparse.SUPPRESS)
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
                            low_space=args.low_space)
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
        say("\n\n  Stopped. Nothing was deleted.", "yellow")
        return 130
