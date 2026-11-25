"""The list in the terminal: look through what the scan found, pick items, and delete them.

Plain English only, because macOS Terminal cannot display Arabic reliably. Every item still has
its full Arabic explanation in the HTML report, which opens when the cleanup is finished.

Flow: pick items in the list -> confirm each item on its own -> enter the Mac password once if an
approved item needs it -> the cleanup runs and shows what happened -> optionally empty the Trash.
"""

from __future__ import annotations

import asyncio
import subprocess
from datetime import datetime

from rich.console import Group
from rich.table import Table
from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen, Screen
from textual.widgets import Button, DataTable, Footer, Input, RichLog, Static

from macclean import cleaner, report, store, system, ui
from macclean.rules import CATEGORIES_EN, KEEP, LEVELS, REVIEW, SAFE
from macclean.util import human, tilde

LEVEL_STYLE = {SAFE: "green", REVIEW: "yellow", KEEP: "red"}
LEVEL_ORDER = {SAFE: 0, REVIEW: 1, KEEP: 2}
SORTS = ["Size", "Level", "Category", "Name"]
FILTERS = [("Safe + Review", (SAFE, REVIEW)), ("Safe only", (SAFE,)), ("Review only", (REVIEW,)),
           ("Everything", (SAFE, REVIEW, KEEP))]
PASSWORD_PROMPT = "  Your Mac password (nothing appears while you type - that's normal): "


def title(f: dict) -> str:
    return f.get("title_en") or tilde(f["path"])


def details(f: dict, deleted_before: bool = False) -> Group:
    """Everything about one item, in plain English."""
    head = Text(title(f), style="bold")
    head.append(f"   {human(f['size'])}" if f.get("size") is not None else "", style="bold")
    head.append(f" · {LEVELS[f['level']]['en']}", style=LEVEL_STYLE[f["level"]])
    for note in notes(f, deleted_before):
        head.append(f" · {note}", style="grey62")
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold grey62", no_wrap=True)
    grid.add_column()
    if f.get("why_en"):
        grid.add_row("Why it's here", f["why_en"])
        grid.add_row("If you delete" if f["level"] != KEEP else "Why keep it", f["effect_en"])
    else:  # scans made before English texts existed
        grid.add_row("About it", "Press R to read about it in the Arabic report.")
    grid.add_row("Where", tilde(f["path"]))
    items = sorted(f.get("items") or [], key=lambda i: -(i.get("size") or 0))
    if items:
        shown = ", ".join(tilde(i["path"]).rsplit("/", 1)[-1] for i in items[:4])
        more = f" and {len(items) - 4} more" if len(items) > 4 else ""
        grid.add_row("Contains", f"{len(items)} items: {shown}{more}")
    if f.get("excluded") and f["mode"] == "contents":
        grid.add_row("Not touched", f"{len(f['excluded'])} folder(s) inside it that are protected or listed separately")
    elif f.get("excluded") and f["mode"] == "item":
        grid.add_row("Also inside", f"{len(f['excluded'])} folder(s) listed separately, deleted with it")
    grid.add_row("What I'll do", cleaner.describe(f))
    return Group(head, grid)


def notes(f: dict, deleted_before: bool = False) -> list[str]:
    out = []
    if deleted_before:
        out.append("Deleted earlier")
    if f.get("app"):
        out.append(f"Protected: {f['app']}")
    if f.get("note_en"):
        out.append(f["note_en"])
    if f.get("admin") and f["level"] != KEEP:
        out.append("Needs password")
    if cleaner.method(f) == cleaner.MANUAL:
        out.append("Do it by hand")
    if cleaner.is_permanent(f):
        out.append("Can't be undone")
    if f["level"] == KEEP:
        out.append("Info only")
    if f.get("partial"):
        out.append("May be bigger")
    return out


class YesNoScreen(ModalScreen[bool]):
    """A yes/no question. Enter or Esc means no; 1 means yes."""

    BINDINGS = [Binding("1", "answer(True)", show=False), Binding("١", "answer(True)", show=False),
                Binding("y", "answer(True)", show=False), Binding("2", "answer(False)", show=False),
                Binding("٢", "answer(False)", show=False), Binding("n", "answer(False)", show=False),
                Binding("escape", "answer(False)", show=False)]

    def __init__(self, question: str, body: str = "", danger: bool = False) -> None:
        super().__init__()
        self.question, self.body, self.danger = question, body, danger

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog", classes="danger" if self.danger else ""):
            yield Static(Text(self.question, style="bold"))
            if self.body:
                yield Static(Text(self.body, style="red" if self.danger else ""))
            with Horizontal(id="buttons"):
                yield Button("1  Yes", id="yes", variant="error" if self.danger else "warning")
                yield Button("2  No", id="no", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#no").focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "yes")

    def action_answer(self, yes: bool) -> None:
        self.dismiss(yes)


class ConfirmScreen(ModalScreen[str]):
    """Asks about one item: 'yes', 'no', or 'cancel' (stop, delete nothing)."""

    BINDINGS = [Binding("1", "answer('yes')", show=False), Binding("١", "answer('yes')", show=False),
                Binding("y", "answer('yes')", show=False), Binding("2", "answer('no')", show=False),
                Binding("٢", "answer('no')", show=False), Binding("n", "answer('no')", show=False),
                Binding("escape", "answer('cancel')", show=False)]

    def __init__(self, f: dict, number: int, total: int, running: str | None, practice: bool) -> None:
        super().__init__()
        self.f, self.number, self.total, self.running, self.practice = f, number, total, running, practice

    def compose(self) -> ComposeResult:
        f = self.f
        permanent = cleaner.is_permanent(f)
        warnings = []
        if self.practice:
            warnings.append(Text("Practice run: nothing will really be deleted.", style="bold cyan"))
        if f.get("app"):
            warnings.append(Text(f"This belongs to {f['app']}, one of your protected apps. "
                                 "Say yes only if you are sure.", style="bold yellow"))
        if self.running:
            warnings.append(Text(f"{self.running} is open right now. Quit it first, or it may misbehave "
                                 "or create these files again.", style="yellow"))
        if permanent:
            warnings.append(Text("PERMANENT: this can't be restored, not even from the Trash.", style="bold red"))
        if f.get("admin") and cleaner.method(f) == cleaner.PERMANENT:
            warnings.append(Text("Needs your Mac password. You'll type it once, after answering every item.",
                                 style="yellow"))
        with Vertical(id="dialog", classes="danger" if permanent else ""):
            yield Static(Text(f"Item {self.number} of {self.total}: delete this?", style="bold"))
            yield Static(details(f))
            if warnings:
                yield Static(Group(*warnings), id="warnings")
            with Horizontal(id="buttons"):
                yield Button("1  Yes, delete it", id="yes", variant="error" if permanent else "warning")
                yield Button("2  No, keep it", id="no", variant="primary")
            yield Static(Text("Esc: stop here and delete nothing", style="grey62"))

    def on_mount(self) -> None:
        self.query_one("#no").focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id)

    def action_answer(self, answer: str) -> None:
        self.dismiss(answer)


class WorkScreen(Screen[int]):
    """Runs the cleanup, shows each step, then the summary. Returns the cleanup number."""

    BINDINGS = [Binding("enter", "finish", "Finish and open the report"),
                Binding("q", "finish", "Finish", show=False),
                Binding("ض", "finish", show=False),
                Binding("e", "empty_trash", "Empty the Trash now", show=False),
                Binding("ث", "empty_trash", show=False)]

    def __init__(self, scan_id: int | None, approved: list[dict], practice: bool, admin_ok: bool) -> None:
        super().__init__()
        self.scan_id, self.approved, self.practice, self.admin_ok = scan_id, approved, practice, admin_ok
        self.cleanup_id: int | None = None
        self.done = False
        self.trash_emptied = False

    def compose(self) -> ComposeResult:
        heading = "Practice run (nothing is really deleted)" if self.practice else "Cleaning up"
        yield Static(Text(f"  {heading}...", style="bold"), id="work-title")
        yield RichLog(id="log", wrap=True, markup=False, highlight=False)
        yield Static(id="summary")
        yield Footer()

    def on_mount(self) -> None:
        self.run_cleanup()

    def log_line(self, text: Text) -> None:
        self.query_one(RichLog).write(text)

    @work(exclusive=True)
    async def run_cleanup(self) -> None:
        self.cleanup_id = await asyncio.to_thread(cleaner.start, self.scan_id, self.practice)
        for f in cleaner.run_order(self.approved):
            self.log_line(Text(f"Working on: {title(f)}", style="grey62"))
            action = await asyncio.to_thread(cleaner.execute, self.cleanup_id, f, self.practice, self.admin_ok)
            self.log_line(step_line(action))
        await self.show_summary()

    async def show_summary(self) -> None:
        cleanup = await asyncio.to_thread(cleaner.finish, self.cleanup_id)
        lines = ui.summary_lines(cleanup)
        keys = Text("\n  Enter  Finish and open the report (in Arabic)", style="bold")
        if self.can_empty_trash(cleanup):
            keys.append("        E  Empty the Trash now", style="bold")
        self.query_one("#work-title", Static).update(Text("  Finished", style="bold green"))
        self.query_one("#summary", Static).update(Group(*(Text("  ") + line for line in lines), keys))
        self.done = True
        self.refresh_bindings()

    def can_empty_trash(self, cleanup: dict) -> bool:
        return not self.practice and not self.trash_emptied

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "empty_trash":
            return self.done and not self.practice and not self.trash_emptied
        return True

    def action_finish(self) -> None:
        if not self.done:
            self.notify("Please wait until it finishes.", severity="warning")
            return
        self.dismiss(self.cleanup_id)

    @work(exclusive=True)
    async def action_empty_trash(self) -> None:
        if not self.done or self.practice or self.trash_emptied:
            return
        sure = await self.app.push_screen_wait(YesNoScreen(
            "Empty the Trash now?",
            "Everything in the Trash is deleted forever, including items from earlier cleanups. "
            "They can't be put back after this.", danger=True))
        if not sure:
            return
        self.done = False
        self.log_line(Text("Working on: emptying the Trash", style="grey62"))
        action = await asyncio.to_thread(cleaner.execute, self.cleanup_id, cleaner.empty_trash_item())
        self.log_line(step_line(action))
        self.trash_emptied = True
        await self.show_summary()


def step_line(a: dict) -> Text:
    """One line in the cleanup log for a finished action."""
    name = ui.action_title(a)
    size = cleaner.action_size(a)
    size_text = f" ({human(size)})" if size else ""
    moved = sum(1 for m in a["moves"] if m["status"] == "done")
    total = len(a["moves"])
    error = (a["error"] or next((m["error"] for m in a["moves"] if m["error"]), "") or "").splitlines()
    error = error[0] if error else ""
    if a["status"] == "practice":
        return Text(f"○ Practice: would delete {name}{size_text}", style="cyan")
    if a["status"] == "done":
        verb = {cleaner.TRASH: "Moved to the Trash", cleaner.PERMANENT: "Deleted forever",
                cleaner.COMMAND: "Cleaned"}[a["method"]]
        return Text(f"✓ {verb}: {name}{size_text}", style="green")
    if a["status"] == "partial":
        return Text(f"! Partly done: {name}: {moved} of {total} parts deleted{size_text}. {error}", style="yellow")
    if a["status"] == "failed":
        return Text(f"✗ Not deleted: {name}. {error}", style="red")
    reason = ui.REASON_TEXT.get(a["reason"]) or error or "nothing to delete"
    return Text(f"– Skipped: {name}: {reason}", style="yellow")


class CleanupApp(App[int | None]):
    """Returns the cleanup number when something was cleaned, otherwise None."""

    TITLE = "Disk Space Checker"
    ENABLE_COMMAND_PALETTE = False
    CSS = """
    #top { padding: 0 1; background: $boost; }
    #status { padding: 0 1; color: $text-muted; }
    #items { height: 1fr; }
    #details { height: auto; max-height: 14; border-top: solid $primary; padding: 0 1; }
    #search { display: none; }
    #search.visible { display: block; }
    #selection { padding: 0 1; background: $boost; }
    YesNoScreen, ConfirmScreen { align: center middle; }
    #dialog { width: 96; max-width: 100%; height: auto; max-height: 100%; border: thick $warning;
              background: $surface; padding: 1 2; }
    #dialog.danger { border: thick $error; }
    #warnings { margin-top: 1; }
    #buttons { height: auto; margin: 1 0; }
    #buttons Button { margin-right: 2; }
    #work-title { padding: 0 1; background: $boost; }
    #log { height: 1fr; border: round $primary; }
    #summary { height: auto; padding: 1 0; }
    """

    def __init__(self, scan: dict, diff: dict | None = None, practice: bool = False) -> None:
        super().__init__()
        self.list_screen = ListScreen(scan, diff, practice)

    def on_mount(self) -> None:
        self.push_screen(self.list_screen)

    def _fatal_error(self) -> None:
        """Textual calls this after an unexpected error, and its own version fills the screen with code.
        The details go to a file instead; cli.browse tells the user in plain words."""
        if self._exception:
            store.log_error(self._exception)
        self.panic()


class ListScreen(Screen):
    """The list of everything the scan found."""

    BINDINGS = [
        Binding("space", "toggle", "Select"),
        Binding("a", "select_safe", "All safe"),
        Binding("c", "clear", "Clear"),
        Binding("s", "sort", "Sort"),
        Binding("f", "filter", "Show"),
        Binding("slash", "search", "Search", key_display="/"),
        Binding("d", "delete", "Delete selected"),
        Binding("r", "report", "Arabic report"),
        Binding("q", "quit_list", "Quit"),
        Binding("escape", "close_search", show=False),
        # The same keys on an Arabic keyboard layout.
        Binding("ش", "select_safe", show=False),
        Binding("ؤ", "clear", show=False),
        Binding("س", "sort", show=False),
        Binding("ب", "filter", show=False),
        Binding("ي", "delete", show=False),
        Binding("ق", "report", show=False),
        Binding("ض", "quit_list", show=False),
    ]

    def __init__(self, scan: dict, diff: dict | None, practice: bool) -> None:
        super().__init__()
        self.scan, self.diff, self.practice = scan, diff, practice
        self.findings: list[dict] = scan["findings"]
        self.by_id = {f["id"]: f for f in self.findings}
        self.selected: set[str] = set()
        self.sort_index = 0
        self.filter_index = 0
        self.search = ""
        scan_id = scan.get("scan_id")
        self.deleted_before = store.deleted_finding_ids(scan_id) if scan_id else set()

    # --- layout -------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield Static(self.top_text(), id="top")
        yield Static(id="status")
        yield DataTable(id="items", cursor_type="row", zebra_stripes=True)
        yield Static(id="details")
        yield Input(placeholder="Type part of a name or place. Enter: back to the list. Esc: clear.", id="search")
        yield Static(id="selection")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_column(" ", key="sel", width=3)
        table.add_column("Size", key="size", width=9)
        table.add_column("Level", key="level", width=8)
        table.add_column("Item", key="item")
        table.add_column("Note", key="note")
        self.refresh_table()
        table.focus()

    def top_text(self) -> Text:
        disk, scan = self.scan["disk"], self.scan
        pct = disk["used"] / disk["total"] if disk["total"] else 0
        text = Text("Disk Space Checker", style="bold cyan")
        text.append(f"   {human(disk['total'])} disk · {pct:.0%} full · {human(disk['free'])} free")
        text.append(f"   ·   Safe: {human(scan['totals'][SAFE])}", style="green")
        text.append(f"   Review: {human(scan['totals'][REVIEW])}", style="yellow")
        age = (datetime.now().astimezone() - datetime.fromisoformat(scan["created"])).days
        if age >= 1:
            text.append(f"\nThis scan is {age} day(s) old. Sizes may have changed; every item is checked "
                        "again before it is deleted.", style="yellow")
        if not scan["access"]["full_disk"]:
            text.append("\nFull Disk Access is off: some results are missing, and items moved to the Trash "
                        "may need to be put back by hand.", style="yellow")
        if self.practice:
            text.append("\nPRACTICE RUN: you can go through every step, but nothing will really be deleted.",
                        style="bold cyan")
        return text

    # --- the list -----------------------------------------------------------------

    def visible(self) -> list[dict]:
        levels = FILTERS[self.filter_index][1]
        needle = self.search.lower()
        rows = [f for f in self.findings if f["level"] in levels
                and (not needle or needle in title(f).lower() or needle in f["path"].lower())]
        sort = SORTS[self.sort_index]
        if sort == "Level":
            return sorted(rows, key=lambda f: (LEVEL_ORDER[f["level"]], -(f["size"] or 0)))
        if sort == "Category":
            return sorted(rows, key=lambda f: (CATEGORIES_EN.get(f["category"], f["category"]), -(f["size"] or 0)))
        if sort == "Name":
            return sorted(rows, key=lambda f: title(f).lower())
        return sorted(rows, key=lambda f: -(f["size"] or 0))

    def selectable(self, f: dict) -> bool:
        return cleaner.can_delete(f) and f["id"] not in self.deleted_before

    def mark(self, f: dict) -> Text:
        if f["id"] in self.selected:
            return Text("[x]", style="bold green")
        return Text("[ ]") if self.selectable(f) else Text(" - ", style="grey50")

    def row(self, f: dict) -> list:
        dim = "" if self.selectable(f) else "grey62"
        return [
            self.mark(f),
            Text(human(f["size"]) if f["size"] is not None else "?", justify="right", style=dim),
            Text(f"● {LEVELS[f['level']]['en']}", style=LEVEL_STYLE[f["level"]]),
            Text(title(f), style=dim),
            Text(" · ".join(notes(f, f["id"] in self.deleted_before)), style="grey62"),
        ]

    def refresh_table(self) -> None:
        table = self.query_one(DataTable)
        current = self.current()
        table.clear()
        rows = self.visible()
        for f in rows:
            table.add_row(*self.row(f), key=f["id"])
        if current and current["id"] in {f["id"] for f in rows}:
            table.move_cursor(row=table.get_row_index(current["id"]))
        status = Text(f"Showing: {FILTERS[self.filter_index][0]} ({len(rows)} items)   ·   "
                      f"Sorted by: {SORTS[self.sort_index]}")
        if self.search:
            status.append(f"   ·   Search: {self.search}")
        self.query_one("#status", Static).update(status)
        self.update_details()
        self.update_selection()

    def current(self) -> dict | None:
        table = self.query_one(DataTable)
        if not table.row_count:
            return None
        key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        return self.by_id.get(key)

    def update_details(self) -> None:
        f = self.current()
        panel = self.query_one("#details", Static)
        panel.update(details(f, f["id"] in self.deleted_before) if f else Text("Nothing to show here.", style="grey62"))

    def update_selection(self) -> None:
        picked = [self.by_id[i] for i in self.selected]
        size = sum(f["size"] or 0 for f in picked)
        text = Text(f"Selected: {len(picked)} item(s) · {human(size)}", style="bold")
        if picked:
            text.append("   Press D to delete them (you'll confirm each one).", style="grey62")
        else:
            text.append("   Space: select the highlighted item.", style="grey62")
        self.query_one("#selection", Static).update(text)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        self.update_details()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        self.action_toggle()

    # --- keys ---------------------------------------------------------------------

    def action_toggle(self) -> None:
        f = self.current()
        if not f:
            return
        if f["id"] in self.deleted_before:
            self.notify("This was already deleted in an earlier cleanup.")
            return
        if not cleaner.can_delete(f):
            message = ("This one is shown for information only and is never deleted." if f["level"] == KEEP
                       else "This one can't be deleted from here. The details below say how to do it.")
            self.notify(message, severity="warning")
            return
        self.selected.symmetric_difference_update({f["id"]})
        table = self.query_one(DataTable)
        table.update_cell(f["id"], "sel", self.mark(f))
        if table.cursor_row < table.row_count - 1:
            table.move_cursor(row=table.cursor_row + 1)
        self.update_selection()

    def action_select_safe(self) -> None:
        # Items that can't be undone (like emptying the Trash) are only ever picked one by one.
        safe = [f for f in self.findings if f["level"] == SAFE and self.selectable(f) and not cleaner.is_permanent(f)]
        self.selected.update(f["id"] for f in safe)
        self.refresh_table()
        self.notify(f"Selected all {len(safe)} safe items that can be put back later.")

    def action_clear(self) -> None:
        self.selected.clear()
        self.refresh_table()

    def action_sort(self) -> None:
        self.sort_index = (self.sort_index + 1) % len(SORTS)
        self.refresh_table()

    def action_filter(self) -> None:
        self.filter_index = (self.filter_index + 1) % len(FILTERS)
        self.refresh_table()

    def action_search(self) -> None:
        box = self.query_one("#search", Input)
        box.add_class("visible")
        box.focus()

    def on_input_changed(self, event: Input.Changed) -> None:
        self.search = event.value.strip()
        self.refresh_table()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.query_one(DataTable).focus()

    def action_close_search(self) -> None:
        box = self.query_one("#search", Input)
        if box.has_class("visible"):
            box.value = ""
            box.remove_class("visible")
            self.query_one(DataTable).focus()

    def action_report(self) -> None:
        path = report.write_report(self.scan, self.diff)
        report.open_report(path)
        self.notify("The full report (in Arabic) is open in your browser.")

    @work(exclusive=True)
    async def action_quit_list(self) -> None:
        if self.selected:
            sure = await self.app.push_screen_wait(YesNoScreen(
                f"You selected {len(self.selected)} item(s) but didn't delete them. Quit anyway?"))
            if not sure:
                return
        self.app.exit(None)

    @work(exclusive=True)
    async def action_delete(self) -> None:
        if not self.selected:
            self.notify("Nothing is selected. Press Space on an item to select it.", severity="warning")
            return
        picked = sorted((self.by_id[i] for i in self.selected), key=lambda f: -(f["size"] or 0))
        approved = []
        for number, f in enumerate(picked, 1):
            running = await asyncio.to_thread(cleaner.running_app, f)
            answer = await self.app.push_screen_wait(ConfirmScreen(f, number, len(picked), running, self.practice))
            if answer == "cancel":
                self.notify("Stopped. Nothing was deleted.")
                return
            if answer == "yes":
                approved.append(f)
        if not approved:
            self.notify("You said no to every item. Nothing was deleted.")
            return
        admin_ok = True
        if not self.practice and any(cleaner.method(f) == cleaner.PERMANENT for f in approved):
            admin_ok = await asyncio.to_thread(system.admin_ready) or self.ask_password()
        cleanup_id = await self.app.push_screen_wait(
            WorkScreen(self.scan.get("scan_id"), approved, self.practice, admin_ok))
        self.app.exit(cleanup_id)

    def ask_password(self) -> bool:
        with self.app.suspend():
            print("\n  Some of the items you approved can only be deleted with your Mac password.\n")
            ok = subprocess.run(["sudo", "-v", "-p", PASSWORD_PROMPT], check=False).returncode == 0
            if not ok:
                input("\n  The password didn't work, so those items will be skipped. Press Enter to continue...")
        return ok
