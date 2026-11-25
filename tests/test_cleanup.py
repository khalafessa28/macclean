import asyncio
import json
import os
import stat

import pytest

from macclean import cleaner, report, store, system
from macclean.rules import KEEP, REVIEW, SAFE

FAKE_TRASH_BIN = """#!/bin/sh
# Stands in for /usr/bin/trash: moves into $FAKE_TRASH, renaming on a name clash like Finder does.
dest="$FAKE_TRASH/$(basename "$1")"
[ -e "$dest" ] && dest="$dest $$"
mv "$1" "$dest"
"""


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A fake home folder with its own Trash, database and log, so nothing real is touched."""
    home = tmp_path / "home"
    trash = home / ".Trash"
    trash.mkdir(parents=True)
    trash_bin = tmp_path / "trash"
    trash_bin.write_text(FAKE_TRASH_BIN)
    trash_bin.chmod(trash_bin.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("FAKE_TRASH", str(trash))
    monkeypatch.setattr(cleaner, "HOME", str(home))
    monkeypatch.setattr(cleaner, "TRASH_BIN", str(trash_bin))
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "app" / "macclean.db")
    monkeypatch.setattr(store, "SCANS_DIR", tmp_path / "app" / "scans")
    monkeypatch.setattr(store, "LOGS_DIR", tmp_path / "logs")
    monkeypatch.setattr(system, "free_space", lambda: 50_000_000_000)
    return home


def finding(path, **kw):
    f = dict(id=f"x:{path}", title="عنصر", title_en="Item", path=str(path), size=1000, level=SAFE,
             category="caches", why="لماذا", effect="ماذا", why_en="Why", effect_en="Effect", mode="item",
             command=None, app=None, admin=False, partial=False, note=None, note_en=None, items=[], excluded=[],
             app_path=None)
    f.update(kw)
    return f


def make(path, content="x"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path


def test_method_follows_level_mode_and_command():
    assert cleaner.method(finding("/a", level=KEEP)) == cleaner.NONE
    assert cleaner.method(finding("/a", mode="contents")) == cleaner.TRASH
    assert cleaner.method(finding("/a", admin=True)) == cleaner.PERMANENT
    assert cleaner.method(finding("/a", mode="info", command="brew cleanup --prune=all")) == cleaner.COMMAND
    runtime = "xcrun simctl runtime delete 0A1B2C3D-0000-1111-2222-333344445555"
    assert cleaner.method(finding("/a", mode="info", command=runtime)) == cleaner.COMMAND
    assert cleaner.method(finding("/a", mode="info", command="ollama rm <model>")) == cleaner.MANUAL
    assert cleaner.method(finding("/a", mode="info", command="rm -rf ~; echo")) == cleaner.MANUAL
    assert cleaner.method(finding("/a", mode="items", items=[{"path": "/a/b", "size": 1}])) == cleaner.TRASH
    assert cleaner.is_permanent(finding("/a", admin=True))
    assert not cleaner.is_permanent(finding("/a"))


def test_check_path_refuses_dangerous_places(home):
    h = str(home)
    for bad in ["/System/Library", "/etc/passwd", h, f"{h}/Documents", f"{h}/Library", f"{h}/Library/Caches",
                "relative/path", f"{h}/Library/../Documents", "/Users", "/"]:
        assert cleaner.check_path(bad), bad
    assert cleaner.check_path(f"{h}/Library/Caches/com.example") is None
    assert cleaner.check_path(f"{h}/Documents/old.iso") is None


def test_check_path_refuses_paths_behind_a_symlink(home, tmp_path):
    outside = tmp_path / "outside"
    (outside / "data").mkdir(parents=True)
    os.symlink(outside, home / "link")
    assert "shortcut" in cleaner.check_path(f"{home}/link/data")


def test_emptying_a_folder_moves_its_contents_to_the_trash_and_can_be_undone(home):
    caches = home / "Library/Caches"
    make(caches / "app1/cache.db")
    make(caches / "app2/blob")
    make(caches / "loose-file.log")
    make(caches / "pip/wheel")  # listed separately, so excluded here
    f = finding(caches, mode="contents", excluded=[str(caches / "pip")])

    cleanup_id = cleaner.start(scan_id=None)
    action = cleaner.execute(cleanup_id, f)

    assert action["status"] == "done"
    assert sorted(os.listdir(caches)) == ["pip"]  # the folder itself stays, the excluded child too
    assert {m["path"].rsplit("/", 1)[1] for m in action["moves"]} == {"app1", "app2", "loose-file.log"}
    assert all(m["trash_path"] and os.path.exists(m["trash_path"]) for m in action["moves"])
    assert cleaner.action_state(action) == "in-trash"
    assert cleaner.can_restore(action)

    results = cleaner.restore(action["id"])
    assert all(ok for _, ok, _ in results)
    assert sorted(os.listdir(caches)) == ["app1", "app2", "loose-file.log", "pip"]
    assert cleaner.action_state(store.get_action(action["id"])) == "restored"


def test_restore_never_overwrites_and_explains_an_emptied_trash(home):
    item = make(home / "Downloads/old.dmg")
    cleanup_id = cleaner.start(None)
    action = cleaner.execute(cleanup_id, finding(item))
    make(item, "a new file with the same name")
    ((_, ok, message),) = cleaner.restore(action["id"])
    assert not ok and "already in its place" in message
    assert item.read_text() == "a new file with the same name"

    os.remove(action["moves"][0]["trash_path"])  # the Trash was emptied
    assert cleaner.action_state(store.get_action(action["id"])) == "gone"
    ((_, ok, message),) = cleaner.restore(action["id"])
    assert not ok and "no longer in the Trash" in message


def test_items_inside_the_trash_that_cant_be_listed_are_still_recorded(home, monkeypatch):
    item = make(home / "Downloads/old.zip")
    monkeypatch.setattr(cleaner, "_trash_listing", lambda: None)  # no Full Disk Access
    action = cleaner.execute(cleaner.start(None), finding(item))
    assert action["status"] == "done" and action["moves"][0]["trash_path"] is None
    assert cleaner.action_state(action) == "trash-unknown"
    assert not cleaner.can_restore(action)


def test_practice_run_touches_nothing(home):
    item = make(home / "Downloads/big.iso")
    action = cleaner.execute(cleaner.start(None, practice=True), finding(item), practice=True)
    assert item.exists()
    assert action["status"] == "practice"
    assert os.listdir(home / ".Trash") == []


def test_keep_and_manual_items_are_never_deleted(home):
    photos = make(home / "Pictures/Photos Library.photoslibrary/db")
    cleanup_id = cleaner.start(None)
    for f in (finding(photos.parent, level=KEEP, mode="info"), finding(photos.parent, mode="info")):
        action = cleaner.execute(cleanup_id, f)
        assert action["status"] == "skipped" and action["reason"] == "refused"
    assert photos.exists()


def test_items_outside_known_places_are_refused(home, tmp_path):
    outside = make(tmp_path / "elsewhere/file")
    action = cleaner.execute(cleaner.start(None), finding(outside))
    assert action["status"] == "skipped" and action["moves"][0]["reason"] == "refused"
    assert outside.exists()


def test_missing_items_are_skipped_and_password_items_need_the_password(home):
    cleanup_id = cleaner.start(None)
    gone = cleaner.execute(cleanup_id, finding(home / "Downloads/not-there.dmg"))
    assert gone["status"] == "skipped" and gone["moves"][0]["reason"] == "gone"
    folder = make(home / "old-user/file").parent
    no_pw = cleaner.execute(cleanup_id, finding(folder, admin=True, level=REVIEW), admin_ok=False)
    assert no_pw["status"] == "skipped" and no_pw["reason"] == "no-password"
    assert folder.exists()


def test_items_mode_removes_only_the_listed_items(home):
    support = home / "Library/Application Support/Slack"
    cache, keep = make(support / "Cache/data"), make(support / "settings.json")
    f = finding(support, mode="items", items=[{"path": str(cache.parent), "size": 10}])
    action = cleaner.execute(cleaner.start(None), f)
    assert action["status"] == "done"
    assert not cache.exists() and keep.exists()


def test_summary_counts_what_happened(home):
    a = make(home / "Downloads/a.dmg")
    cleanup_id = cleaner.start(None)
    cleaner.execute(cleanup_id, finding(a, size=5))
    cleaner.execute(cleanup_id, finding(home / "Downloads/missing"))
    totals = cleaner.summarize(cleaner.finish(cleanup_id))
    assert totals["trashed"] == 1 and totals["trashed_size"] == 5 and totals["skipped"] == 1


def test_database_keeps_scans_and_imports_old_json_files(home):
    old = {"created": "2026-09-01T10:00:00+03:00", "disk": {"total": 10, "used": 5, "free": 5},
           "access": {"full_disk": True, "admin": False}, "totals": {SAFE: 1, REVIEW: 2, KEEP: 0}, "findings": []}
    store.SCANS_DIR.mkdir(parents=True)
    (store.SCANS_DIR / "scan-2026-09-01_10-00-00.json").write_text(json.dumps(old))
    new = dict(old, created="2026-10-01T10:00:00+03:00")
    scan_id = store.save_scan(new)
    scans = store.latest_scans(5)
    assert [s["created"] for s in scans] == [new["created"], old["created"]]
    assert scans[0]["scan_id"] == scan_id
    assert store.scan_before(scans[0])["created"] == old["created"]


def test_history_search_and_deleted_items_of_a_scan(home):
    scan_id = store.save_scan({"created": "2026-10-01T10:00:00+03:00", "disk": {"total": 1, "used": 1, "free": 0},
                               "access": {}, "totals": {}, "findings": []})
    item = make(home / "Movies/holiday.mov")
    cleanup_id = cleaner.start(scan_id)
    cleaner.execute(cleanup_id, finding(item, id="large:holiday"))
    assert store.deleted_finding_ids(scan_id) == {"large:holiday"}
    assert [a["path"] for a in store.find_actions("holiday")] == [str(item)]
    assert store.find_actions("nothing-like-this") == []


def scan_with(findings, scan_id=None):
    return {"created": "2026-10-18T14:00:00+03:00", "duration": 40, "version": "0.2.0", "scan_id": scan_id,
            "access": {"full_disk": True, "admin": False, "terminal": "Terminal"},
            "disk": {"total": 245_000_000_000, "free": 50_000_000_000, "used": 195_000_000_000,
                     "volumes": [{"name": "Data", "role": "Data", "used": 150_000_000_000}]},
            "snapshots": [], "areas": [], "home_breakdown": [], "unexplained": 0, "findings": findings,
            "totals": {SAFE: sum(f["size"] for f in findings if f["level"] == SAFE),
                       REVIEW: sum(f["size"] for f in findings if f["level"] == REVIEW), KEEP: 0},
            "warnings": []}


def test_cleanup_report_shows_what_was_done_in_arabic(home):
    item = make(home / "Downloads/<b>old</b>.dmg")
    f = finding(item, title="<b>old</b>.dmg", id="download:x")
    cleanup_id = cleaner.start(None)
    cleaner.execute(cleanup_id, f)
    cleaner.execute(cleanup_id, finding(home / "Downloads/gone.dmg"))
    html = report.render_html(scan_with([f]), cleanup=cleaner.finish(cleanup_id))
    assert "ما تم إنجازه" in html and "تقرير التنظيف" in html
    assert "في سلة المهملات، يمكن استرجاعه" in html
    assert "macclean restore" in html
    assert "حُذف في هذا التنظيف" in html
    assert "<b>old</b>" not in html and "&lt;b&gt;old&lt;/b&gt;" in html


def test_list_screen_selects_confirms_each_item_and_runs_a_practice_cleanup(home):
    from macclean.browser import CleanupApp, ConfirmScreen, ListScreen

    a, b = make(home / "Downloads/a.dmg"), make(home / "Downloads/b.iso")
    findings = [finding(a, id="a", size=3_000_000_000, title_en="a.dmg"),
                finding(b, id="b", size=2_000_000_000, title_en="b.iso", level=REVIEW),
                finding(home / "Pictures/lib", id="keep", size=9_000_000_000, level=KEEP, mode="info")]
    app = CleanupApp(scan_with(findings, store.save_scan(scan_with(findings))), practice=True)

    async def drive():
        async with app.run_test(size=(120, 40)) as pilot:
            screen = app.screen
            assert isinstance(screen, ListScreen)
            assert [f["id"] for f in screen.visible()] == ["a", "b"]  # 🔴 hidden by default
            await pilot.press("space", "space")  # select a, then b (the cursor moves down)
            assert screen.selected == {"a", "b"}
            await pilot.press("f", "f", "f")  # show everything
            assert len(screen.visible()) == 3
            await pilot.press("d")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)
            await pilot.press("1")  # yes to the first (largest) item
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)
            await pilot.press("2")  # no to the second
            for _ in range(50):
                await pilot.pause(0.05)
                if getattr(app.screen, "done", False):
                    break
            assert app.screen.done
            await pilot.press("enter")
            await pilot.pause()

    asyncio.run(drive())
    cleanup = store.get_cleanup(app.return_value)
    assert cleanup["practice"] == 1
    assert [(x["finding_id"], x["status"]) for x in cleanup["actions"]] == [("a", "practice")]
    assert a.exists() and b.exists()


def test_list_screen_never_selects_keep_items(home):
    from macclean.browser import CleanupApp

    findings = [finding(home / "Pictures/lib", id="keep", size=9, level=KEEP, mode="info")]
    app = CleanupApp(scan_with(findings))

    async def drive():
        async with app.run_test() as pilot:
            await pilot.press("f", "f", "f", "space")
            assert app.screen.selected == set()

    asyncio.run(drive())


def test_emptying_the_trash_runs_first_so_new_items_stay_restorable():
    trash = finding("/h/.Trash", id="trash", command=cleaner.EMPTY_TRASH)
    shallow, deep = finding("/h/.npm"), finding("/h/.npm/_cacache")
    assert [f["path"] for f in cleaner.run_order([shallow, trash, deep])] == ["/h/.Trash", "/h/.npm/_cacache", "/h/.npm"]


def fake_run(calls):
    """Stands in for util.run: runs `sudo -n ...` without sudo, records every command."""
    from macclean.util import run as real_run

    def run(args, timeout=None, env=None):
        calls.append(args)
        return real_run(args[2:] if args[:2] == ["sudo", "-n"] else args, timeout=timeout, env=env)
    return run


def test_password_items_are_deleted_forever_and_say_so(home, monkeypatch):
    calls = []
    monkeypatch.setattr(cleaner, "run", fake_run(calls))
    folder = make(home / "olduser/Documents/file").parent.parent
    action = cleaner.execute(cleaner.start(None), finding(folder, admin=True, level=REVIEW))
    assert not folder.exists() and os.listdir(home / ".Trash") == []
    assert ["sudo", "-n", "rm", "-rf", "--", str(folder)] in calls
    assert cleaner.action_state(action) == "deleted" and not cleaner.can_restore(action)


def test_known_commands_run_and_failures_are_recorded(home, monkeypatch):
    from macclean.util import CmdResult

    results = iter([CmdResult(0, "", ""), CmdResult(1, "", "xcrun: error: unable to find utility")])
    calls = []
    monkeypatch.setattr(cleaner, "run", lambda args, **kw: calls.append(args) or next(results))
    f = finding(home / "Library/Developer/CoreSimulator/Devices", mode="info", level=REVIEW,
                command="xcrun simctl delete unavailable")
    cleanup_id = cleaner.start(None)
    ok, failed = cleaner.execute(cleanup_id, f), cleaner.execute(cleanup_id, f)
    assert calls == [["xcrun", "simctl", "delete", "unavailable"]] * 2
    assert cleaner.action_state(ok) == "command"
    assert failed["status"] == "failed" and "unable to find" in failed["moves"][0]["error"]


def test_select_all_safe_leaves_out_what_cant_be_undone(home):
    from macclean.browser import CleanupApp

    findings = [finding(home / "Library/Caches", id="caches", mode="contents"),
                finding(home / ".Trash", id="trash", command=cleaner.EMPTY_TRASH)]
    app = CleanupApp(scan_with(findings))

    async def drive():
        async with app.run_test() as pilot:
            await pilot.press("a")
            assert app.screen.selected == {"caches"}

    asyncio.run(drive())


def test_skipped_items_say_why(home):
    action = cleaner.execute(cleaner.start(None), finding(home / "Downloads/missing.dmg"))
    assert action["status"] == "skipped" and action["reason"] == "gone"
    outside = cleaner.execute(cleaner.start(None), finding("/etc/hosts"))
    assert outside["reason"] == "refused" and "outside the places" in outside["error"]


def test_other_accounts_files_are_refused(home, monkeypatch):
    monkeypatch.setattr(cleaner, "account_home_paths", lambda: frozenset({"/Users/other", str(home)}))
    assert "another account" in cleaner.check_path("/Users/other")
    assert "another account" in cleaner.check_path("/Users/other/Documents/report.pdf")
    assert cleaner.check_path("/Users/deleted-account") is None  # a folder left by a removed account
    assert cleaner.check_path(f"{home}/Downloads/x.dmg") is None


def test_a_folder_with_protected_files_inside_is_not_removed_whole(home, monkeypatch):
    folder = make(home / "tools/Xcode-data/file").parent.parent
    monkeypatch.setattr(cleaner, "protected_app", lambda p: "Xcode" if p.endswith("Xcode-data") else None)
    action = cleaner.execute(cleaner.start(None), finding(folder, excluded=[str(folder / "Xcode-data")]))
    assert action["status"] == "skipped" and "Xcode" in action["error"]
    assert folder.exists()


def test_search_filters_the_list_and_esc_clears_it(home):
    from macclean.browser import CleanupApp

    findings = [finding(home / "Downloads/ubuntu.iso", id="iso", title_en="ubuntu.iso"),
                finding(home / "Library/Caches", id="caches", title_en="App caches", mode="contents")]
    app = CleanupApp(scan_with(findings))

    async def drive():
        async with app.run_test() as pilot:
            await pilot.press("slash", "u", "b", "u")
            assert [f["id"] for f in app.screen.visible()] == ["iso"]
            await pilot.press("space")  # typed into the search box, not a selection
            assert app.screen.selected == set()
            await pilot.press("escape")
            assert app.screen.search == "" and len(app.screen.visible()) == 2

    asyncio.run(drive())


def test_restore_command_puts_an_item_back(home, capsys):
    from macclean import cli

    item = make(home / "Downloads/keep-me.pdf")
    action = cleaner.execute(cleaner.start(None), finding(item, title_en="keep-me.pdf"))
    assert not item.exists()
    assert cli.cmd_restore(action["id"], assume_yes=True) == 0
    assert item.exists()
    assert cli.cmd_restore(action["id"], assume_yes=True) == 1  # nothing left to put back
    assert "can't be put back" in capsys.readouterr().out


def test_a_saved_scan_with_repeated_ids_opens_and_selects_the_right_item(home):
    from macclean.browser import CleanupApp

    a, b = make(home / "Downloads/a.dmg"), make(home / "Downloads/b.dmg")
    findings = [finding(a, id="same", size=3_000), finding(b, id="same", size=2_000)]
    store.save_scan(scan_with(findings))
    app = CleanupApp(store.latest_scans(1)[0])

    async def drive():
        async with app.run_test() as pilot:
            assert len(app.screen.visible()) == 2
            await pilot.press("space")
            assert [app.screen.by_id[i]["path"] for i in app.screen.selected] == [str(a)]

    asyncio.run(drive())


def test_an_unexpected_error_shows_plain_words_and_saves_the_details(home, capsys, monkeypatch):
    from macclean import browser, cli

    def broken(self):
        secret_local = {"json": "like"}  # must never reach the screen
        raise ValueError(f"broken list {len(secret_local)}")

    monkeypatch.setattr(browser.ListScreen, "refresh_table", broken)
    monkeypatch.setattr(browser.CleanupApp, "run", lambda self, run=browser.CleanupApp.run: run(self, headless=True))
    assert cli.browse(scan_with([]), None, practice=False, open_report=False) == 1
    out, err = capsys.readouterr()
    assert "something went wrong" in out and "Nothing was deleted" not in out
    assert "secret_local" not in out + err and "Traceback" not in out + err
    assert "ValueError: broken list 1" in (store.LOGS_DIR / "error.log").read_text()
