import json
import os
import signal
import sys

import pytest

from macclean import actions, cli, monitor, report, store, ui
from macclean.rules import KEEP, REVIEW, SAFE
from macclean.util import CmdResult, human_memory

TOP_OUT = """Processes: 612 total, 2 running, 610 sleeping, 3021 threads
2026/10/20 14:00:00
Load Avg: 1.95, 2.10, 2.20
CPU usage: 0.0% user, 0.0% sys, 100.0% idle
PhysMem: 15G used (2400M wired, 3000M compressor), 300M unused.

PID    %CPU MEM
0      0.0  120M
501    0.0  1520K
Processes: 612 total, 2 running, 610 sleeping, 3021 threads
2026/10/20 14:00:01
Load Avg: 1.95, 2.10, 2.20
CPU usage: 7.40% user, 9.25% sys, 83.33% idle
PhysMem: 15G used (2400M wired, 3000M compressor), 300M unused.

PID    %CPU MEM
0      12.5 120M
501    3.1  1520K
777    101.0 2G+
"""

VM_STAT = """Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                1000.
Pages active:                            200000.
Pages inactive:                          150000.
Pages wired down:                         60000.
Pages purgeable:                          10000.
"Translation faults":                 123456789.
File-backed pages:                       120000.
Anonymous pages:                         230000.
Pages occupied by compressor:             40000.
"""

HOME = os.path.expanduser("~")
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
CHROME_HELPER = ("/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/1/"
                 "Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)")


def test_top_uses_the_last_sample():
    totals, stats = monitor.parse_top(TOP_OUT)
    assert totals == {"user": 7.40, "sys": 9.25, "idle": 83.33}
    assert stats[0] == (12.5, 120 * 1024**2)
    assert stats[501] == (3.1, 1520 * 1024)
    assert stats[777] == (101.0, 2 * 1024**3)


def test_ps_lines_keep_paths_with_spaces():
    out = f"  412     1   501 2-03:04:05  20480   1.5 {CHROME}\n   88     1     0      05:06   1024   0.0 /usr/libexec/logd\n"
    procs = monitor.parse_ps(out)
    assert procs[0]["path"] == CHROME
    assert procs[0]["age"] == 2 * 86400 + 3 * 3600 + 4 * 60 + 5
    assert procs[0]["mem"] == 20480 * 1024
    assert procs[1]["age"] == 306


def test_memory_matches_activity_monitor_terms(monkeypatch):
    outputs = {
        ("vm_stat",): VM_STAT,
        ("sysctl", "-n", "hw.memsize"): str(16 * 1024**3),
        ("sysctl", "-n", "vm.swapusage"): "total = 2048.00M  used = 1536.00M  free = 512.00M  (encrypted)",
        ("sysctl", "-n", "kern.memorystatus_vm_pressure_level"): "2",
        ("sysctl", "-n", "kern.memorystatus_level"): "18",
    }
    monkeypatch.setattr(monitor, "run", lambda args, **kw: CmdResult(0, outputs.get(tuple(args), ""), ""))
    m = monitor.memory_info()
    page = 16384
    assert m["app"] == (230000 - 10000) * page
    assert m["compressed"] == 40000 * page
    assert m["used"] == m["app"] + 60000 * page + 40000 * page
    assert m["swap_used"] == 1536 * 1024**2
    assert m["status"] == "warn"
    assert human_memory(m["total"]) == "16.0 GB"


def test_app_bundle_is_outermost_app_but_not_inside_frameworks():
    assert monitor.app_bundle(CHROME_HELPER) == "/Applications/Google Chrome.app"
    python = "/opt/homebrew/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python"
    assert monitor.app_bundle(python) is None
    assert monitor.app_bundle("/usr/libexec/logd") is None


def _proc(pid, path, uid=501, ppid=1, mem=100 * 1024**2, cpu=0.0):
    return {"pid": pid, "ppid": ppid, "uid": uid, "age": 3600, "mem": mem, "cpu": cpu, "path": path}


def _groups(monkeypatch):
    ids = {"/Applications/Google Chrome.app": "com.google.Chrome", "/Applications/Xcode.app": "com.apple.dt.Xcode",
           "/Applications/Claude.app": "com.anthropic.claudefordesktop"}
    monkeypatch.setattr(monitor, "bundle_info",
                        lambda b: {"bundle_id": ids.get(b, ""), "electron": b.endswith("Slack.app")})
    procs = [
        _proc(100, CHROME, mem=500 * 1024**2, cpu=4.0),
        _proc(101, CHROME_HELPER, ppid=100, mem=700 * 1024**2, cpu=30.0),
        _proc(200, "/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Support/mds_stores",
              uid=0),
        _proc(300, "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"),
        _proc(400, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"),
        _proc(401, "-zsh", ppid=400),
        _proc(402, "/opt/homebrew/bin/node", ppid=401, mem=300 * 1024**2),
        _proc(500, "/Applications/Xcode.app/Contents/MacOS/Xcode", mem=2 * 1024**3),
        _proc(600, "/Applications/Slack.app/Contents/MacOS/Slack", mem=50 * 1024**2),
        _proc(700, "/usr/libexec/logd"),
        _proc(800, "/Applications/Claude.app/Contents/MacOS/Claude"),
        _proc(801, f"{HOME}/.local/share/claude/versions/2.1.304", ppid=401),
    ]
    groups = monitor.build_groups(procs, my_uid=501, self_pids={400, 401})
    return {g["name"]: g for g in groups}


def test_programs_are_grouped_and_classified(monkeypatch):
    g = _groups(monkeypatch)
    chrome = g["Google Chrome"]
    assert chrome["count"] == 2 and chrome["mem"] == 1200 * 1024**2 and chrome["cpu"] == 34.0
    assert (chrome["kind"], chrome["level"], chrome["action"]) == ("app", SAFE, "quit")
    assert "متصفح" in chrome["why"]

    assert (g["mds_stores"]["level"], g["mds_stores"]["action"]) == (KEEP, None)
    assert "Spotlight" in g["mds_stores"]["title"]
    assert (g["Finder"]["level"], g["Finder"]["action"]) == (KEEP, None)
    assert (g["logd"]["kind"], g["logd"]["action"]) == ("system", None)

    node = g["node"]
    assert (node["kind"], node["level"], node["action"]) == ("background", REVIEW, "stop")
    assert any("ترمينال" in n for n in node["notes"])

    xcode = g["Xcode"]
    assert (xcode["app"], xcode["level"], xcode["action"]) == ("Xcode", REVIEW, "quit")

    claude = g["Claude"]
    assert (claude["kind"], claude["app"], claude["level"], claude["action"]) == ("app", "Claude", REVIEW, "quit")
    assert "سطح المكتب" in claude["why"]
    cli = g["Claude Code"]
    assert (cli["kind"], cli["app"], cli["action"]) == ("background", "Claude", "stop")
    assert g["zsh"]["kind"] == "self"

    terminal = g["Terminal"]
    assert (terminal["kind"], terminal["action"]) == ("self", None)
    assert any("Electron" in n for n in g["Slack"]["notes"])


def test_top_list_is_numbered_in_memory_order(monkeypatch):
    groups = sorted(_groups(monkeypatch).values(), key=lambda g: -g["mem"])
    top = monitor.pick_top(groups)
    assert [g["number"] for g in top] == list(range(1, len(top) + 1))
    assert top[0]["name"] == "Xcode"


def test_only_same_program_under_my_account_is_touched(monkeypatch):
    group = {"procs": [[100, CHROME], [101, CHROME_HELPER], [102, CHROME]]}
    uid = os.getuid()
    ps = (f"  100   {uid} S    {CHROME}\n  101   {uid} S    /usr/bin/other\n  102   {uid + 1} S    {CHROME}\n"
          f"  103   {uid} Z    {CHROME}\n")
    group["procs"].append([103, CHROME])
    monkeypatch.setattr(actions, "run", lambda args, **kw: CmdResult(0, ps, ""))
    assert actions.still_running(group) == [100]


def test_actions_are_logged_as_json_lines(tmp_path, monkeypatch):
    monkeypatch.setattr(actions, "LOGS_DIR", tmp_path)
    monkeypatch.setattr(actions, "ACTIONS_LOG", tmp_path / "actions.log")
    actions.log("close-program", name="Google Chrome", pids=[1, 2], result="closed")
    entry = json.loads((tmp_path / "actions.log").read_text().splitlines()[0])
    assert entry["action"] == "close-program" and entry["result"] == "closed" and "time" in entry


def test_processes_page_is_rtl_and_escapes_names(monkeypatch):
    g = _groups(monkeypatch)
    evil = dict(g["node"], name="<script>x</script>", title="<script>x</script>", number=1)
    snap = {"created": "2026-10-20T14:00:00+03:00", "process_count": 600,
            "memory": {"total": 16 * 1024**3, "used": 12 * 1024**3, "app": 8 * 1024**3, "wired": 2 * 1024**3,
                       "compressed": 2 * 1024**3, "cached": 3 * 1024**3, "swap_used": 2 * 1024**3,
                       "swap_total": 3 * 1024**3, "free_pct": 20, "status": "warn"},
            "cpu": {"model": "Apple M2", "cores": 8, "busy": 40.0, "load": [3.2, 2.0, 1.5], "status": "ok"},
            "uptime_days": 20, "groups": [evil], "top": [evil]}
    html = report.render_processes_html(snap)
    assert 'dir="rtl"' in html
    assert "<script>x" not in html and "&lt;script&gt;" in html
    assert "تحت ضغط" in html and "swap" in html and "قبل 20 يوماً" in html


def test_arabic_counts():
    assert report.arabic_age(86400) == "يوم واحد"
    assert report.arabic_age(2 * 86400) == "يومان"
    assert report.arabic_age(5 * 86400) == "5 أيام"
    assert report.arabic_age(20 * 86400) == "20 يوماً"
    assert report.arabic_age(30) == "دقيقة واحدة"


RUNTIME = "/Library/Developer/CoreSimulator/Volumes/iOS_1/Runtimes/iOS 26.5.simruntime/Contents/Resources/RuntimeRoot"


def _build(procs, monkeypatch=None, ids=None, self_pids=()):
    if monkeypatch:
        monkeypatch.setattr(monitor, "bundle_info", lambda b: {"bundle_id": (ids or {}).get(b, ""), "electron": False})
    return monitor.build_groups(procs, my_uid=501, self_pids=set(self_pids))


def test_macos_programs_are_never_mixed_with_others_of_the_same_name():
    groups = _build([
        _proc(10, f"{RUNTIME}/usr/libexec/akd"),  # comes first, so it used to decide for the whole name
        _proc(11, "/System/Library/PrivateFrameworks/AuthKit.framework/Versions/A/Support/akd"),
        _proc(12, "/opt/tools/akd"),
    ])
    by_path = {g["path"]: g for g in groups}
    assert len(groups) == 3
    mac = by_path["/System/Library/PrivateFrameworks/AuthKit.framework/Versions/A/Support/akd"]
    assert (mac["kind"], mac["action"], mac["pids"]) == ("system", None, [11])
    assert by_path["/opt/tools/akd"]["pids"] == [12]


def test_everything_in_the_simulators_is_one_protected_row_that_is_not_closed_here():
    groups = _build([
        _proc(20, f"{RUNTIME}/Applications/Photos.app/Photos"),
        _proc(21, f"{RUNTIME}/usr/libexec/backboardd"),
        _proc(22, f"{HOME}/Library/Developer/CoreSimulator/Devices/X/data/Containers/Bundle/Application/Y/Lift.app/Lift"),
        _proc(23, "/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A/Resources/x/SimMetalHost", uid=0),
    ])
    (sim,) = groups
    assert sim["name"] == "iPhone Simulator" and sim["count"] == 4
    assert (sim["kind"], sim["action"], sim["app"]) == ("simulator", None, "Xcode")
    assert "simctl shutdown" in sim["tip"]


def test_apps_are_only_asked_to_quit_by_an_id_of_their_own(monkeypatch):
    ids = {"/Applications/Xcode.app": "com.apple.dt.Xcode", "/Applications/Xcode-beta.app": "com.apple.dt.Xcode",
           "/Applications/Notes+.app": "com.example.notes"}
    groups = {g["name"]: g for g in _build([
        _proc(30, "/Applications/Xcode.app/Contents/MacOS/Xcode"),
        _proc(31, "/Applications/Xcode-beta.app/Contents/MacOS/Xcode"),
        _proc(32, "/Applications/Notes+.app/Contents/MacOS/Notes"),
        _proc(33, "/Applications/Photos.app/Photos"),  # no Info.plist where Mac apps keep it
    ], monkeypatch, ids)}
    assert groups["Notes+"]["action"] == "quit"
    assert {groups[n]["action"] for n in ("Xcode", "Xcode-beta", "Photos")} == {"stop"}
    assert groups["Photos"]["level"] == REVIEW

    calls = []
    monkeypatch.setattr(actions, "run", lambda args, **kw: calls.append(args) or CmdResult(0, "", ""))
    assert actions.quit_app(groups["Photos"]) == "failed" and calls == []
    assert actions.quit_app(groups["Notes+"]) == "asked" and calls[0][-1] == "com.example.notes"


def test_programs_started_by_a_protected_app_are_protected_and_separate(monkeypatch):
    groups = [g for g in _build([
        _proc(40, "/Applications/Claude.app/Contents/MacOS/Claude"),
        _proc(41, "/opt/homebrew/bin/node", ppid=40),
        _proc(42, "/opt/homebrew/bin/node", ppid=1),
        _proc(43, "/Library/Developer/PrivateFrameworks/CoreDevice.framework/CoreDeviceService"),
    ], monkeypatch) if not g["path"].endswith(".app")]
    assert {(g["name"], g["app"], tuple(g["pids"])) for g in groups} == {
        ("node", "Claude", (41,)), ("node", None, (42,)), ("CoreDeviceService", "Xcode", (43,))}


def test_a_program_in_an_unknown_place_is_not_offered():
    (g,) = _build([_proc(50, "notifyutil")])
    assert (g["kind"], g["action"]) == ("system", None)


@pytest.mark.skipif(sys.platform != "darwin", reason="asks macOS")
def test_the_real_place_of_a_program_comes_from_macos():
    assert monitor.program_path(os.getpid()).startswith("/")
    assert monitor.program_path(1) == "/sbin/launchd"


def _closable(**kw):
    return {"name": "Tool", "path": "/opt/tool", "action": "stop", "kind": "background", "app": None, "count": 1,
            "pids": [100], "procs": [[100, "/opt/tool"]], "mem": 1024**2, "cpu": 0.0, "bundle_id": "", **kw}


@pytest.fixture
def closing(tmp_path, monkeypatch):
    monkeypatch.setattr(actions, "LOGS_DIR", tmp_path)
    monkeypatch.setattr(actions, "ACTIONS_LOG", tmp_path / "actions.log")
    monkeypatch.setattr(ui, "ask_yes_no", lambda *a, **kw: True)
    sent = []
    monkeypatch.setattr(actions, "send", lambda pids, sig=signal.SIGTERM: sent.append((list(pids), sig)) or [])
    return sent, lambda: [json.loads(x) for x in (tmp_path / "actions.log").read_text().splitlines()]


def test_before_forcing_the_program_is_checked_again(closing, monkeypatch):
    sent, entries = closing
    alive = iter([[100], [100], []])  # at the start, at the stop, and gone by the time you said yes to forcing
    monkeypatch.setattr(actions, "still_running", lambda g: next(alive))
    waits = iter([[100], []])
    monkeypatch.setattr(actions, "wait_gone", lambda g, t: next(waits))
    cli.close_program(_closable())
    assert sent == [([100], signal.SIGTERM), ([], signal.SIGKILL)]
    assert entries()[0]["steps"] == ["stop", "force"] and entries()[0]["result"] == "closed"


def test_stopping_half_way_is_still_logged(closing, monkeypatch):
    sent, entries = closing
    monkeypatch.setattr(actions, "still_running", lambda g: [100])

    def control_c(g, timeout):
        raise KeyboardInterrupt

    monkeypatch.setattr(actions, "wait_gone", control_c)
    with pytest.raises(KeyboardInterrupt):
        cli.close_program(_closable())
    assert sent and entries()[0]["result"] == "interrupted" and entries()[0]["steps"] == ["stop"]


def test_the_simulator_row_is_explained_not_closed(closing, capsys):
    sent, _ = closing
    cli.close_program(_closable(kind="simulator", action=None, name="iPhone Simulator", app="Xcode"))
    assert sent == [] and "xcrun simctl shutdown all" in capsys.readouterr().out


def test_the_last_report_is_never_a_memory_or_assistant_page(tmp_path, monkeypatch):
    monkeypatch.setattr(report, "REPORTS_DIR", tmp_path)
    assert report.latest_report() is None
    for age, name in enumerate(["explain-3.html", "memory-cpu-2.html", "cleanup-1-x.html", "report-0.html"]):
        (tmp_path / name).write_text("x")
        os.utime(tmp_path / name, (1000 - age, 1000 - age))
    assert report.latest_report().name == "cleanup-1-x.html"


def test_unexpected_errors_are_one_plain_sentence(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(store, "LOGS_DIR", tmp_path)
    monkeypatch.setattr(cli, "cmd_top", lambda open_report=True: {}["secret_detail"])
    assert cli.main(["top"]) == 1
    out, err = capsys.readouterr()
    assert "something went wrong" in out and "secret_detail" not in out + err
    assert "secret_detail" in (tmp_path / "error.log").read_text()
