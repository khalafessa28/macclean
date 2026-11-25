import json

from macclean import report, store, system
from macclean.rules import KEEP, REVIEW, SAFE
from macclean.scanner import Finding, Scanner, display_command, protected_app
from macclean.util import HOME, CmdResult, human, parse_du, to_data_path, unique_ids

DU_OUT = f"""100\t{HOME}/Library/Caches/JetBrains
300\t{HOME}/Library/Caches/pip
1000\t{HOME}/Library/Caches
5000\t{HOME}/Library
"""
DU_ERR = f"""du: {HOME}/Library/Mail: Operation not permitted
du: {HOME}/Library/Caches/x: No such file or directory
"""


def test_parse_du_reads_sizes_and_denied_paths():
    tree = parse_du(DU_OUT, DU_ERR)
    assert tree.sizes[f"{HOME}/Library"] == 5000 * 1024
    assert tree.denied == [f"{HOME}/Library/Mail"]
    assert tree.is_partial(f"{HOME}/Library")
    assert not tree.is_partial(f"{HOME}/Library/Caches")


def test_children_are_direct_only():
    tree = parse_du(DU_OUT, "")
    assert set(tree.children(f"{HOME}/Library")) == {f"{HOME}/Library/Caches"}
    assert len(tree.children(f"{HOME}/Library/Caches")) == 2


def test_human_uses_decimal_units_like_finder():
    assert human(1_500_000_000) == "1.5 GB"
    assert human(250_000_000) == "250 MB"
    assert human(None) == "غير معروف"


def test_firmlinked_paths_map_to_data_volume():
    assert to_data_path("/Library/Caches") == "/System/Volumes/Data/Library/Caches"
    assert to_data_path(f"{HOME}/x") == f"{HOME}/x"


def test_find_app_ignores_names_without_latin_letters():
    apps = [{"name": "لوحة التحكم", "bundle_id": "com.example.panel", "path": "/Applications/x.app"},
            {"name": "Google Drive", "bundle_id": "com.google.drivefs", "path": "/Applications/y.app"}]
    assert system.find_app("Cursor", apps) is None
    assert system.find_app("Google", apps)["name"] == "Google Drive"
    assert system.find_app("com.google.drivefs.helper", apps)["name"] == "Google Drive"


def test_protected_apps_are_detected():
    assert protected_app(f"{HOME}/Library/Developer/Xcode/DerivedData") == "Xcode"
    assert protected_app(f"{HOME}/Library/Caches/JetBrains/PyCharm2026.2") == "PyCharm"
    assert protected_app(f"{HOME}/Library/Application Support/Claude/vm_bundles") == "Claude"
    assert protected_app(f"{HOME}/Library/Caches/com.google.Chrome") is None


def _scanner_with(findings, tree_out=DU_OUT):
    s = Scanner()
    s.tree = parse_du(tree_out, "")
    for f in findings:
        s._add(**f)
    return s


def test_safe_folder_excludes_protected_children_and_nested_findings():
    caches = f"{HOME}/Library/Caches"
    s = _scanner_with([
        dict(id="user-caches", title="c", path=caches, size=1000 * 1024, level=SAFE, category="caches",
             why="", effect=""),
        dict(id="pip-cache", title="p", path=f"{caches}/pip", size=300 * 1024, level=SAFE, category="caches",
             why="", effect="", mode="item"),
    ])
    s._apply_protection()
    s._dedupe()
    parent = s.findings[0]
    # 1000 total - 300 (pip, listed separately) - 100 (JetBrains, protected)
    assert parent.size == 600 * 1024
    assert f"{caches}/JetBrains" in parent.excluded
    assert f"{caches}/pip" in parent.excluded


def test_protected_findings_are_never_safe():
    s = _scanner_with([
        dict(id="x", title="x", path=f"{HOME}/Library/Caches/com.apple.dt.Xcode", size=10, level=SAFE,
             category="caches", why="", effect=""),
    ])
    s._apply_protection()
    assert s.findings[0].level == REVIEW
    assert s.findings[0].app == "Xcode"


def test_keep_parent_subtracts_reviewable_child():
    base = f"{HOME}/Library/Application Support/Claude"
    s = _scanner_with([
        dict(id="claude-data", title="d", path=base, size=12_000, level=KEEP, category="ai", why="", effect=""),
        dict(id="claude-vm", title="v", path=f"{base}/vm_bundles", size=10_000, level=REVIEW, category="ai",
             why="", effect="", mode="item"),
    ], tree_out="")
    s._dedupe()
    assert s.findings[0].size == 2_000
    assert s.findings[1].size == 10_000


def test_display_command_quotes_paths_with_spaces():
    f = Finding(id="a", title="a", path="/Users/x/Application Support/y", size=1, level=SAFE, category="c",
                why="", effect="", mode="item")
    assert display_command(f) == 'trash "/Users/x/Application Support/y"'


def test_report_is_rtl_and_escapes_file_names():
    finding = dict(id="large:x", title="<script>alert(1)</script>.mov", path=f"{HOME}/x.mov", size=2_000_000_000,
                   level=REVIEW, category="large", why="فيديو", effect="تأكد", app=None, note=None, admin=False,
                   partial=False, items=[], excluded=[], command='trash "x"')
    scan = {"created": "2026-09-29T15:00:00+03:00", "duration": 50, "version": "0.1.0",
            "access": {"full_disk": False, "admin": False, "terminal": "Terminal"},
            "disk": {"total": 245_000_000_000, "free": 50_000_000_000, "used": 195_000_000_000,
                     "volumes": [{"name": "Data", "role": "Data", "used": 150_000_000_000}]},
            "snapshots": [], "areas": [], "home_breakdown": [], "unexplained": 0,
            "findings": [finding], "totals": {SAFE: 0, REVIEW: 2_000_000_000, KEEP: 0},
            "warnings": [{"kind": "fda", "app": "Terminal"}]}
    html = report.render_html(scan)
    assert 'dir="rtl"' in html
    assert "<script>alert" not in html
    assert "&lt;script&gt;" in html
    assert "الوصول الكامل إلى القرص" in html


def test_compare_reports_growth_and_free_space():
    def scan(created, free, size):
        return {"created": created, "disk": {"free": free},
                "findings": [{"id": "a", "title": "A", "size": size, "level": SAFE}]}
    diff = store.compare(scan("2026-09-01T10:00:00+03:00", 50_000_000_000, 1_000_000_000),
                         scan("2026-09-08T10:00:00+03:00", 48_000_000_000, 3_000_000_000))
    assert diff["days"] == 7
    assert diff["free_delta"] == -2_000_000_000
    assert diff["grown"][0]["delta"] == 2_000_000_000


def test_display_command_matches_what_the_cleanup_does():
    def f(**kw):
        return Finding(id="a", title="a", path="/Users/old one", size=1, level=REVIEW, category="c", why="",
                       effect="", **kw)
    assert display_command(f(mode="item", admin=True)) == 'sudo rm -rf "/Users/old one"'
    assert display_command(f(mode="contents", admin=True)).startswith('sudo find "/Users/old one" -mindepth 1')
    items = [{"path": "/a/Cache", "size": 1}, {"path": "/a/GPUCache", "size": 1}]
    assert display_command(f(mode="items", items=items)) == 'trash "/a/Cache" "/a/GPUCache"'


def test_unique_ids_keeps_the_first_and_numbers_the_rest():
    assert unique_ids(["a", "b", "a", "a"]) == ["a", "b", "a#2", "a#3"]
    assert len(set(unique_ids(["a", "a", "a#2"]))) == 3


def _runtime(version="27.2", **kw):
    return {"platformIdentifier": "com.apple.platform.iphonesimulator", "version": version, "sizeBytes": 8_000_000_000,
            "state": "Ready", "runtimeIdentifier": "com.apple.CoreSimulator.SimRuntime.iOS-27-2", **kw}


def _runtimes(monkeypatch, data):
    monkeypatch.setattr(system, "run", lambda args, **kw: CmdResult(0, json.dumps(data), ""))
    return system.simulator_runtimes()


def test_a_simulator_system_listed_twice_by_xcode_is_counted_once(monkeypatch):
    special = "com.apple.CoreSimulator.SimRuntime.iOS-27-2-iPhone19-4"
    found = _runtimes(monkeypatch, {
        "UNUSABLE": _runtime(path="/assets/x", state="Unusable", runtimeIdentifier=special),
        "READY": _runtime(path="/assets/x", runtimeIdentifier=special),
        "PLAIN": _runtime(path="/images/y.dmg"),
    })
    assert {r["id"]: r["variant"] for r in found} == {"READY": "iPhone19,4", "PLAIN": ""}


def _runtime_findings(runtimes):
    s = Scanner()
    s._developer_findings({"runtimes": runtimes, "brew": None, "node": None, "unavailable_sims": 0})
    return s.findings


def test_simulator_systems_with_the_same_version_have_different_ids_and_names(monkeypatch):
    found = _runtimes(monkeypatch, {
        "A": _runtime(path="/a", build="24B1"),
        "B": _runtime(path="/b", build="24B2"),
        "C": _runtime(path="/c", build="24B3", runtimeIdentifier="com.apple.CoreSimulator.SimRuntime.iOS-27-2-iPhone19-4"),
        "D": _runtime("26.5", path="/d", build="23F7", runtimeIdentifier="com.apple.CoreSimulator.SimRuntime.iOS-26-5"),
    })
    findings = _runtime_findings(found)
    assert {f.id: f.title_en for f in findings} == {
        "sim-runtime:iOS-27.2-24B1": "iOS 27.2 simulator system (build 24B1)",
        "sim-runtime:iOS-27.2-24B2": "iOS 27.2 simulator system (build 24B2)",
        "sim-runtime:iOS-27.2-iPhone19,4": "iOS 27.2 simulator system (iPhone19,4)",
        "sim-runtime:iOS-26.5": "iOS 26.5 simulator system",  # nothing to tell apart: the id stays as before
    }
    assert len({f.title for f in findings}) == 4
