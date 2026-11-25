import json
import plistlib
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

from macclean import cli, low_space_check, store, watch
from macclean.rules import GB
from macclean.util import CmdResult

NOW = datetime(2026, 10, 20, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """Settings, state and scripts in a temporary folder; launchctl and open are never really run."""
    monkeypatch.setattr(watch, "APP_DIR", tmp_path / "app")
    monkeypatch.setattr(watch, "LOGS_DIR", tmp_path / "logs")
    monkeypatch.setattr(store, "LOGS_DIR", tmp_path / "logs")
    monkeypatch.setattr(watch, "PLIST", tmp_path / "agents" / "x.plist")
    monkeypatch.setattr(watch, "run", lambda args, **kw: CmdResult(0, "", ""))
    monkeypatch.setattr(low_space_check, "_ok", lambda args, timeout: True)
    return tmp_path / "app"


def turn_on(folder, below=20):
    folder.mkdir(parents=True, exist_ok=True)
    watch._save_settings(enabled=True, below_gb=below)


def test_alert_only_below_the_limit_and_once_a_day():
    below = 20 * GB
    should_alert = low_space_check.should_alert
    assert not should_alert(25 * GB, below, None, NOW)
    assert should_alert(15 * GB, below, None, NOW)
    assert not should_alert(15 * GB, below, (NOW - timedelta(hours=3)).isoformat(), NOW)
    assert should_alert(15 * GB, below, (NOW - timedelta(hours=25)).isoformat(), NOW)


def test_check_alerts_then_waits_then_resets(folder, monkeypatch):
    turn_on(folder)
    alerts = []
    monkeypatch.setattr(low_space_check, "alert", lambda folder, cfg, free: alerts.append((free, cfg["terminal"])) or True)
    free = {"value": 10 * GB}
    monkeypatch.setattr(low_space_check, "free_bytes", lambda: free["value"])

    assert watch.check(NOW) == "alerted"
    assert watch.check(NOW + timedelta(hours=1)) == "waiting"
    free["value"] = 30 * GB
    assert watch.check(NOW + timedelta(hours=2)) == "ok"
    free["value"] = 10 * GB
    assert watch.check(NOW + timedelta(hours=3)) == "alerted"
    assert alerts == [(10 * GB, "Terminal"), (10 * GB, "Terminal")]


def test_an_alert_that_could_not_be_shown_is_tried_again(folder, monkeypatch):
    turn_on(folder)
    monkeypatch.setattr(low_space_check, "free_bytes", lambda: 1 * GB)
    monkeypatch.setattr(low_space_check, "_ok", lambda args, timeout: False)
    assert watch.check(NOW) == "failed"
    monkeypatch.setattr(low_space_check, "_ok", lambda args, timeout: True)
    assert watch.check(NOW + timedelta(minutes=30)) == "alerted"


def test_check_does_nothing_when_off(folder):
    assert watch.check(NOW) == "off"
    assert watch.last_check() is None


def test_the_background_job_needs_nothing_from_the_project_folder(folder):
    agent = plistlib.loads(plistlib.dumps(watch.launch_agent("/x/bin/python")))
    assert agent["Label"] == watch.LABEL and agent["StartInterval"] == 1800
    assert agent["ProgramArguments"] == ["/x/bin/python", "-I", "-S", str(folder / "low_space_check.py"), str(folder)]
    assert ".venv" not in watch.launch_agent()["ProgramArguments"][0]

    # Run the copied file exactly as macOS would: alone, outside the project.
    turn_on(folder, below=watch.MIN_GB)
    (folder / "config.json").write_text(json.dumps({"watch": {"enabled": True, "below_gb": 0}}))
    shutil.copyfile(low_space_check.__file__, folder / "low_space_check.py")
    r = subprocess.run([sys.executable, "-I", "-S", str(folder / "low_space_check.py"), str(folder)],
                       capture_output=True, text=True, cwd="/")
    assert r.returncode == 0 and r.stdout.strip().endswith(" ok"), r.stderr
    assert watch.last_check() is not None


def test_scan_script_quotes_the_python_path():
    script = watch.scan_script("/Users/me/My $(tools)/python")
    assert script.startswith("#!/bin/zsh\n")
    assert "'/Users/me/My $(tools)/python' -m macclean scan --low-space" in script


def test_settings_survive_missing_or_broken_config(folder):
    default = {"enabled": False, "below_gb": 20, "terminal": "Terminal"}
    assert watch.settings() == default
    folder.mkdir()
    for broken in ("{not json", "[1, 2]", '{"watch": 5}', '{"watch": {"below_gb": "many"}}'):
        (folder / "config.json").write_text(broken)
        assert watch.settings() == default, broken
        assert watch.check(NOW) == "off"


def launchctl(monkeypatch, printed, ok=True):
    monkeypatch.setattr(watch, "_wait_for_first_check", lambda: False)
    monkeypatch.setattr(watch, "run", lambda args, **kw: CmdResult(0 if ok or args[1] != "print" else 113, printed, ""))


def test_turning_on_is_undone_when_the_job_fails(folder, monkeypatch):
    for printed, ok in (("\tstate = not running\n\tlast exit code = 2\n", True), ("", False)):
        launchctl(monkeypatch, printed, ok)
        done, error = watch.enable(20)
        assert not done and "didn't work" in error
        assert not watch.settings()["enabled"] and not watch.PLIST.exists()


def test_a_busy_mac_is_not_a_failure(folder, monkeypatch, capsys):
    launchctl(monkeypatch, "\tstate = running\n\tpid = 4711\n\tlast exit code = (never exited)\n")
    assert cli.main(["watch", "on", "--below", "10"]) == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "hasn't finished yet" in out and "Couldn't" not in out
    assert watch.settings()["enabled"] and watch.PLIST.exists() and watch.is_starting()
    later = datetime.now().astimezone() + timedelta(hours=5)
    assert not watch.is_starting(later) and not watch.is_working(later)


def test_the_check_does_not_run_at_the_lowest_priority(folder):
    assert not {"ProcessType", "LowPriorityIO", "Nice"} & set(watch.launch_agent())


def test_turning_on_and_off(folder, monkeypatch):
    monkeypatch.setattr(watch, "_wait_for_first_check", lambda: True)
    assert watch.enable(30) == (True, "")
    assert watch.settings()["enabled"] and watch.settings()["below_gb"] == 30
    assert watch.PLIST.exists() and (folder / "low_space_check.py").exists()
    watch.disable()
    assert not watch.settings()["enabled"] and not watch.PLIST.exists()
    assert sorted(p.name for p in folder.iterdir()) == ["config.json"]


def test_on_is_only_claimed_when_the_job_really_ran_lately(folder):
    turn_on(folder)
    assert not watch.is_working(NOW)
    low_space_check.write_json(folder / "watch-state.json", {"last_check": (NOW - timedelta(minutes=20)).isoformat()})
    assert watch.is_working(NOW)
    assert not watch.is_working(NOW + timedelta(hours=5))


def test_silly_limits_are_refused(folder, capsys):
    for below in ("-5", "0", "nan", "99999"):
        assert cli.main(["watch", "on", "--below", below]) == 1
    assert "between 1 and 2000" in capsys.readouterr().out
    assert not watch.settings()["enabled"]


def test_watch_status_command(folder, capsys):
    assert cli.main(["watch", "status"]) == 0
    assert "OFF" in capsys.readouterr().out
