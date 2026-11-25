import plistlib
from datetime import datetime, timedelta, timezone

from macclean import cli, watch
from macclean.rules import GB

NOW = datetime(2026, 10, 20, 12, 0, tzinfo=timezone.utc)


def test_alert_only_below_the_limit_and_once_a_day():
    below = 20 * GB
    assert not watch.should_alert(25 * GB, below, None, NOW)
    assert watch.should_alert(15 * GB, below, None, NOW)
    assert not watch.should_alert(15 * GB, below, (NOW - timedelta(hours=3)).isoformat(), NOW)
    assert watch.should_alert(15 * GB, below, (NOW - timedelta(hours=25)).isoformat(), NOW)


def test_check_alerts_then_waits_then_resets(tmp_path, monkeypatch):
    monkeypatch.setattr(watch, "STATE", tmp_path / "state.json")
    monkeypatch.setattr(watch, "settings", lambda: {"enabled": True, "below_gb": 20, "terminal": "Terminal"})
    alerts = []
    monkeypatch.setattr(watch, "alert", lambda free, terminal: alerts.append((free, terminal)))
    free = {"value": 10 * GB}
    monkeypatch.setattr(watch, "free_bytes", lambda: free["value"])

    assert watch.check(NOW) == "alerted"
    assert watch.check(NOW + timedelta(hours=1)) == "waiting"
    free["value"] = 30 * GB
    assert watch.check(NOW + timedelta(hours=2)) == "ok"
    free["value"] = 10 * GB
    assert watch.check(NOW + timedelta(hours=3)) == "alerted"
    assert alerts == [(10 * GB, "Terminal"), (10 * GB, "Terminal")]


def test_check_does_nothing_when_off(monkeypatch):
    monkeypatch.setattr(watch, "settings", lambda: {"enabled": False, "below_gb": 20, "terminal": "Terminal"})
    assert watch.check(NOW) == "off"


def test_launch_agent_runs_the_check_every_30_minutes():
    agent = plistlib.loads(plistlib.dumps(watch.launch_agent("/x/bin/python")))
    assert agent["Label"] == watch.LABEL
    assert agent["ProgramArguments"] == ["/x/bin/python", "-m", "macclean", "watch", "check"]
    assert agent["StartInterval"] == 1800


def test_scan_script_quotes_the_python_path():
    script = watch.scan_script('/Users/me/My "Tools"/python')
    assert script.startswith("#!/bin/zsh\n")
    assert '"/Users/me/My \\"Tools\\"/python" -m macclean scan --low-space' in script


def test_settings_survive_missing_or_broken_config(tmp_path, monkeypatch):
    monkeypatch.setattr(watch, "CONFIG", tmp_path / "config.json")
    assert watch.settings() == {"enabled": False, "below_gb": 20, "terminal": "Terminal"}
    (tmp_path / "config.json").write_text("{not json")
    assert watch.settings()["enabled"] is False


def test_watch_status_command(monkeypatch, tmp_path):
    monkeypatch.setattr(watch, "CONFIG", tmp_path / "config.json")
    monkeypatch.setattr(watch, "is_loaded", lambda: False)
    assert cli.main(["watch", "status"]) == 0
