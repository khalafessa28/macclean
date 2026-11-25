import json
from types import SimpleNamespace

import pytest

from macclean import assistant, cli, report, ui
from macclean.rules import REVIEW, SAFE
from macclean.util import HOME, CmdResult


def test_paths_dragged_into_terminal_are_cleaned():
    assert assistant.clean_path("/Users/me/My\\ File\\ (1).pdf ") == "/Users/me/My File (1).pdf"
    assert assistant.clean_path("'/Users/me/a b'") == "/Users/me/a b"
    assert assistant.clean_path("~/Downloads/") == f"{HOME}/Downloads"


def test_known_rule_picks_most_specific_location_and_respects_protection():
    caches = assistant.known_rule(f"{HOME}/Library/Caches/com.spotify.client")
    assert caches["level"] == SAFE and not caches["exact"]
    jetbrains = assistant.known_rule(f"{HOME}/Library/Caches/JetBrains/PyCharm2026.2")
    assert jetbrains["level"] == REVIEW
    assert assistant.known_rule("/opt/something") is None


def test_owner_app_from_library_folders_and_bundles():
    apps = [{"name": "Spotify", "bundle_id": "com.spotify.client", "path": "/Applications/Spotify.app"}]
    support = f"{HOME}/Library/Application Support"
    assert assistant.owner_app(f"{support}/Spotify/Data", apps) == ("Spotify", True)
    assert assistant.owner_app(f"{HOME}/Library/Caches/com.spotify.client", apps) == ("Spotify", True)
    assert assistant.owner_app(f"{HOME}/Library/Preferences/com.apple.dock.plist", apps) == ("macOS", True)
    assert assistant.owner_app(f"{support}/OldThing", apps) == ("OldThing", False)
    assert assistant.owner_app("/Applications/Foo.app/Contents/Info.plist", apps) == ("Foo", True)


def test_file_facts_for_a_folder(tmp_path):
    (tmp_path / "big").mkdir()
    (tmp_path / "big" / "data.bin").write_bytes(b"x" * 200_000)
    (tmp_path / "small.txt").write_text("hi")
    facts = assistant.file_facts(str(tmp_path), apps=[])
    assert facts["kind"] == "folder" and facts["items"] == 2
    assert facts["size"] >= 200_000
    assert facts["largest"][0][0] == "big"
    labels = dict(assistant.fact_lines(facts))
    assert labels["What it is"] == "Folder with 2 items"


def test_file_facts_for_missing_path(tmp_path):
    facts = assistant.file_facts(str(tmp_path / "nope"), apps=[])
    assert facts["exists"] is False


def test_program_facts_lines():
    group = {"name": "Google Chrome", "path": "/Applications/Google Chrome.app", "bundle_id": "com.google.Chrome",
             "count": 23, "mem": 3 * 1024**3, "cpu": 15.0, "age": 2 * 86400, "kind": "app", "app": None,
             "title": "Google Chrome", "level": SAFE, "why": "x", "effect": "y", "tip": ""}
    lines = dict(assistant.fact_lines(assistant.program_facts(group)))
    assert lines["Program"] == "Google Chrome (23 processes)"
    assert lines["Memory"] == "3.0 GB"
    assert lines["Running for"] == "2 days"
    assert lines["Our rating"] == "Can close"


class FakeMessages:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def create(self, **kwargs):
        self.calls.append({**kwargs, "messages": list(kwargs["messages"])})
        return self.replies.pop(0)


def _reply(text, stop="end_turn"):
    return SimpleNamespace(stop_reason=stop, content=[SimpleNamespace(type="thinking", thinking=""),
                                                      SimpleNamespace(type="text", text=text)])


def test_api_chat_replays_history_unchanged_and_opts_into_fallbacks():
    fake = FakeMessages([_reply("first"), _reply("second")])
    chat = assistant.ApiChat(client=SimpleNamespace(beta=SimpleNamespace(messages=fake)))
    assert chat.send("q1") == "first"
    assert chat.send("q2") == "second"
    first, second = fake.calls
    assert first["model"] == "claude-opus-5-5"
    assert first["fallbacks"] == "default" and first["betas"] == ["server-side-fallback-2026-07-01"]
    assert first["system"] == second["system"]
    # The second request starts with exactly what the first one sent, then the full reply.
    assert second["messages"][:1] == first["messages"]
    assert second["messages"][1]["content"] is not None and len(second["messages"][1]["content"]) == 2
    assert second["messages"][2] == {"role": "user", "content": "q2"}


def test_api_chat_refusal_leaves_history_clean():
    fake = FakeMessages([_reply("", stop="refusal"), _reply("ok")])
    chat = assistant.ApiChat(client=SimpleNamespace(beta=SimpleNamespace(messages=fake)))
    with pytest.raises(assistant.AssistantError):
        chat.send("q1")
    assert chat.messages == []
    assert chat.send("q2") == "ok"


def test_claude_code_chat_runs_without_tools_and_resends_history(tmp_path):
    calls = []

    def runner(args, **kw):
        calls.append((args, kw))
        return CmdResult(0, json.dumps({"is_error": False, "result": f"answer {len(calls)}"}), "")

    chat = assistant.ClaudeCodeChat("/bin/claude", runner=runner)
    chat.workdir = tmp_path
    assert chat.send("first question") == "answer 1"
    assert chat.send("second question") == "answer 2"
    args, kw = calls[0]
    assert args[args.index("--tools") + 1] == ""
    assert "--no-session-persistence" in args and "--strict-mcp-config" in args
    assert kw["input"] == "first question" and kw["cwd"] == str(tmp_path)
    second_input = calls[1][1]["input"]
    assert "first question" in second_input and "answer 1" in second_input
    assert second_input.endswith("My next message: second question")


def test_claude_code_chat_errors_are_plain_sentences(tmp_path):
    chat = assistant.ClaudeCodeChat("/bin/claude", runner=lambda a, **k: CmdResult(1, "", "Not logged in\n"))
    chat.workdir = tmp_path
    with pytest.raises(assistant.AssistantError, match="Not logged in"):
        chat.send("q")
    chat.runner = lambda a, **k: CmdResult(0, json.dumps({"is_error": True, "result": "Invalid API key"}), "")
    with pytest.raises(assistant.AssistantError, match="Invalid API key"):
        chat.send("q")


def test_conversation_sends_facts_only_once():
    sent = []
    chat = SimpleNamespace(send=lambda text: sent.append(text) or "ok", label="test")
    facts = {"subject": "file", "path": "/tmp/x", "name": "x", "exists": True, "kind": "file", "size": 10}
    convo = assistant.Conversation(facts, chat)
    convo.ask()
    convo.ask("and then?")
    assert "Location: /tmp/x" in sent[0] and assistant.FIRST_QUESTION["file"] in sent[0]
    assert sent[1] == "and then?"


def test_answer_page_renders_lists_and_escapes(tmp_path):
    facts = {"subject": "file", "path": f"{HOME}/<b>.txt", "name": "<b>.txt", "exists": True, "kind": "file",
             "size": 10, "known": None}
    html = report.render_answer_html(facts, "فقرة أولى\n- نقطة <i>\n- نقطة ثانية", "Claude Code",
                                     "2026-10-20T14:00:00+03:00")
    assert 'dir="rtl"' in html and "<ul><li>نقطة &lt;i&gt;</li>" in html
    assert "<b>.txt" not in html
    off = report.render_answer_html(facts, None, None, "2026-10-20T14:00:00+03:00")
    assert "ANTHROPIC_API_KEY" in off


def test_open_chat_prefers_api_then_claude_code(monkeypatch):
    monkeypatch.setattr(assistant, "has_api_credentials", lambda: False)
    monkeypatch.setattr(assistant, "find_claude_code", lambda: "/usr/local/bin/claude")
    assert isinstance(assistant.open_chat(), assistant.ClaudeCodeChat)
    monkeypatch.setattr(assistant, "find_claude_code", lambda: None)
    assert assistant.open_chat() is None
    monkeypatch.setattr(assistant, "has_api_credentials", lambda: True)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    assert isinstance(assistant.open_chat(), assistant.ApiChat)


def test_nothing_from_inside_a_file_is_ever_sent(tmp_path):
    script = tmp_path / "script"
    script.write_text("#!/usr/bin/env -S python3 --token=SECRET-IN-THE-FILE\nprint(1)\n")
    facts = assistant.file_facts(str(script), apps=[])
    assert "SECRET" not in assistant.facts_message(facts, "q")
    assert dict(assistant.fact_lines(facts))["File type"].startswith("text/")


def test_links_do_not_reveal_the_home_folder_name(tmp_path):
    link = tmp_path / "link"
    link.symlink_to(f"{HOME}/Documents")
    facts = assistant.file_facts(str(link), apps=[])
    assert dict(assistant.fact_lines(facts))["Points to"] == "~/Documents"


@pytest.fixture
def asking(monkeypatch):
    """explain() with a fake Claude. Returns (what was sent, a function to run it with typed answers)."""
    sent = []
    chat = SimpleNamespace(send=lambda text: sent.append(text) or "ok", label="test")
    monkeypatch.setattr(assistant, "open_chat", lambda: chat)
    facts = {"subject": "file", "path": "/tmp/x", "name": "x", "exists": True, "kind": "file", "size": 10}

    def go(*typed, interactive=True):
        answers = iter(typed)
        monkeypatch.setattr(cli, "interactive", lambda: interactive)
        monkeypatch.setattr(ui, "ask", lambda prompt, digits=True: next(answers))
        cli.explain(facts)
    return sent, go


def test_enter_without_a_question_sends_nothing(asking, capsys):
    sent, go = asking
    go("")
    go(interactive=False)
    assert sent == []
    assert "Nothing was sent" in capsys.readouterr().out


def test_a_question_mark_asks_for_the_general_explanation(asking):
    sent, go = asking
    go("؟", "and is it old?", "")
    assert assistant.FIRST_QUESTION["file"] in sent[0] and sent[1] == "and is it old?"
