import json
from types import SimpleNamespace

import pytest

from macclean import assistant, cli, keychain, report, ui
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
    with pytest.raises(assistant.AssistantError, match="isn't signed in"):
        chat.send("q")
    expired = "Failed to authenticate: OAuth session expired and could not be refreshed"
    chat.runner = lambda a, **k: CmdResult(1, json.dumps({"is_error": True, "result": expired}), "")
    with pytest.raises(assistant.AssistantError, match="claude auth login"):
        chat.send("q")
    assert chat.history == []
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
    assert "macclean key set" in off


def test_open_chat_prefers_api_then_claude_code(monkeypatch):
    monkeypatch.setattr(keychain, "get", lambda: None)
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


# --- what was typed: a place, a question, or both ----------------------------------------------

def test_questions_are_not_taken_for_places(tmp_path):
    for question in ("open Projects folder?", "how many folder i have in computer ?", "كم مجلد عندي؟", "what's big"):
        assert assistant.understand(question) == (None, question)
    assert assistant.understand("") == (None, None)
    place = tmp_path / "My Files"
    place.mkdir()
    escaped = str(place).replace(" ", "\\ ")
    assert assistant.understand(str(place)) == (str(place), None)
    assert assistant.understand(escaped) == (str(place), None)
    assert assistant.understand(f"{escaped} what is this?") == (str(place), "what is this?")
    assert assistant.understand(f"what's in {tmp_path}?") == (str(tmp_path), "what's in")
    assert assistant.understand("/no/such/place") == ("/no/such/place", None)


def test_names_are_picked_out_of_a_question():
    assert assistant.names_in("open Projects folder?") == ["Projects"]
    assert assistant.names_in("how many folder i have in computer ?") == []
    assert assistant.names_in("where is Mac Cleaning?")[0] == "Mac Cleaning"
    assert assistant.names_in("What is using space on my Mac?") == []
    assert assistant.names_in('is "Old Photos 2019" safe to delete?')[0] == "Old Photos 2019"
    assert assistant.names_in("افتح مجلد Projects") == ["Projects"]


def test_finding_by_name_stays_on_this_mac_and_skips_hidden_places(monkeypatch):
    calls = []
    found = [f"{HOME}/Desktop/Files/Projects", f"{HOME}/Library/Projects", f"{HOME}/.cache/Projects", f"{HOME}/Projects"]

    def run(args, **kw):
        calls.append(args)
        return CmdResult(0, "\0".join(found) + "\0", "")

    monkeypatch.setattr(assistant, "run", run)
    assert assistant.find_by_name('open "Pro*j\\ects" folder') == [f"{HOME}/Projects", f"{HOME}/Desktop/Files/Projects"]
    assert all(c[0] == "mdfind" for c in calls)
    assert calls[0][-1] == 'kMDItemFSName == "Projects"cd'


def test_counting_folders(tmp_path, monkeypatch):
    for d in ("Desktop/a/b", "Desktop/c", "Desktop/.hidden/x", "Documents/App.app/Contents"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "Desktop/a/file.txt").write_text("x")
    monkeypatch.setattr(assistant, "HOME", str(tmp_path))
    counts = assistant.count_folders()
    assert counts["complete"] and counts["folders"] == 3 and counts["files"] == 1
    assert counts["places"] == {"Desktop": [2, 3], "Documents": [0, 0]}
    assert not assistant.count_folders(seconds=-1)["complete"]


MAC = {"subject": "mac", "name": "Mac", "path": "/", "known": None, "total": 245_000_000_000, "free": 15_400_000_000,
       "counts": {"folders": 1234, "files": 5678, "complete": True, "places": {"Desktop": [2, 900]}},
       "scan_date": "2026-11-24T00:19:28+03:00", "totals": {SAFE: 800_000_000, REVIEW: 85_000_000_000},
       "biggest": [["iPhone support files", 14_900_000_000, REVIEW]]}


def test_a_question_about_the_mac_is_answered_from_facts_after_a_yes(monkeypatch, capsys):
    sent = []
    monkeypatch.setattr(assistant, "open_chat", lambda: SimpleNamespace(send=lambda t: sent.append(t) or "ok", label="test"))
    monkeypatch.setattr(assistant, "find_by_name", lambda q: [])
    monkeypatch.setattr(assistant, "mac_facts", lambda scan: MAC)
    monkeypatch.setattr(cli.store, "latest_scans", lambda n: [])
    monkeypatch.setattr(cli, "interactive", lambda: True)
    typed = iter(["how many folder i have in computer ?", "", "how many folder i have in computer ?"])
    monkeypatch.setattr(ui, "ask", lambda prompt, digits=True: next(typed, ""))
    monkeypatch.setattr(ui, "ask_yes_no", lambda *a, **kw: True)
    assert cli.cmd_ask() == 0
    assert "1,234 folders" in sent[0] and "how many folder i have in computer ?" in sent[0]
    out = capsys.readouterr().out
    assert "1,234 folders" in out and "can't find" not in out

    monkeypatch.setattr(ui, "ask_yes_no", lambda *a, **kw: False)
    assert cli.cmd_ask() == 0
    assert len(sent) == 1


def test_a_named_folder_is_offered_and_opened_without_sending_anything(monkeypatch, capsys):
    folder = f"{HOME}/Desktop/Files/Projects"
    opened = []
    monkeypatch.setattr(assistant, "find_by_name", lambda q: [folder])
    monkeypatch.setattr(assistant, "open_chat", lambda: pytest.fail("nothing should be sent"))
    monkeypatch.setattr(cli, "open_in_finder", opened.append)
    monkeypatch.setattr(cli, "interactive", lambda: True)
    typed = iter(["open Projects folder?", "9", "o1"])
    monkeypatch.setattr(ui, "ask", lambda prompt, digits=True: next(typed))
    assert cli.cmd_ask() == 0
    assert opened == [folder] and "~/Desktop/Files/Projects" in capsys.readouterr().out


def test_opening_never_starts_an_app(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(cli.subprocess, "run", lambda args, **kw: calls.append(args))
    (tmp_path / "Tool.app").mkdir()
    (tmp_path / "file.sh").write_text("x")
    for path in (tmp_path, tmp_path / "Tool.app", tmp_path / "file.sh"):
        cli.open_in_finder(str(path))
    assert [c[1] for c in calls] == [str(tmp_path) if not tmp_path.suffix else "-R", "-R", "-R"]


def test_the_answer_page_about_the_mac(tmp_path):
    html = report.render_answer_html(MAC, "جواب", "Claude Code", "2026-11-25T10:00:00+03:00")
    assert "إجابات عن جهازك" in html and "1,234 مجلد" in html and "سطح المكتب" in html


def test_a_signed_out_claude_code_is_said_before_asking_anything(monkeypatch, capsys):
    monkeypatch.setattr(assistant, "open_chat", lambda: assistant.ClaudeCodeChat("/bin/claude"))
    monkeypatch.setattr(assistant, "run", lambda args, **kw: CmdResult(1, '{"loggedIn": false}', ""))
    monkeypatch.setattr(cli, "interactive", lambda: True)
    monkeypatch.setattr(ui, "ask_yes_no", lambda *a, **kw: pytest.fail("asked although it can't answer"))
    monkeypatch.setattr(ui, "ask", lambda *a, **kw: pytest.fail("asked although it can't answer"))
    cli.explain(MAC, "how many folders?")
    out = " ".join(capsys.readouterr().out.split())
    assert "claude auth login" in out and "Nothing was sent" in out
    ui.assistant_status("Claude Code", False, assistant.claude_code_signed_in("/bin/claude"))
    out = " ".join(capsys.readouterr().out.split())
    assert "don't work yet" in out and "isn't required" not in out

    for printed, expected in (('{"loggedIn": true}', True), ("unknown command", None), ("[]", None)):
        monkeypatch.setattr(assistant, "run", lambda args, printed=printed, **kw: CmdResult(0, printed, ""))
        assert assistant.claude_code_signed_in("/bin/claude") is expected


def test_no_page_opens_when_there_is_no_answer(monkeypatch, capsys):
    def fail(text):
        raise assistant.AssistantError("no answer today")

    monkeypatch.setattr(report, "open_report", lambda path: pytest.fail("an empty page was opened"))
    cli._arabic_page(assistant.Conversation(MAC, SimpleNamespace(send=fail, label="test")))
    assert "no answer today" in capsys.readouterr().out


# --- the user's own API key -----------------------------------------------------------------------

KEY = "sk-ant-api03-" + "x" * 40


def test_the_key_goes_to_the_keychain_and_never_into_a_command(monkeypatch):
    calls, saved = [], {}

    def run(args, timeout=None, input=None):
        calls.append(args)
        if input:
            saved["key"] = input.split()[-1]
        return CmdResult(0, saved.get("key", "") + "\n", "")

    monkeypatch.setattr(keychain, "run", run)
    assert keychain.save(KEY) and keychain.get() == KEY
    assert not any(KEY in part for args in calls for part in args)
    for bad in ("", "hello", "sk-ant-short", KEY + " -x", KEY + "\nhelp"):
        assert not keychain.save(bad)


def test_typing_the_key_shows_nothing_and_says_what_is_next(monkeypatch, capsys):
    state = {}
    monkeypatch.setattr(keychain, "save", lambda k: state.update(key=k) or True)
    monkeypatch.setattr(keychain, "exists", lambda: "key" in state)
    monkeypatch.setattr(assistant, "api_library_installed", lambda: False)
    monkeypatch.setattr(assistant, "find_claude_code", lambda: "/bin/claude")
    monkeypatch.setattr(cli, "interactive", lambda: True)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "wrong")
    assert cli.main(["key", "set"]) == 1 and state == {}
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: f" {KEY} ")
    assert cli.main(["key", "set"]) == 0 and state == {"key": KEY}
    out = capsys.readouterr().out
    assert KEY not in out and "uv tool install" in out.replace("\n", " ") and "Claude Code" in out


def test_long_lines_keep_their_place_when_they_wrap(capsys):
    ui.say("  " + "word " * 40)
    assert all(line.startswith("  ") for line in capsys.readouterr().out.splitlines())


def test_the_key_is_found_in_whatever_was_pasted():
    for pasted in (KEY, f'  "{KEY}" ', f'export ANTHROPIC_API_KEY="{KEY}"', f"\x1b[200~{KEY}\x1b[201~", f"\u200f{KEY}\u200f"):
        assert keychain.find_in(pasted) == KEY
    assert keychain.find_in("hello") is None


def test_a_key_typed_in_the_command_is_never_shown_or_used(monkeypatch, capsys):
    saved = []
    monkeypatch.setattr(keychain, "save", lambda k: saved.append(k) or True)
    monkeypatch.setattr(keychain, "exists", lambda: False)
    monkeypatch.setattr(assistant, "find_claude_code", lambda: None)
    monkeypatch.setattr(cli, "interactive", lambda: True)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "")
    for argv in (["key", "set", KEY], ["key", KEY], ["key", "set", f"\u200f{KEY}"]):
        assert cli.main(argv) == 0
    out, err = capsys.readouterr()
    assert KEY not in out + err and "history" in out and saved == []


def test_a_wrong_paste_can_be_tried_again(monkeypatch, capsys):
    saved = []
    monkeypatch.setattr(keychain, "save", lambda k: saved.append(k) or True)
    monkeypatch.setattr(keychain, "exists", lambda: bool(saved))
    monkeypatch.setattr(assistant, "api_library_installed", lambda: False)
    monkeypatch.setattr(assistant, "find_claude_code", lambda: None)
    monkeypatch.setattr(cli, "interactive", lambda: True)
    typed = iter(["hello", f" {KEY} "])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(typed))
    assert cli.main(["key", "set"]) == 0
    assert saved == [KEY] and "I got 5 characters" in capsys.readouterr().out


def test_invisible_characters_after_a_command_are_ignored(monkeypatch, capsys):
    monkeypatch.setattr(keychain, "exists", lambda: False)
    monkeypatch.setattr(assistant, "find_claude_code", lambda: None)
    assert cli.main(["key", "status", "\u200f", "\u00a0"]) == 0
    assert cli.main(["key", "somewhere"]) == 1
    assert "macclean key set" in capsys.readouterr().out
