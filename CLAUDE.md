# macclean — notes for Claude Code

macOS disk space auditor and cleaner. Python 3.11+, `rich` and `textual`, managed with `uv`. Spec: [docs/SPEC.md](docs/SPEC.md). Status and decisions: [docs/PROGRESS.md](docs/PROGRESS.md).

- Talk to the owner in Arabic; code, comments and file names in English.
- Terminal output: short plain English only. macOS Terminal breaks Arabic, so all Arabic explanations go in the HTML report (`src/macclean/report.py`).
- Every item is explained twice: Arabic (`title`, `why`, `effect`) for the report and plain English (`en` in `rules.py`, `*_en` in `scanner.py`) for the terminal list (`browser.py`). Add both when adding an item.
- User-facing Arabic strings live in `rules.py`, `scanner.py` and `report.py`; English terminal strings in `ui.py`, `browser.py`, `cleaner.py` and `cli.py`. Keep them simple, with no jargon.
- Never classify Xcode, Claude or PyCharm data as "safe" (`rules.PROTECTED_APPS`).
- Scanning is read-only. Deletion (`cleaner.py`) needs per-item confirmation, prefers the Trash (`/usr/bin/trash`), checks every path again (`cleaner.check_path`), and records every action in the SQLite history (`store.py`) and the log file. Only commands in `cleaner.RUNNABLE` are ever run.
- Closing programs (`monitor.py` reads, `actions.py` acts): only the user's own processes, never 🔴 system ones; ask per program (protected apps twice), quit politely first (AppleScript, then SIGTERM), force only after asking and checking again, log to `actions.log`. Group and classify by the real path (`monitor.program_path`), never by the name `ps` shows; address apps by bundle id, never by name.
- Smart assistant (`assistant.py`): Claude sees metadata only, never file contents (so `file --mime-type`, not `file`), and nothing is sent before the user says so. `understand()` tells places from questions. The user's API key lives in the Keychain (`keychain.py`), never in a file, a command line or a log. Claude API when credentials exist, else `claude -p` with tools, skills and MCP off. Terminal answers in English; Arabic only in the browser page.
- Low-space alert (`watch.py`): a LaunchAgent runs a copy of `low_space_check.py` every 30 minutes and opens Terminal with `scan --low-space`. That file must stay standalone (standard library only): background jobs can't read the project on the Desktop.
- Tests: `uv run pytest`. Installed command: `uv tool install --editable .` → `macclean`.
