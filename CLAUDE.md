# macclean — notes for Claude Code

macOS disk space auditor. Python 3.11+, `rich`, managed with `uv`. Spec: [docs/SPEC.md](docs/SPEC.md). Status and decisions: [docs/PROGRESS.md](docs/PROGRESS.md).

- Talk to the owner in Arabic; code, comments and file names in English.
- Terminal output: short plain English only. macOS Terminal breaks Arabic, so all Arabic explanations go in the HTML report (`src/macclean/report.py`).
- User-facing Arabic strings live in `rules.py`, `scanner.py` and `report.py`. Keep them simple, with no jargon.
- Never classify Xcode, Claude or PyCharm data as "safe" (`rules.PROTECTED_APPS`).
- Scanning is read-only. Deletion (next stage) needs per-item confirmation, prefers the Trash (`/usr/bin/trash`), and logs every action.
- Closing programs (`monitor.py` reads, `actions.py` acts): only the user's own processes, never 🔴 system ones; ask per program (protected apps twice), quit politely first (AppleScript, then SIGTERM), force only after asking, log to `actions.log`.
- Smart assistant (`assistant.py`): Claude sees metadata only, never file contents. Claude API when credentials exist, else `claude -p` with tools, skills and MCP off. Terminal answers in English; Arabic only in the browser page.
- Low-space alert (`watch.py`): a LaunchAgent runs `python -m macclean watch check` every 30 minutes and opens Terminal with `scan --low-space`.
- Tests: `uv run pytest`. Installed command: `uv tool install --editable .` → `macclean`.
