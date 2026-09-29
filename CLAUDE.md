# macclean — notes for Claude Code

macOS disk space auditor. Python 3.11+, `rich`, managed with `uv`. Spec: [docs/SPEC.md](docs/SPEC.md). Status and decisions: [docs/PROGRESS.md](docs/PROGRESS.md).

- Talk to the owner in Arabic; code, comments and file names in English.
- Terminal output: short plain English only. macOS Terminal breaks Arabic, so all Arabic explanations go in the HTML report (`src/macclean/report.py`).
- User-facing Arabic strings live in `rules.py`, `scanner.py` and `report.py`. Keep them simple, with no jargon.
- Never classify Xcode, Claude or PyCharm data as "safe" (`rules.PROTECTED_APPS`).
- Scanning is read-only. Deletion (next stage) needs per-item confirmation, prefers the Trash (`/usr/bin/trash`), and logs every action.
- Tests: `uv run pytest`. Installed command: `uv tool install --editable .` → `macclean`.
