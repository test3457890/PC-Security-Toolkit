# Instructions for AI coding agents (ChatGPT / Codex and others)

Before any change, read `Docs/Master Build Plan.md` and follow it. It is the shared
rulebook for every AI that works on this repo (Claude, ChatGPT/Codex, Gemini).

Your current task, if you were given one, is in `Docs/Build Briefs/`.

Quick reminders:
- Work only on the phase you were given, on its own `build/...` branch.
- Defend, never attack back. Nothing leaves the PC. Nothing changes without a click.
- Never disable the services protected in `Engine/Network Guard.ps1`.
- Tests use fake data and never change the PC. Run them before you finish:
  `Tests/Watch Mode Tests.ps1`, `Tests/Network Rescue Tests.ps1`,
  `Tests/Guest Policy Tests.ps1`, and `python -m unittest discover -s Tests -p "test_*.py"`.
- Do not merge, force-push or push to `main`. The owner merges.
