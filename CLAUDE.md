# Instructions for Claude

Before any change, read `Docs/Master Build Plan.md` and follow it. It is the shared
rulebook for every AI that works on this repo (Claude, ChatGPT/Codex, Gemini).

Quick reminders:
- Work only on the phase you were given, on its own `build/...` branch.
- Defend, never attack back. Nothing leaves the PC. Nothing changes without a click.
- Never disable the services protected in `Engine/Network Guard.ps1`.
- Tests use fake data and never change the PC. Run them before you finish:
  `Tests/Watch Mode Tests.ps1`, `Tests/Network Rescue Tests.ps1`,
  `Tests/Guest Policy Tests.ps1`, and `python -m unittest discover -s Tests -p "test_*.py"`.
- Do not merge, force-push or push to `main`. The owner merges.

## Canonical portfolio updater policy

Read and follow the canonical portfolio updater policy in [AGENTS.md](AGENTS.md) before updater-related work. Preserve all existing project and handoff requirements.
