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

## Canonical portfolio updater policy

This is an excluded special PowerShell-only project. Before updater-related work, authorized maintainers must consult `test3457890/update-program` (`README.md`, `profiles.json`, `docs/ROLLOUT.md`) and confirm the current exclusions. Preserve the native PowerShell adapter, signing and license restrictions; do not vendor the Python helper or add a Python runtime.

- This is a maintenance reference for ChatGPT, Codex, Claude, Gemini and other AI contributors, not a runtime dependency. Do not make the application fetch the private canonical repository, add startup checks, background network traffic, automatic installation or credentials.
- If authorized canonical access is unavailable, report the blocker; do not guess current profiles or bypass restrictions. Preserve existing project instructions, data, permissions, offline requirements and safety gates.
- Do not change updater code independently or silently replace a managed file. Use dedicated review branches, explicitly approved synchronization, diff review, project tests and required CI; never force-push or bypass release protections. Record the exact source revision, test results and outstanding checks in the existing AI handoff or review notes. Do not merge or release without applicable authorization.
