# Next steps for an independent reviewer

For ChatGPT, Codex or a person reviewing the QA campaign of issue #64. Branch: `build/qa-64-cross-platform`, based on main `4742407`.

Status: implemented and tested as described below, not reviewed by anyone else, not merged, not released. The repository owner decides about merging and releasing.

Recommendation: not ready for a production release. The reasons are the open points O01 to O05 and the manual tests that no machine could do.

## Read first

1. `AGENTS.md`, `Docs/Master Build Plan.md`, `SECURITY.md`.
2. [Defect register](Docs/Pre-Release%20QA/Defect%20Register.md): what was broken, what was fixed, what is open.
3. [Feature inventory](Docs/Pre-Release%20QA/Feature%20Inventory.md) and [Compatibility matrix](Docs/Pre-Release%20QA/Compatibility%20Matrix.md).
4. [Security and privacy audit](Docs/Pre-Release%20QA/Security%20and%20Privacy%20Audit.md).
5. [Test results](Docs/Pre-Release%20QA/Test%20Results.md), including how to use the monkey testers.
6. [Install and update validation](Docs/Pre-Release%20QA/Install%20and%20Update%20Validation.md) and [Manual test list](Docs/Pre-Release%20QA/Manual%20Test%20List.md).

## Repeat the checks

On Windows, from the repository folder. None of these changes the PC.

```
& "./Tests/Run All Checks.ps1"
python Tests/monkey_api.py --target owner --seed 101 102 --steps 300
python Tests/monkey_ui.py --target owner --seed 101 --seconds 60
```

On macOS or Linux:

```
python3 -m unittest discover -s Tests -p "test_*.py"
python3 Tests/unix_launcher_smoke.py
python3 Tests/monkey_api.py --target unix --seed 101 --steps 400
```

Use new seeds, so the review does not repeat the same path. Never set `PCST_DISPOSABLE_WINDOWS` on your own PC: it allows tests that change Windows.

## Review in this order

1. `Engine/Recovery.ps1`: what a snapshot may restore, and when it stops.
2. `Engine/Rescue Link.ps1`, `Engine/Honeypot Policy.ps1`, `Engine/Family Schedule.ps1` and the bedtime part of `Engine/Live Toolkit.html`: the folder lock for scripts that run as SYSTEM.
3. `Engine/Verified Run.ps1`: the text it refuses.
4. `Install-PC-Security-Toolkit.cmd`: what happens when an update fails at each step.
5. `Engine/Request Safety.ps1` and the changed routes in `Engine/Toolkit Server.ps1`.
6. `Tests/Owner Mock Layer.ps1`: does a stand-in hide a real problem? A test is only as good as its stand-in.
7. `Engine/Mac and Linux Server.py`: time limits and stopping.

Questions worth asking: Does any message still claim more than was done? Can a snapshot, settings file or folder prepared by a normal user influence something that runs as administrator? Does any action go online without saying so?

If you find a weakness that can be abused, follow `SECURITY.md` and do not describe it in a public comment.

## Overlap with other work

| Work | Overlap | Suggestion |
|---|---|---|
| PR #60 | Also adds `NEXT_STEPS.md` with other content | The owner chooses one, or renames one |
| PR #61 | `guest-checks.yml`, `CHANGELOG.md` | Keep both sides |
| PR #62 | `CHANGELOG.md`; it also changes the updater and installer files this branch left alone | Merge #62 on its own, then repeat the installer tests |
| PR #63 | None (`AGENTS.md`, `CLAUDE.md`) | |
| PRs #17 and #20 | None (documents) | |
| Issue #65, USB Peripheral Defense, Antigravity | No branch or pull request was visible on 2027-01-02, so overlap could not be checked | That work will probably touch `Toolkit Server.ps1`, `Live Toolkit.html` and `guest-checks.yml`, which this branch changes. Compare before merging either one |

## Left to do

1. Owner: decide how releases are signed and pinned (O01).
2. Owner or tester: the manual tests, beginning with Windows 10 and the Windows administrator prompt.
3. After PR #62: what the setup wizard and uninstaller do when a step fails (O03, O04), and an update over an older version. Silent installation and removal already pass on a hosted machine.
4. After issue #65 has a branch: run the monkey testers on the combined code.
5. Later: let the Owner server handle more than one request at a time (O06).
