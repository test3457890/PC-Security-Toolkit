# Build Brief: Phase 0, Safe install

**Builder:** ChatGPT (Codex) **Reviewer:** Claude
**Branch:** `build/phase0-installer`
**Folder:** `C:\Users\brett\Documents\GitHub\PCST-chatgpt` (its own git worktree; work only here)

Read `Docs/Master Build Plan.md` first. It wins if this brief disagrees with it.

## Goal
Family and friends install the toolkit with a normal setup wizard instead of extracting a
ZIP, and it lives in a folder malware running as the user cannot edit.

## Files you own (create or change only these)
- `Installer/PC Security Toolkit.iss` (Inno Setup script)
- `Installer/Install Steps.ps1` (the one-time admin setup run by the installer; later
  phases add steps to it, so make it a clear list of named steps, each with an Undo)
- `Installer/Uninstall Steps.ps1`
- `Engine/Update Check.ps1`
- `Tests/Installer Tests.ps1`
- `.github/workflows/build-installer.yml`
- `Docs/Install and Update.md`
- Small additions only to: `README.md` (an "Install" section), `CHANGELOG.md` (one entry)

Do not change any other file. If you think you must, stop and ask the owner.

## What to build
1. **Installer** (`PC Security Toolkit Setup.exe`, Inno Setup 6):
   - Installs to `{autopf}\PC Security Toolkit` (Program Files), per-machine, admin.
   - Copies the same files the Owner Mode launcher needs (see `START HERE Owner Mode Windows.bat`
     and `Build Preview.py` for what belongs in a package). Never ships `Reports/`,
     `Dist/`, `Tools/GeoIP/` data, `.git`, or test fixtures with real data.
   - Start menu shortcuts: Start Here, Watch Mode, Network Rescue, Recovery Mode.
   - Runs `Install Steps.ps1` once, elevated, at the end of install. For now it has no
     steps except writing an install record; later phases add theirs.
   - Uninstall runs `Uninstall Steps.ps1` and removes the folder. User data in
     `%LOCALAPPDATA%\PC Security Toolkit` is kept unless the user ticks "Remove my
     settings and logs".
2. **Build in CI** (`build-installer.yml`): on pull requests and manual runs, install Inno
   Setup on `windows-latest`, build the installer, write `SHA256SUMS.txt`, upload both as
   a workflow artifact. Pin actions by commit SHA like `guest-checks.yml` does.
   `permissions: contents: read`. A signing step exists but is skipped unless a
   `SIGNING_ENABLED` repository variable is `true`.
3. **Update check** (`Engine/Update Check.ps1`): reads the latest GitHub Release for this
   repo, compares versions, and if newer, **asks** the user. On yes, downloads the
   installer to a new temp folder, checks its SHA256 against the release's
   `SHA256SUMS.txt` (and its Authenticode signature when signing is on), and only then
   runs it. Refuses on any mismatch. No other network calls. Split pure logic (version
   compare, checksum-file parsing, decision) from the download so it can be tested.
4. **Tests** (`Tests/Installer Tests.ps1`): fake data only, no network, no install. Cover
   version compare, checksum parsing, mismatch refusal, and that the `.iss` file list
   excludes `Reports`, `Dist`, `.git` and `Tools\GeoIP`. Add it to `guest-checks.yml`.
5. **Docs** (`Docs/Install and Update.md`): plain words. Include what the SmartScreen
   warning looks like while the installer is unsigned, and what to do.

## Not allowed
- Do **not** publish a GitHub Release. `CONTRIBUTING.md` blocks public release archives
  until the owner resolves the license and bundled-binary questions.
- No auto-update without asking. No telemetry. No background admin service.
- Do not touch Watch Mode, Network Rescue or other `Engine/` files besides `Update Check.ps1`.

## Done when
- `Tests/Installer Tests.ps1` and all existing tests pass (see `AGENTS.md`).
- CI builds the installer artifact on your pull request.
- Installed on a Windows 11 VM: shortcuts work, files are in Program Files, a standard
  user cannot edit them, uninstall leaves nothing behind.
- Pull request opened against `main` with a summary, marked for Claude to review.
