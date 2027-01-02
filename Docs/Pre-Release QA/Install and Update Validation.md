# Install and update validation

`Tests/test_setup_and_run_safety.py` runs the real one-file installer in a temporary user folder, with a local file in place of the download. `Tests/Installer Tests.ps1` checks the setup wizard's files. No production installation was touched.

| Case | Status | Result |
|---|---|---|
| First install with the one-file installer | VERIFIED | Works; the files are checked before they are put in place |
| Update keeps `Reports`, `Config` and `Logs` | VERIFIED | Works |
| Damaged package | VERIFIED | Refused; the old version stays |
| Update that fails halfway | VERIFIED | Was broken: the toolkit was gone. Now the old version and its data return |
| Update button in the Owner dashboard | VERIFIED | No longer replaces program files |
| Curated preview package | VERIFIED | Built and checked by the Guest safety checks |
| Portable folder on Windows, macOS and Linux | VERIFIED | The launcher starts a working server |
| Real download from GitHub | UNVERIFIED | The tests replace it |
| Setup wizard (`PC Security Toolkit Setup.exe`) | UNVERIFIED | Needs Inno Setup and a disposable PC |
| Uninstall | UNVERIFIED | Works on real Start menu and Startup folders, so it was not run |
| Windows 10 | UNVERIFIED | No machine available |
| Install or update on macOS and Linux | NOT APPLICABLE | There is no installer; people download and open the folder |

## Open points

- The one-file installer takes the newest `main` branch. The portfolio updater rules ask for reviewed, pinned versions (O01).
- PR #62 adds an update preview and a pinned signer. It changes the installer build, `Engine/Update Check.ps1`, the installer tests and `Docs/Install and Update.md`. This branch leaves those files alone.
- The wizard does not show a setup step that failed (O04), and the uninstaller always reports success (O03).
