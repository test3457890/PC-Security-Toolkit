# PR #19 independent review packet

- **PR:** https://github.com/test3457890/PC-Security-Toolkit/pull/19 (draft, **not merged**)
- **Branch:** `feature/mobile-wearable-scanner`, based on `main` at 9923cba. It is separate from the security hardening PR #18.
- **Owner's rule:** no merge before this independent review. After a clean review, the owner has approved merging #18 and #19 to main and running a live test on an iPhone 6s.

Passing CI shows only the behaviours the tests check, on synthetic data. It does **not** show that the scanner finds real threats, or that it has no vulnerabilities.

## 1. What to review

| Area | Main files | What the change claims |
|---|---|---|
| Method registry | `Engine/mobile_scanner/methods.py` | Only three methods are enabled: the Android bug report file, the Wear OS bug report file, and iPhone/iPad backup description files. ADB, AndroidQF, Wear OS adb, iOS with MVT, Apple Watch and vendor exports raise `MethodDisabled` before consent is asked or any file is read. |
| Consent | `consent.py` | Typed answers are required before anything is opened: device user, self-made file, other data owners (all agreed), and I CONSENT. End of input or Ctrl+C counts as a refusal. Only booleans and a timestamp are recorded. |
| Hostile bug reports | `safeinput.py` | Read-only. The archive is read in memory and never extracted. Limits apply to the bytes actually produced (entries, text, total, ratio, line length). Unsafe names, links, encrypted entries and nested archives are ignored. The source is hashed before and after. |
| Android analysis | `bugreport.py`, `analysis.py` | Only an exact package or domain match is classed as Known, at high confidence. Behaviour findings are Suspicious at low confidence. A missing section or a missing indicator list makes the result "Scan incomplete". |
| iPhone/iPad reader | `ios_backup.py` | Opens only Info.plist, Manifest.plist and Status.plist: no Manifest.db, no backed-up files, no password, no decryption, no writes. Size limits apply, links are refused, and the files are hashed before and after. Device identifiers are masked. |
| Reports | `report.py`, `redact.py`, `storage.py` | Six classifications. Wording that overstates the result is blocked. Personal details are redacted. The output folder must be new or empty: 0700 on POSIX, `icacls /inheritance:r` (current user and SYSTEM) on Windows. Files are written with O_EXCL. Each report ends with "When you are done (remove or protect the files)". |
| Scan log | `runlog.py`, `cli.py` (`_Run`, `_internal_error`) | `scan.log` records steps, counts and errors with no personal data. Paths, the user name and redactor patterns are scrubbed, and absolute paths in error messages are masked. An unexpected error still leaves a log and a "Scan incomplete" report, and exits with code 5. |
| Indicators | `indicators.py` | Local STIX 2 files only, never downloaded. `app:id` and `domain-name:value` patterns. CC BY 4.0 attribution for Echap. |
| Guided menu | `cli.py` (`guided`) | Lists backups and asks for paths and optional indicator files. Reports go to `Reports\Phone check <date>`. |
| Dashboard | `Engine/Toolkit Server.ps1` (`/api/privacy-open` target `phone-check`, `/api/open` target `itunes`), `Engine/Live Toolkit.html` (📱 tab card) | Starts an existing Python 3 (the `py` launcher or a real `python.exe`, never the Microsoft Store shortcut), or opens python.org and installs nothing. Guest Mode is refused. |
| Guest boundary | `Tests/test_package_integration.py` | The Guest ZIP contains no mobile scanner files. |
| Docs | `Docs/Mobile and Wearable Scanner.md`, `Docs/Mobile and Wearable Scanner Assessment.md` (rev 4), `Docs/Phone Emergency Quick Card.md` | Licence reasoning (assessment 5.4), limitations, a live-test procedure, and a printable emergency card. |

## 2. Evidence

- Tests:
  - `Tests/test_mobile_scanner.py` (51 tests)
  - `Tests/test_mobile_ios_backup.py` (15 tests)
  - fixtures in `Tests/mobile_fixtures.py`

  They run in the `guest-http` job on Ubuntu, Windows and macOS.
- CI runs for each commit are on the PR's Checks tab.
- Apple licence evidence (assessment 5.4, revision 4):
  - https://support.apple.com/en-us/108353, 108967, 108796 and 108809
  - https://www.apple.com/legal/sla/docs/iTunesWindows.pdf
  - https://www.apple.com/legal/sla/docs/macOSTahoe.pdf

## 3. Testing limitations

- No real bug report and no real iPhone or iPad backup has been scanned. The parsers were written from documented layouts and validated only on synthetic fixtures.
- Real manufacturer variations and real Wear OS watches are untested.
- The dashboard button and the Python discovery on desktop Windows are untested. The server script was only parse-checked; CI does not click the button.
- The Windows ACL check ran on GitHub runners only.
- Redaction is pattern-based and may miss unusual formats.
- The FCC links on the emergency card could not be checked automatically, because the site refuses automated requests.

## 4. Open questions for the reviewer

1. **Apple licences.** Is the licence reading in assessment 5.4 sound? The iTunes for Windows and macOS licences restrict Apple's software, not third-party reading of backup files the user created. The **Apple Devices app licence was not found**.
2. **MVT License 1.1.** It is not used now. Should that stay true until a lawyer looks at it?
3. **Consent strength.** Consent cannot be proven technically. Is the typed-answer gate enough to reduce covert use?
4. **Same-user attacker.** Someone running as the same user can read the report folder and the backup. Is that acceptable for an Owner-only tool, given the "remove or protect" guidance?
5. **Guided menu input.** The guided menu takes pasted paths and does not resolve shortcuts or junctions on Windows. Can it be steered into reading something unexpected? (It reads only regular files or three named plist files, and only with consent.)

## 5. Prompt for the reviewer

> You are reviewing draft PR #19 of a PC security toolkit: an Owner-only, standard-library Python mobile and wearable scanner, plus a dashboard button. Treat it as untrusted code. Read the files in section 1 of `Docs/Review/PR19 Independent Review Packet.md` on branch `feature/mobile-wearable-scanner` and compare them with the claims in that table and in `Docs/Mobile and Wearable Scanner.md`. For each area:
> 1. Find ways a hostile bug report, a hostile backup folder or a hostile indicator file can cause:
>    - a crash that is not reported as "Scan incomplete"
>    - excessive memory or disk use
>    - a write outside the output folder
>    - reading files other than those claimed
>    - a misleading "No known indicators detected"
> 2. Check that no disabled method can be reached, and that nothing is read before consent.
> 3. Check that no personal identifier from the input can reach report.json, report.txt, scan.log or console output.
> 4. Check the dashboard launch path for command injection, a wrong Python being run, or reachability from Guest Mode.
> 5. Check the docs and the report wording for claims beyond what the code does, especially any implication that a device is clean.
> 6. Give an opinion on the open questions in section 4.
>
> Report each finding with file and line, severity, a concrete failure scenario and a suggested fix. Say clearly whether anything blocks merging.
