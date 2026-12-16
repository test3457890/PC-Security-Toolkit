# PR #19 independent review packet

- **PR:** https://github.com/test3457890/PC-Security-Toolkit/pull/19 (draft, **not merged**)
- **Branch:** `feature/mobile-wearable-scanner`, based on `main` at 9923cba. It is separate from the security hardening PR #18.
- **Owner's rule:** no merge before this independent review. After a clean review, the owner has approved merging #18 and #19 to main and running a live test on an iPhone 6s.

- **Revision for review:** `46dd5aa` (code). It contains `f492fb9` (fixes for the independent review of `92006bc`; see section 0) plus follow-ups found by CI:
  - `415256c`: a bug report file reached through a link, junction or reparse point is refused too.
  - `297d39c`: the BitLocker status is read once per drive with a 20 s timeout (the Windows job had stalled).
  - `aaa4602`: ACL entries other than the user and SYSTEM are removed before the read-back. Python 3.13+ adds SYSTEM, Administrators and OWNER RIGHTS entries for mode 0o700, and the read-back correctly refused those folders.
  - `46dd5aa`: root-owned system links directly under `/` (macOS `/var`) are accepted; any other link is still refused.
- **CI at 46dd5aa:** every job passed: guest-http on Ubuntu, Windows and macOS; powershell-policy; windows-integration; chromium-extension; preview-package; CodeQL. On the Windows runner, 164 tests ran (7 skipped) with the real DPAPI, ACL read-back and BitLocker-detection code. The runner's BitLocker is off, so the DPAPI path was the one exercised.

Passing CI shows only the behaviours the tests check, on synthetic data. It does **not** show that the scanner finds real threats, or that it has no vulnerabilities.

## 0. Response to the review of 92006bc

Every item has a regression test class in `Tests/test_mobile_review_fixes.py`, named after the item.

| # | Finding | Fix | Tests | Residual / not done |
|---|---|---|---|---|
| 1 | Legacy routes bypass the new architecture | `$legacyMobileRoutesEnabled = $false` in `Toolkit Server.ps1`; each of `/api/mobile-scan`, `/api/android-uninstall`, `/api/apple-action`, `/api/apple-spyware-check`, `/api/android-spyware-check` returns a refusal as its first statement. The dashboard functions return early behind `LEGACY_MOBILE_DISABLED = true`. Code kept for review. | `LegacyRoutesDisabledTests` (static) | Routes were not exercised over HTTP on Windows; the checks are static. The `/api/open` helpers that only open web pages or create empty Tools folders (`platform-tools`, `androidqf`, `android-tools`, `ipad-tools`) were left as they are. |
| 2 | Backup metadata read before consent | `ios-list` and the guided iPhone path call `consent.obtain(kind="ios-list")` before any `listdir` or plist read; the guided path passes the same consent record to the scan (asked once). | `ConsentBeforeAnyBackupReadTests` (reads are mocked to fail; refusal must not reach them) | `ios-list` still prints each backup's folder path (contains the UDID) on the console after consent, because the user needs it for `--backup`. |
| 3 | Folder permissions are not encryption; unsafe paths; unverified ACL | `storage.py` rewritten: BitLocker "protection on" (shell property, no admin) or per-file DPAPI (`CryptProtectData`, round-trip verified, `.protected` files, new `view` command), FileVault on macOS, otherwise refused. Path checked before creation: UNC/`\\?\`, ADS, network drives (`GetDriveTypeW`), links/junctions/reparse points on any component, cloud-synced folders, source folders. ACL read back with `Get-Acl` (SIDs) and verified: protected, only user SID and SYSTEM, none inherited. | `StorageTests` (Windows-only tests for ACL read-back, extra ACE refusal, DPAPI) | DPAPI protects against other accounts and offline copies, not same-user malware. BitLocker detection relies on the shell property value `1`; not tested on a BitLocker-enabled machine (runners have BitLocker off, so CI exercises DPAPI). A dedicated AES-256-GCM / per-case key design is in PR #20 for separate review. |
| 4 | Free-text exception logging leaked a personal name | `runlog.py` rewritten: allowlisted events and fields only; values limited to short tokens (`[withheld]` otherwise); errors log only a standard exception type name (else `Other`) and scanner-internal file/line/function. No messages or tracebacks. User-facing text no longer advises sending the log. | `StructuredLogTests` (personal name in exception message and in a custom exception type name; free text; unknown events; doc/source wording) | Token-shaped data (for example a one-word name in a field that accepts tokens) could still pass the value check; fields that carry input data are format-validated at the source (item 5). |
| 5 | Unvalidated metadata reached report.json | New `validate.py`: iOS product type, version, build; Android manufacturer (known list), model (model-code shape with a digit), release, patch date, boot state. Invalid values are withheld and noted; the raw value is added to the redactor. Indicator lists are named by source, not file name; threat names limited to plain text. | `MetadataValidationTests` (reviewer's Build Version case, product/version, Android model/version, indicator file and threat names) | A personal name that looks like a model code (letters plus a digit) would pass the Android model check. |
| 6 | Empty or unsupported-only indicator lists gave "No known indicators" | `indicators.applicable()`; Android needs app or domain indicators, iOS needs app indicators. Otherwise a "Scan incomplete" finding and no NONE_KNOWN. | `IndicatorApplicabilityTests` | — |
| 7 | `example.com` extracted from `example.com.evil.test` | `DOMAIN_RE` now matches whole host names (any TLD; not followed by another label). `indicators.domain_matches()` compares on label boundaries: exact match is Known; subdomain is Suspicious (medium). STIX: only `=` comparisons on `app:id` / `domain-name:value` joined by `OR` (full-pattern grammar); anything else, or any non-`stix` pattern type, is "not applicable". | `DomainMatchingTests` | Subdomain-as-review is a judgement call (MVT treats subdomains as matches); see question 6. |
| 8 | Output folder created inside a backup before refusal | `storage.check_output_path()` runs before the source is read and before anything is created, with the backup folder and the standard backup roots as forbidden parents. | `OutputPathOrderTests` | — |
| 9 | Python discovery could be steered | `Find-TrustedPython`: PEP 514 registry entries only (HKLM, WOW6432Node, HKCU), 3.9+, no WindowsApps/UNC/reparse points, valid Authenticode signature with `O=Python Software Foundation`. No PATH, `py` launcher or `py.ini`. Launch: `python -I -B Engine\run_mobile_scanner.py guided --pause`; the launcher refuses without `-I`, sets its own import path and checks where the package loaded from. | `PythonDiscoveryTests` (static checks; launcher run with a planted `mobile_scanner` on `PYTHONPATH` and in the current folder) | `Find-TrustedPython` has not been executed on a desktop with python.org Python; GitHub's runner Python is not installed that way. An HKCU registry entry is user-writable, but only points to a file that must still carry a valid PSF signature. |
| 10 | Memory, interruption, partial writes, crash recovery | Report files are staged as `.<name>.partial` (O_EXCL, fsync) and renamed only when all are written; failures discard staged files. Ctrl+C/EOF during any scan leaves a "Scan incomplete" report (exit 2). Domain collection capped (200,000) and reported as incomplete when reached. | `RobustnessTests` (400,000-line report under 40 MB peak; domain flood; KeyboardInterrupt; failed second write; rename failure; leftover partial file) | Not tested: power loss mid-rename; a full disk on Windows specifically. |

## 1. What to review

| Area | Main files | What the change claims |
|---|---|---|
| Method registry | `Engine/mobile_scanner/methods.py` | Only three methods are enabled: the Android bug report file, the Wear OS bug report file, and iPhone/iPad backup description files. ADB, AndroidQF, Wear OS adb, iOS with MVT, Apple Watch and vendor exports raise `MethodDisabled` before consent is asked or any file is read. |
| Consent | `consent.py` | Typed answers are required before anything is opened: device user, self-made file, other data owners (all agreed), and I CONSENT. End of input or Ctrl+C counts as a refusal. Only booleans and a timestamp are recorded. |
| Hostile bug reports | `safeinput.py` | Read-only. The archive is read in memory and never extracted. Limits apply to the bytes actually produced (entries, text, total, ratio, line length). Unsafe names, links, encrypted entries and nested archives are ignored. The source is hashed before and after. |
| Android analysis | `bugreport.py`, `analysis.py` | Only an exact package or domain match is classed as Known, at high confidence. Behaviour findings are Suspicious at low confidence. A missing section or a missing indicator list makes the result "Scan incomplete". |
| iPhone/iPad reader | `ios_backup.py` | Opens only Info.plist, Manifest.plist and Status.plist: no Manifest.db, no backed-up files, no password, no decryption, no writes. Size limits apply, links are refused, and the files are hashed before and after. Device identifiers are masked. |
| Reports | `report.py`, `redact.py`, `validate.py` | Six classifications. Wording that overstates the result is blocked. Personal details are redacted; device metadata is format-validated. Each report ends with "When you are done (remove or protect the files)". |
| Storage | `storage.py` | Verified encrypted output only (BitLocker on, per-file DPAPI, FileVault; otherwise refused). Path checks before creation. New or empty folder; 0700 on POSIX; on Windows `icacls /inheritance:r` (user and SYSTEM) then ACL read back and verified. Staged writes renamed into place when complete. |
| Scan log | `runlog.py`, `cli.py` (`_Run`, `_internal_error`, `_interrupted`) | Structured, allowlisted events; token values only; errors as type plus scanner code location, never messages. An unexpected error or interruption still leaves a log and a "Scan incomplete" report. |
| Indicators | `indicators.py` | Local STIX 2 files only, never downloaded. A defined STIX subset (`=` on `app:id` / `domain-name:value`, joined by `OR`). Whole-name domain matching. CC BY 4.0 attribution for Echap. |
| Guided menu | `cli.py` (`guided`) | Consent before listing backups; one consent covers the scan. Asks for paths and optional indicator files. Reports go to `Reports\Phone check <date>`; the report can be shown in the window (decrypted for this account). |
| Dashboard | `Engine/Toolkit Server.ps1` (`Find-TrustedPython`, `/api/privacy-open` target `phone-check`, legacy route gate), `Engine/run_mobile_scanner.py`, `Engine/Live Toolkit.html` (📱 tab) | Runs only a PSF-signed, registry-registered Python in isolated mode through the launcher, or opens python.org and installs nothing. Older phone tools switched off. Guest Mode is refused. |
| Guest boundary | `Tests/test_package_integration.py` | The Guest ZIP contains no mobile scanner files. |
| Docs | `Docs/Mobile and Wearable Scanner.md`, `Docs/Mobile and Wearable Scanner Assessment.md` (rev 4), `Docs/Phone Emergency Quick Card.md` | Licence reasoning (assessment 5.4), limitations, a live-test procedure, and a printable emergency card. |

## 2. Evidence

- Tests (115 mobile tests at f492fb9):
  - `Tests/test_mobile_scanner.py` (51 tests)
  - `Tests/test_mobile_ios_backup.py` (15 tests)
  - `Tests/test_mobile_review_fixes.py` (49 tests, one class per finding in section 0; some are Windows-only)
  - fixtures in `Tests/mobile_fixtures.py`. On Linux and macOS, where encrypted storage cannot be verified, the fixtures replace only `storage.verify_encrypted` (a test checks that the real function refuses); on Windows the real BitLocker/DPAPI and ACL code runs.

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
- The Windows ACL, DPAPI and BitLocker-detection code ran on GitHub runners only (BitLocker off there, so the DPAPI path is what CI exercises).
- `Find-TrustedPython` and the legacy-route gate are covered by static tests only; the dashboard was not driven over HTTP for these changes.
- Redaction is pattern-based and may miss unusual formats.
- The FCC links on the emergency card could not be checked automatically, because the site refuses automated requests.

## 4. Open questions for the reviewer

1. **Apple licences.** Is the licence reading in assessment 5.4 sound? The iTunes for Windows and macOS licences restrict Apple's software, not third-party reading of backup files the user created. The **Apple Devices app licence was not found**.
2. **MVT License 1.1.** It is not used now. Should that stay true until a lawyer looks at it?
3. **Consent strength.** Consent cannot be proven technically. Is the typed-answer gate enough to reduce covert use?
4. **Same-user attacker.** Someone running as the same user can read the report folder and the backup. Is that acceptable for an Owner-only tool, given the "remove or protect" guidance?
5. **Guided menu input.** The guided menu takes pasted paths. Since f492fb9, links, junctions and other reparse points anywhere on the path are refused for the bug report file, backup folders, indicator files and the output folder. Can it still be steered into reading something unexpected? (It reads only regular files or three named plist files, and only after consent.)
6. **Subdomain matches.** A subdomain of an indicator domain is reported as "Suspicious finding requiring review", not "Known indicator detected", because STIX `=` means equality. Is that right, or should it follow MVT and count as a match?
7. **DPAPI as interim encryption.** Is per-file DPAPI (when BitLocker is off) acceptable until the PR #20 design is reviewed and built?

## 5. Prompt for the reviewer

> You are reviewing draft PR #19 of a PC security toolkit: an Owner-only, standard-library Python mobile and wearable scanner, plus a dashboard button. Treat it as untrusted code. Read the files in section 1 of `Docs/Review/PR19 Independent Review Packet.md` on branch `feature/mobile-wearable-scanner` and compare them with the claims in that table and in `Docs/Mobile and Wearable Scanner.md`. For each area:
> 1. Find ways a hostile bug report, a hostile backup folder or a hostile indicator file can cause:
>    - a crash that is not reported as "Scan incomplete"
>    - excessive memory or disk use
>    - a write outside the output folder
>    - reading files other than those claimed
>    - a misleading "No known indicators detected"
> 2. Check that no disabled method can be reached, that the legacy phone routes cannot be invoked, and that nothing (including backup listing) is read before consent.
> 2a. Check each fix in section 0 against its finding from the review of `92006bc`, and say whether any finding remains open.
> 3. Check that no personal identifier from the input can reach report.json, report.txt, scan.log or console output.
> 4. Check the dashboard launch path for command injection, a wrong Python being run, or reachability from Guest Mode.
> 5. Check the docs and the report wording for claims beyond what the code does, especially any implication that a device is clean.
> 6. Give an opinion on the open questions in section 4.
>
> Report each finding with file and line, severity, a concrete failure scenario and a suggested fix. Say clearly whether anything blocks merging.
