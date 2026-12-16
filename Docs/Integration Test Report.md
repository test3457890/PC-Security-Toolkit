# Integration test report

## Security hardening (branch `security/hardening-2026-12`, PR #18)

December 2026. Builds on the merged integration of PRs #10 to #12 (PR #16); nothing was
reverted. **Awaiting independent review; not merged.** This section separates what ran on
real browsers and real Windows from what ran on fixtures only. "Windows" below means
GitHub's disposable Windows Server 2025 runners. They are discarded after each job and
have real-time protection off, no camera or microphone, no Windows Sandbox and no nested VMs.

### Fixes and the evidence for each

| Area | Change | Evidence |
| --- | --- | --- |
| Guest vs Owner sessions | `X-Toolkit-Mode` header; a busy port is reused only on an exact mode match, otherwise a separate session starts on a free port | Windows: Guest never reopens Owner, Owner never reopens Guest, same mode is reused, an unlabelled server is not reused. Guest token rejected (403) by the Owner server; Guest `/api/privacy-open` returns 403 (`test_windows_mode_isolation.py`) |
| VM isolation review | Fails closed and is always **preliminary** (`assessment: preliminary`, `verifiedIsolated: false`, `checkpointVerified: false`, no "ready" verdict). Checkpoints are listed but never assumed clean; any connected adapter, including a Private switch, is an issue. Network, guest file copy, enhanced session (clipboard/devices), auto start, pass-through and assigned devices all checked | 20-case fixture matrix plus preliminary/checkpoint/Private-switch assertions (`Owner Review Policy Tests.ps1`). No Hyper-V VMs on the runner, so no real VM was graded |
| Vendor executables | Authenticode `Valid`, code-signing EKU required (a certificate without an EKU extension is refused since the 833b8e3 review; policy-tested with synthetic in-memory certificates), exact single `O=` from the certificate's own subject (quote-aware parser), file held open (no write, rename or delete) from check to launch | Windows: MpCmdRun copy verified (Microsoft Corporation); write and rename while held were **denied**, write after release allowed. Same binary named as HitmanPro or Malwarebytes was refused; tampered byte and unsigned file refused. **Real downloads verified, never run:** HitmanPro_x64.exe signed by `Sophos Ltd`, Malwarebytes MBSetup.exe signed by `Malwarebytes Inc`. Look-alike subject fixtures (multiple O, quoted commas, OU/CN containing `O=`, case) refused |
| Defender scan results | Exit code 2 is a detection only with a consistent threat list and no error or no-threat text. Contradictory signals are `ambiguous` (threat names kept only as "possible"); no usable evidence is `incomplete`. Neither is ever clean. Fixtures: 13 contradictory and 9 incomplete cases, plus paths containing "error" | Windows, strict: harmless file `no_detections_reported`; EICAR `detections_reported`, threat `Virus:DOS/EICAR_Test_File`, file still present and unchanged (`-DisableRemediation`). A failed or timed-out scan now fails these tests |
| Scheduled review task | Principal, Limited, Interactive, one action, exe, args, working folder, daily 1/7/30 trigger and integrity tag checked. **Review follow-up:** the six script files are hashed and compared with the task's recorded hash before any supporting module is loaded, and held locked until loading ends. Permissions are re-checked on every run with an allowlist (current user, SYSTEM, Administrators, TrustedInstaller) that also checks owners and fails closed on unreadable ACLs. A tampered task refuses to run, status shows FAILED, and removal still works | Windows: Task Scheduler manual start returned **0x0** and wrote a report; **scheduled Defender QuickScan** through Task Scheduler returned 0x0 with `command_completed_review_defender_history`. Refused after: RunLevel set to Highest, an extra action, a toolkit file edited after registration, a foreign task of the same name. Users granted Modify on the install folder refused scheduling |
| Disposal preflight | Final-path resolution (`GetFinalPathNameByHandle`), raw-path alias syntax, custom cloud roots, cloud placeholder attributes, NIST SP 800-88 Rev. 2 wording; erase still disabled | Windows, synthetic files: 8.3 short name, `subst` drive, junction, `\\?\` prefix, `//host/` path, trailing dot and trailing space all blocked. Folder named by `OneDriveCommercial` and a Dropbox `info.json` path blocked. Existing hard link, ADS, hidden, read-only, open handle and protected-name cases still blocked. Fixture bytes unchanged |
| Browser companion | Firefox first-party isolation support, stricter site names, broader sign-in protection, legacy allowlist keys kept | Real browsers with synthetic `.test` cookies: Playwright Chromium, **Google Chrome 158** (via DevTools `Extensions.loadUnpacked`), **Edge 158**, **Brave 159**, **Firefox 161** (CI) and 162 (local) with `privacy.firstparty.isolate=true`. **Firefox native permission prompt** with the release manifest: decline → no access; accept → review runs; Forget → revoked. The old query was confirmed to fail under isolation. A real bug found by the Firefox run (empty isolation key lost on removal) was fixed |
| Network Guard | Variables, continuations, `-StartupType:Disabled`, `StartMode`, `ServiceStartMode`, `reg /d 0x4`, `.SetValue`; dynamic code flagged as "cannot verify"; message says pattern checks cannot prove safety | 14 bypass and 3 safe fixtures; both shipped profiles pass the full guard |
| Analysis workspace | Case ID and title; append-only notes, status, Defender detection links, manual tool results, recorded lookup authorization; printed offline-VM plan | Fixtures for event folding and invalid events. Windows: create, note, status, invalid status refused, tool result, list. The VM plan meets the lab minimum (fixture); it is printed, never run |
| Disposal lab | Candidate overwrite for synthetic fixtures only; gated by `PCST_DISPOSABLE_WINDOWS=1`, an acknowledgement phrase, a marked temp lab folder and the fixture name. **Review follow-up:** the volume serial and NTFS file ID are recorded at creation, the full content must still be the synthetic pattern, and every check is repeated on the one exclusive handle that overwrites, renames and deletes. Production erasure remains disabled | Windows: fixture overwritten (read back through the file system), renamed and removed. `physicalRemovalVerified` false. A copy outside the lab was untouched. The runner disk reported `Unspecified` media (virtual), so capability was `unsupported`. Refused: no flag, no acknowledgement, wrong name, wrong content, outside lab, short-name path, hard link, ADS, read-only, open handle, changed marker, junction alias, a toolkit file. Not loaded by any toolkit entry point (static test) |
| Watch Mode | (unchanged code) | Windows: a synthetic CapabilityAccessManager entry was reported as "Camera in use by …" and "Microphone in use by …", and cleared when stopped. No real camera or microphone |
| Owner settings shortcuts | Response now says `launch: requested`, `windowVerified: false`, and that the toolkit cannot confirm a window opened | Windows: for camera, microphone, location, firewall and Windows Security the **API** returned HTTP 200 with `ok: true`, meaning the server accepted the request and Windows' launch call raised no error. **No settings window was observed or verified**: the runner is a non-interactive Windows Server session, and some of these pages do not exist on Server |
| Owner menu | Exits at end of input instead of looping | Windows runtime test |

### Review follow-up (independent review of 716f923): Windows evidence

Run on GitHub's disposable Windows Server runner, commit 431cfb0, all nine CI jobs green.

- **Scheduled task, verify before load:** a supporting module was given a top-level payload
  after registration. The scheduled run exited with an error saying no supporting module was
  loaded, and the payload's marker file was **not** created. The same tampered install started
  through Task Scheduler returned **0x3**, again with no marker. The untampered task still
  returned **0x0** (both review-only and Defender QuickScan).
- **Lock while loading:** with the bootstrap's read-only-sharing handle open, writing the
  module, renaming it and renaming the Engine folder were all **denied**; reading was allowed.
- **Permissions at run time:** Users granted Modify *after* registration made the next
  scheduled run refuse ("will not run", "writable by"), with no report written. A newly
  created specific local account given Write on one module was refused at registration
  (not a broad group). Before the fix, OWNER RIGHTS (S-1-3-4) was flagged on the runner; it is
  now accepted only because the owner of each item is separately required to be trusted.
- **Disposal lab identity:** refused an unregistered byte-identical copy
  (`not_a_registered_fixture`), a same-name replacement with a new NTFS file ID
  (`fixture_identity_mismatch`), a copied header followed by other data and a changed last byte
  (`not_synthetic_content`), and a grown file. Each was left unchanged. A genuine fixture was
  still overwritten and removed (runner disk: NVMe SSD, so capability `not_effective`;
  `physicalRemovalVerified` false). Production erasure remains disabled.
- **Settings shortcuts:** the API answered HTTP 200, `ok: true`, `launch: requested`,
  `windowVerified: false` for all five targets. No window was observed; none is claimed.
- **Defender ambiguity and preliminary VM checks:** fixture tests only (`Owner Review Policy
  Tests.ps1`). Real Defender still gave `no_detections_reported` for the harmless file and
  `detections_reported` for EICAR. No Hyper-V VM was available.

### CI bugs found and fixed during this work

- Windows PowerShell started by the tests inherited PowerShell 7's module path. Windows
  keys are case-insensitive, so the fix removes `PSMODULEPATH` in any case.
- Case events used a report kind the path helper did not allow, so no events were written.
- The broad-ACL test used icacls `*SID` syntax with .NET, so no rule was added. The
  product check was correct; the test now grants by SecurityIdentifier and prints the ACL.

### Still not tested

- Desktop Windows 10/11, Windows Sandbox, Hyper-V VMs (none on the runner), real camera and
  microphone hardware, the Rescue Link two-PC cable mode.
- Whether the Owner settings shortcuts actually display the camera, microphone, location,
  firewall and Windows Security windows. Only the API response was tested.
- Real-time-protection behaviour (off on the runner), so blocking at write time was not exercised.
- Launching HitmanPro or Malwarebytes (only signatures of real downloads were verified).
- The Chromium-family native permission prompt (those fixtures pre-grant access); real
  user browser profiles.
- Physical recoverability after the lab overwrite on any medium. The lab proves logical
  overwrite and removal only; on SSDs file overwrite is not effective, and other copies are
  never reached.
- macOS Guest checks on this branch depend on GitHub macOS runner capacity (see PR checks).

---

## Previous report: integration of PRs #10, #11 and #12

Branch `integration/v3.3`, December 2026. This report separates what ran on real
Windows from what ran on fixtures only. Anything not listed as tested on Windows has
not been tested there.

## What was merged

| PR | Content | Conflicts |
| --- | --- | --- |
| #10 Network Rescue | Network Rescue, Network Guard, Rescue Link, Tweak Tool Audit, Verified Run guard | none |
| #11 Watch Mode | Camera/microphone/connection/change watcher, offline GeoIP | none (built on #10) |
| #12 Browser privacy | Guest browser inventory, Owner Security Review, browser companion, disposal preflight | CI workflow, README, CHANGELOG: both sides kept |

No functionality was removed. PR #12 did not touch any file that #10 or #11 changed,
apart from those three.

## Security fixes made during review

1. **HitmanPro launch was unverified.** Owner Mode started any file named
   `HitmanPro x64.exe` in `Tools\` (a USB folder that anyone with the stick can write to).
   It now requires a valid Authenticode signature from Sophos Ltd or SurfRight B.V.
2. **Defender scans could be misread.** A raw exit code was printed. It is now mapped to
   `no_detections_reported` / `detections_reported` / `failed` / `timed_out`. Unknown codes
   are never reported as clean.
3. **Signature checks failed when started from PowerShell 7.** Found by the new Windows CI
   job: `powershell.exe` started from a PowerShell 7 window inherits its module path, so
   `Get-AuthenticodeSignature` fails. The toolkit failed closed (refused to scan) but could
   not use Defender at all. Fixed in `Owner Security Review.ps1` and `Toolkit Server.ps1`.
4. **Disposal preflight accepted toolkit and cloud-synced files** as eligible for review.
   It now refuses them, plus profile files, `.git` data and container/backup files.

## Test results

### Local (Linux container, PowerShell 7.4 for Linux, Node 22, Chromium 1243)

| Suite | Result |
| --- | --- |
| `python -m unittest discover -s Tests -p "test_*.py"` | 47 tests OK, 20 skipped (Windows-only) |
| `Tests/Network Rescue Tests.ps1` | all passed |
| `Tests/Watch Mode Tests.ps1` | all 54 passed |
| `Tests/Owner Review Policy Tests.ps1` | passed (disposal decision, Defender outcomes, storage capability, protected paths, lab isolation, hash lookup, vendor signers) |
| `Tests/Guest Policy Tests.ps1` | route policy passed; browser-fixture part needs Windows paths (runs on Windows CI) |
| `Tests/browser_privacy_rules.cjs`, `browser_privacy_ui.cjs` | passed |
| `Tests/browser_privacy_chromium.cjs` (real isolated Chromium, synthetic cookies) | passed, including site "keep signed in" |
| `web-ext lint` (Firefox) | 0 errors; 1 expected warning (Firefox ignores `service_worker`) |
| Every `.ps1` parses | yes |

### GitHub Actions (disposable runners)

| Job | What it proves |
| --- | --- |
| guest-http on Windows, macOS, Linux | Guest HTTP boundary, consent, Owner-route denial and package tests on all three OSes |
| powershell-policy (Windows PowerShell 5.1) | Guest route policy, Network Rescue, Watch Mode, Owner policy fixtures |
| chromium-extension | Real Chromium extension run, Firefox manifest lint |
| windows-integration (Windows Server 2025 runner) | See below |

The `windows-integration` job runs with `PCST_DISPOSABLE_WINDOWS=1` only on the
GitHub runner, which is deleted after the job. Results from the first run:

- **Probe (read-only):** Defender service running, signatures current (age 0),
  real-time protection off on the runner image, `MpCmdRun.exe` found with a valid
  Microsoft signature. All three firewall profiles on. Task Scheduler running. Hyper-V
  module present, 0 VMs. Windows Sandbox not available (Server SKU). Storage: 2 NVMe
  SSDs, reported as "file overwrite not effective". No Malwarebytes or HitmanPro installed.
- **Disposal preflight, 9/9 passed:** hard link, alternate data stream, hidden,
  read-only, open handle, junction in path, outside personal folders, protected names
  (`desktop.ini`, OneDrive folder, `.git`), cancel and missing file. All were blocked,
  `eraseEnabled` was always false, and fixture bytes were unchanged.
- **Task Scheduler, all passed:** registered the review-only task as Limited/Interactive
  with the fixed `powershell.exe` action and 7-day interval. The scheduled action wrote a
  report with `defenderQuickScan = not_requested`. Task Scheduler's own manual start
  returned `0x0`. Re-enabling refused to overwrite. Removal was verified. A foreign task
  with the same name was never changed or removed, and scheduled mode refused to run
  against it or with no task.
- **Defender cache scan:** the first run failed because of fix 3 above (the scanner
  was refused and nothing was scanned). After the fix, a real `MpCmdRun` custom scan of a
  synthetic Chrome cache folder reported `no_detections_reported` for a harmless file. With
  the EICAR test string (written at runtime, never stored in the repository) it reported
  `detections_reported`, and the file was still present afterwards: `-DisableRemediation`
  was respected and the toolkit deleted nothing. The runner image has real-time
  protection off, so real-time blocking was not exercised.

### Not tested (no suitable environment in this session)

- Desktop Windows 10/11 VM. The runner is Windows Server, with no camera/microphone/location
  settings pages to open, no Windows Sandbox and no nested Hyper-V VMs.
- Edge, Brave and a real Firefox run of the companion. Native permission prompts.
- Malwarebytes and HitmanPro launch with real vendor binaries (only the signer logic is tested).
- Scheduled Defender QuickScan (deliberately not run; it follows Defender's own remediation policy).
- Rescue Link two-PC cable mode (#10's own known limitation).
- Watch Mode on a PC with a real camera and microphone.
- Any destructive file disposal. It remains disabled, and there is no code path that
  overwrites or deletes a file.

## Feature status

| Area | Status |
| --- | --- |
| Guest Mode (Win/macOS/Linux) | Read-only, consent-gated, Owner routes denied, browser counts only. Tested on all three OSes in CI. |
| Browser privacy companion | Tracker review, exact and site allowlists, protected sign-in cookies, selected removal, daily/weekly/30-day count-only review. Chromium tested; Firefox lint only; Edge/Brave untested. |
| Browser cache security scan | Defender custom scan of one selected cache folder, explicit `SCAN` confirmation, no remediation by the toolkit. |
| Scheduled scans | Opt-in Task Scheduler review (1/7/30 days), optional QuickScan. Tested on the Windows runner except QuickScan. |
| Secure file disposal | Preflight and storage disclosure only. **Erase disabled.** |
| Malware analysis isolation | Hash-only cases, Defender quarantine/history review, Hyper-V lab grading and checkpoint list, empty network-off Sandbox profile. The toolkit never creates, starts, changes or restores VMs, and never runs samples. |
| Windows integrations | Defender, firewall, Task Scheduler verified on the runner. Privacy settings, Malwarebytes, HitmanPro, Hyper-V VMs and Sandbox: logic only. |
