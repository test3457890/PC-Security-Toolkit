# Integration test report: PRs #10, #11 and #12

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
