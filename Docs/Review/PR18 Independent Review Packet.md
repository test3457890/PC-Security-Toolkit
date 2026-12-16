# PR #18 independent review packet

- **PR:** https://github.com/test3457890/PC-Security-Toolkit/pull/18 (draft, **not merged**)
- **Branch:** `security/hardening-2026-12`
- **Base:** `main` at the merged integration (#16)
- **Revision for review:** 69c4083 (follow-up to the independent review of 833b8e3; see section 0). The earlier code head 8cfc068 has its CI evidence in `Docs/Review/PR18 CI Evidence 8cfc068.md`; CI for 69c4083 is on the PR's Checks tab.
- **Scope:** this PR is security hardening only. The mobile and wearable scanner is developed separately and is not part of this PR.

Passing CI does **not** show that all vulnerabilities are fixed. The tests show only the behaviours listed in `Docs/Integration Test Report.md`, on the environments listed there.

## 0. Response to the review of 833b8e3

The reviewer independently confirmed the Windows CI results (scheduled task, EICAR, disposal preflight, synthetic disposal lab, mode isolation) and raised two concerns. Both are fixed in 69c4083:

| Concern | Fix | Tests |
|---|---|---|
| `Vendor Verification.ps1` accepted certificates **without** an EKU extension, although a code-signing EKU is documented as required | New pure `Test-CodeSigningEku` (exactly one EKU extension, which must include 1.3.6.1.5.5.7.3.3) and `Get-CertificateEkuState`. No EKU extension now fails with `certificate_without_code_signing_eku`; other usages fail with `certificate_not_for_code_signing`. | `Tests/Owner Review Policy Tests.ps1`: decision table (no EKU, server-auth only, anyExtendedKeyUsage only, two EKU extensions, code signing with other usages) and real in-memory synthetic certificates built with `CertificateRequest` (never installed). A check that the old "no EKU means any purpose" shortcut is gone. The existing Windows integration test (MpCmdRun copy, Microsoft code-signing EKU) still has to pass. |
| Hyper-V assessment treated unavailable shared-device information as a pass | `Get-LabIsolationAssessment` needs `SharedDevices` (not `$null`) **and** `SharedDeviceChecks` listing all three categories (`disk`, `optical`, `assigned`). Anything missing, or any `* unknown` entry, is an issue that says to check Hyper-V Manager. The collector now records each category it read and reports a missing `Get-VMAssignableDevice` cmdlet as `assigned devices unknown`. | `Tests/Owner Review Policy Tests.ps1`: missing keys, `$null`, partial category lists, unknown entries, and the VM plan's expected state still passing. |

Consequence to weigh: on Windows client editions without `Get-VMAssignableDevice`, the preliminary minimum is never met. The assessment then tells the user to check assigned devices by hand. This follows the reviewer's rule that unknown is not a pass.

## 1. What to review

| Area | Main files | What the change claims |
|---|---|---|
| Guest/Owner separation | `Engine/Toolkit Server.ps1`, `Engine/Guest Policy.ps1`, `Engine/Mac and Linux Server.py` | A busy port is reused only by a toolkit in the same mode (`X-Toolkit-Mode`). Guest stays read-only. |
| Verified vendor launch | `Engine/Vendor Verification.ps1` | Authenticode Valid, code-signing EKU and an exact certificate O= value are checked. The file is held open with read-only sharing from check to launch. |
| Defender results | `Engine/Owner Review Policy.ps1` (`Get-DefenderScanOutcome`) | Results are `no_detections_reported`, `detections_reported`, `ambiguous`, `incomplete` or `timed_out`. Only exit 0 with agreeing output counts as no detections. |
| Scheduled review | `Engine/Owner Security Review.ps1` (bootstrap at top, `Get-InstallAclProblems`, `Invoke-ScheduledReview`) | The file hash is compared with the task's recorded hash **before** any module is loaded, and files stay locked while they load. Task fields are checked. Permissions use an allowlist plus an owner check on every run. |
| Hyper-V lab check | `Get-LabIsolationAssessment` | Always preliminary. It never verifies isolation, never trusts checkpoints, and treats a Private switch as an issue. |
| Disposal preflight | `Engine/Owner Disposal Policy.ps1` | Final-path resolution, alias and cloud-root refusal. Erase is disabled. |
| Disposal lab (dev only) | `Engine/Disposal Lab.ps1` | Synthetic fixtures only, with gates, a recorded file ID, a full-pattern check and one exclusive handle. Not reachable from the toolkit and not packaged. |
| Browser companion | `Browser Privacy/rules.js`, `review.js`, `background.js` | Supports Firefox first-party isolation, stricter site names and broader sign-in protection. Auto-deletion stays off. |
| Network Guard | `Engine/Network Guard.ps1`, `Engine/Verified Run.ps1` | Wider patterns. Dynamic code is reported as "cannot verify". |
| Settings shortcuts | `Engine/Toolkit Server.ps1` (`/api/privacy-open`) | The response says `launch: requested` and `windowVerified: false`. |

The diff covers 34 files. The commit list is on the PR page.

## 2. Evidence

- `Docs/Integration Test Report.md` gives each change, its evidence and what was not tested.
- `Docs/Review/PR18 CI Evidence 8cfc068.md` holds test-result lines extracted from the CI logs of commit 8cfc068 (all nine jobs passed).
- Full CI logs:
  - https://github.com/test3457890/PC-Security-Toolkit/actions/runs/49851838762 (push)
  - https://github.com/test3457890/PC-Security-Toolkit/actions/runs/49851858139 (pull request)

## 3. Testing limitations (not tested, or tested only with fixtures)

- **Environment:** only GitHub's disposable Windows Server 2025 runners were used. Not tested on desktop Windows 10/11.
- **Real-time protection:** off on the runner, so write-time blocking by Defender was not exercised.
- **Hyper-V:** no VMs were available. The lab check was tested only with synthetic inputs.
- **Windows Sandbox and Rescue Link:** Windows Sandbox and the Rescue Link two-PC cable mode were not tested.
- **Camera and microphone:** Watch Mode was tested with a synthetic registry entry only, not real hardware.
- **Settings shortcuts:** only the API response was tested. No settings window was observed.
- **Vendor tools:** HitmanPro and Malwarebytes signatures were verified on real downloads, but the programs were never launched.
- **Chromium browsers:** the native permission prompt was not tested (fixtures pre-grant access), and real user browser profiles were not used.
- **Disposal lab:** proves logical overwrite only. Physical recoverability was not tested on any medium. File overwrite on an SSD is not effective, and other copies of the data are never reached.
- **Defender ambiguity:** the `ambiguous` and `incomplete` states were tested with fixture output only. Real MpCmdRun produced only the agreeing cases.

## 4. Known design limits a reviewer should weigh

- **Same-user attacker:** someone running as the same Windows user can edit both the toolkit files and the registered task, including its integrity tag. The integrity and permission checks protect against other accounts and accidental changes, not against the user's own account being compromised.
- **Main script copy:** the bootstrap hashes the main script on disk. The copy PowerShell is already running was read moments earlier. A swap in that window needs write access, which the permission allowlist is meant to prevent.
- **Menu mode:** the interactive menu does not compare against the task hash, because there is no reference value outside a registered task. It still loads the same files.
- **Text matching:** Defender output and Network Guard both rely on text and pattern matching. MpCmdRun wording changes or obfuscated scripts can defeat these checks. The design fails towards "ambiguous", "incomplete" or "cannot verify".
- **Lock behaviour:** the folder-rename lock was confirmed on NTFS on the runner. Other file systems were not tested.

## 5. Prompt for the reviewer

> You are reviewing draft PR #18 of a Windows-first PC security toolkit (PowerShell 5.1, a Python Guest server, and a browser extension). Treat it as untrusted code. Read the files in section 1 of `Docs/Review/PR18 Independent Review Packet.md` on branch `security/hardening-2026-12` and compare them with the claims in that table and in `Docs/Integration Test Report.md`. For each area:
> 1. Find ways the claimed protection can be bypassed. Consider time-of-check/time-of-use races, path aliases (8.3 names, junctions, subst, `\\?\`), permission inheritance, PowerShell parsing quirks, and Defender or MpCmdRun output that could be misread as clean.
> 2. Check that every failure path is fail-closed and that no message claims more than was verified.
> 3. Confirm that Guest Mode cannot reach Owner-only functions or files, and that the Guest package excludes Owner-only files.
> 4. Confirm that file erasure is disabled everywhere outside the synthetic disposal lab, and that the lab is unreachable.
> 5. List anything in sections 3 and 4 that you consider a blocker for merging.
>
> Report findings as: severity (blocker, should-fix, nit), file and line, failure scenario and suggested fix. Do not treat passing CI as proof of security.
