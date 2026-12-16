# Windows integration handoff for Claude and Brett

Branch: feat/browser-privacy-security-tools, draft PR #12. Do not merge alongside PR #10
(Network Rescue) or #11 (Watch Mode) blindly. PRs #10 and #11 are separate work; reconcile
overlapping Toolkit Server and Guest UI changes after review. No tool should disable
Defender, firewall, network-critical services, UAC or application control to make this run.

## Status after integration (December 2026)

PRs #10, #11 and #12 were merged together on `integration/v3.3`. Steps 1-3, 6, 8 and 9 below
now run automatically: on Windows/macOS/Linux CI, and on a disposable Windows Server
runner (`windows-integration` job). Steps 4 (Edge/Brave, native prompts), 5 (desktop Defender
UX), 7 (Hyper-V VMs, Sandbox) and real Firefox still need a desktop Windows VM. Results are in
[Integration Test Report](Integration%20Test%20Report.md).

## What to test first

1. Run the source fixture suite: `python -m unittest discover -s Tests -p "test_*.py" -v`.
2. In Windows PowerShell, run `& ".\Tests\Guest Policy Tests.ps1"` and
   `& ".\Tests\Owner Review Policy Tests.ps1"`. They parse source and exercise synthetic
   data only. Do not run elevated profiles, start actual malware or change runner settings.
3. Build preview with `python "Build Preview.py" --output Dist-test`. Confirm all Owner
   modules and browser companion remain excluded. Extract on disposable test Windows
   and macOS/Linux systems; check Guest startup, consent, denial of Owner routes,
   observation rows and restricted export. No guest data persisted by toolkit.
4. Use a clean, disposable Chromium profile and synthetic cookies (not real Google
   sessions). Load unpacked Browser Privacy. Test permission denial/grant, tracker
   matches, unknown/auth/session/partitioned protection, exact allowlist, cancel,
   ambiguous name/path, selected removal, website recreation, alarm and revocation.
   Repeat on Chrome, Edge and Brave. The JS fixtures emulate browser APIs. A separate isolated real Chromium CI smoke test passed with a temporary manifest having pregranted site permissions; native consent UX and branded browsers still need tests.
5. In a dedicated Windows VM launch Owner Mode and Owner Security Review (no elevation
   unless independently justified and supported by policy). Use harmless cache fixtures,
   verify scanner signature, target path, timeout and report wording, and confirm no
   automatic cleanup. Confirm Microsoft Defender real-time behavior is not altered.
6. Register a review-only schedule, inspect principal/trigger/command/last result,
   run it manually from Task Scheduler, inspect aggregate report, then remove it. Repeat
   optional QuickScan after explicit consent; Defender may remediate per existing
   policies. Test without privileges, duplicate/unrecognized task, removable install
   location and relocated script. Do not force-overwrite tasks.
7. Inspect an existing lab VM and compare observations with Hyper-V Manager. Verify that
   no VM is started/modified by the toolkit. Test the empty Sandbox with harmless data:
   network disabled, no host mappings, clipboard or device redirection. Close and confirm
   session disposal. Persistent VM must be configured separately, with no host sharing.
8. Create a hash-only case using a harmless file; compare SHA-256 and size, restart,
   confirm the JSON remains. Confirm no raw sample, path or credential in the case record.
9. Secure disposal preflight: use synthetic files, hard links, junctions, alternate
   streams, open file handles, compressed/sparse files and unsupported/ambiguous media.
   Confirm no overwrite/deletion occurs even if all observations are eligible. Subsequent
   actual secure disposal needs an explicitly reviewed method, failure tests and owner
   approval before enabling it.

## Test evidence on agent's environment

Linux Python source/HTTP/extracted package tests and Node browser-rule/UI fixtures
were run against synthetic data. The local executor does not have a working installed browser or Windows PowerShell. GitHub Actions completed Windows parser/policy and Windows/macOS/Linux HTTP checks, isolated Chromium synthetic-cookie tests, and Guest ZIP build. These do not substitute for actual Defender scanning, Task Scheduler installation, branded browsers, device settings launches, Sandbox/Hyper-V isolation or destructive disposal in a disposable Windows VM. Do not claim a fully working Windows release solely from fixtures.

Keep PR #12 as a draft until the Windows test evidence and review are complete.
