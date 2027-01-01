You are reviewing work another AI (Claude) did on my repository. Be skeptical. Verify every claim against the code and the CI logs. Do not trust the summary.

Repository: https://github.com/test3457890/PC-Security-Toolkit
Work to review: PR #16 (merged into main, merge commit 9923cba)
https://github.com/test3457890/PC-Security-Toolkit/pull/16
It merged PR #10 (Network Rescue), #11 (Watch Mode) and #12 (Browser Privacy / Owner Security Review), then added fixes.
This is a review after the merge. Main has changed since then, so judge the merge at commit 9923cba. If you find a problem, check whether it is still in main before you report it, and say which.
Read first: Docs/Integration Test Report.md and Docs/Claude Windows Integration Handoff.md

RULES
- Do not run destructive operations, live malware, or anything that disables Defender, the firewall, UAC or network services.
- Do not install anything on my personal computer.
- Use only synthetic files, and disposable VMs or GitHub-hosted runners.
- If you cannot verify something, say "not verified". Do not guess.

1. MERGE INTEGRITY
   - Confirm that nothing from PR #10, #11 or #12 was lost. Diff each PR's head against the merge commit:
     git diff origin/feature/network-rescue 9923cba
     git diff origin/feature/watch-mode 9923cba
     git diff origin/feat/browser-privacy-security-tools 9923cba
     Every difference should be a deliberate later change, not a dropped line.
   - Check the conflict resolutions in .github/workflows/guest-checks.yml, README.md and CHANGELOG.md. Both sides should be kept.

2. GUEST MODE (must be strictly read-only on Windows, macOS and Linux)
   - Engine/Guest Policy.ps1 (Get-GuestRequestDecision) and GUEST_ROUTES in Engine/Mac and Linux Server.py: confirm only settings, session, consent, scan, cache-sizes and shutdown are allowed. Owner routes such as /api/privacy-open and /api/hitmanpro must return 403.
   - Confirm the policy runs before route dispatch in both servers.
   - Build Preview.py: confirm no Owner module (Owner Security Review, Owner Review Policy, Owner Disposal Policy, Browser Privacy, Watch Mode, Network Rescue, Rescue Link, Recovery, Verified Run, Live Toolkit) is in the Guest ZIP.
   - Search the Guest code paths for anything that writes files, changes settings, launches programs or keeps data.

3. SECURITY FIXES CLAIMED. Verify each one is real and correct.
   a. HitmanPro signature check (Engine/Toolkit Server.ps1 route '/api/hitmanpro'; Test-VendorSigner in Engine/Guest Policy.ps1). Can a look-alike subject such as "O=Sophos Ltd Fake" pass? Is an unsigned file ever launched?
   b. Get-DefenderScanOutcome (Engine/Owner Review Policy.ps1). Only exit code 0 may be reported as clean. Check Microsoft's MpCmdRun documentation: is exit code 2 really "threats found"?
   c. The PSModulePath reset at the top of Engine/Owner Security Review.ps1 and Engine/Toolkit Server.ps1. Is it safe? Could it break module loading on a normal machine? Does it change anything outside the process?
   d. Test-DisposalProtectedPath. Look for bypasses: 8.3 short names (C:\Users\OWNER~1\...), forward slashes, trailing dots or spaces, UNC or \\?\ paths, mixed case, OneDrive folders with custom names.

4. SECURE FILE DISPOSAL (must remain non-destructive)
   - Search the whole repo for any code path that overwrites, truncates or deletes a user-selected file (Remove-Item, File.Delete, WriteAllBytes, FileMode.Truncate, sdelete, cipher /w, Format-, Clear-Disk). Report any that is reachable from disposal.
   - Confirm eraseEnabled can never be true.
   - Check the HDD/SSD disclosure text against NIST SP 800-88 Rev. 2 for accuracy.

5. MALWARE ANALYSIS ISOLATION
   - Confirm no code starts, stops, checkpoints, restores or modifies a Hyper-V VM.
   - Confirm no sample is executed, copied or uploaded. The VirusTotal lookup must send only a 64-character lowercase SHA-256.
   - Check Get-LabIsolationAssessment logic. Is anything treated as "ready" that should not be?
   - Engine/Isolated Workspace.wsb: confirm networking, clipboard, devices and mapped folders are all off.

6. BROWSER PRIVACY COMPANION (folder "Browser Privacy")
   - Confirm cookie values are never displayed, stored, logged or sent.
   - Confirm background.js never deletes cookies.
   - Confirm session, HttpOnly, partitioned and auth-named cookies are always protected, even when a site is in the "keep" list.
   - Confirm normalizeSite rejects malicious input, and that "example.com.evil.test" is not treated as "example.com".
   - Is the Firefox manifest (background.scripts plus a gecko ID) correct for Firefox 128+? Does Chrome 132+ still load the service_worker?
   - Check the minimal permissions: cookies, storage and alarms; optional host permissions only.

7. TASK SCHEDULER (Engine/Owner Security Review.ps1)
   - The task runs Limited (not elevated), current user only, with a fixed powershell.exe action.
   - It never overwrites a task with the same name.
   - Does removal verify the task is gone?
   - Could someone plant a script at the task's path to gain privileges? (The task is not elevated; confirm this.)

8. TESTS. Are they real or rigged?
   - Read Tests/test_windows_disposal_preflight.py and Tests/test_windows_disposable_integration.py. Do they test real behaviour, or can they pass without testing anything?
   - Confirm the EICAR test string is built only at runtime, is not stored literally anywhere in the repo, and runs only when PCST_DISPOSABLE_WINDOWS=1.
   - Open the GitHub Actions logs for the "windows-integration" job on commit 6158753. Confirm the claimed results:
     - 9 disposal tests pass
     - the scheduled task is Limited/Interactive, and its manual start returns 0x0
     - EICAR gives "detections_reported" and the file still exists
     - a harmless file gives "no_detections_reported"
   - Check whether the CI run on main (commit 9923cba) passed.
   - Run locally:
     python -m unittest discover -s Tests -p "test_*.py" -v
     node Tests/browser_privacy_rules.cjs
     node Tests/browser_privacy_ui.cjs
   - On Windows PowerShell, run each Tests/*.ps1 file.

9. DOCUMENTATION HONESTY
   - Compare README.md, CHANGELOG.md, Docs/Integration Test Report.md and Docs/Browser Privacy and Security Expansion.md against the code.
   - Flag any claim of something "tested" or "working" that the evidence does not support.
   - These must be clearly marked untested: Edge, Brave, real Firefox, Hyper-V VMs, Windows Sandbox, Rescue Link two-PC mode, QuickScan, and desktop Windows settings pages.

OUTPUT FORMAT
- A table of findings: severity (Critical/High/Medium/Low/Info), file:line, what is wrong, a concrete failure scenario, and a suggested fix.
- A separate list of claims you verified as true, and claims you could not verify.
- A final verdict: is main safe to give to a user for testing on a disposable Windows VM? Yes or no, and why.
Do not rewrite the project. Do not merge anything. Review only.
