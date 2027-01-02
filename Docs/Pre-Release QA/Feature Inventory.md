# Feature inventory

What the toolkit contains, and how far each part was checked on branch `build/qa-64-cross-platform` in January 2027.

- VERIFIED: the real behavior ran in an automated test on that system.
- PARTIALLY VERIFIED: the real code ran, but the step that changes Windows, a phone or the network was replaced by a stand-in, or only part of it ran.
- FAILED: known not to work.
- UNVERIFIED: not run. Reading the code does not count.
- NOT APPLICABLE: does not exist on that system.

Nothing here is FAILED, because defects found in listed features were fixed. What is still open is in the [Defect register](Defect%20Register.md). Windows results come from Windows 11 and Windows Server, never Windows 10. See the [Compatibility matrix](Compatibility%20Matrix.md).

## Guest Mode

| Feature | Windows | macOS | Linux |
|---|---|---|---|
| Launcher opens a dashboard on this computer only | VERIFIED | VERIFIED | VERIFIED |
| No scan before consent; no scan without the page's token | VERIFIED | VERIFIED | VERIFIED |
| Scan and results | VERIFIED | VERIFIED | VERIFIED |
| Owner actions refused | VERIFIED | VERIFIED | VERIFIED |
| Export of the full and the restricted report | VERIFIED | VERIFIED | VERIFIED |
| End session stops the program | VERIFIED | VERIFIED | VERIFIED |
| Themes, narrow windows, keyboard | VERIFIED | VERIFIED | VERIFIED |
| Opening with a real double-click, with the system's own warnings | UNVERIFIED | UNVERIFIED | UNVERIFIED |
| Correctness of each finding against a PC with known problems | PARTIALLY VERIFIED | PARTIALLY VERIFIED | PARTIALLY VERIFIED |

## Owner Mode (Windows only)

Every row is NOT APPLICABLE on macOS and Linux. Those systems answer "not available here" and do not pretend to have done anything; that was checked on each one.

| Page | Feature | Status | What was and was not checked |
|---|---|---|---|
| All pages | Navigation, back and forward, settings, themes, help windows, keyboard | VERIFIED | Browser tests at several window sizes, all 11 themes |
| All pages | Token, Host, Origin, request size and method checks | VERIFIED | Real server |
| All pages | Owner and Guest never share a server | VERIFIED | Both running side by side |
| Overview | Scan, score, findings | VERIFIED | Real scan of Windows 11 and Windows Server |
| Overview | Advisor: offline rules | VERIFIED | |
| Overview | Advisor: local AI (Ollama) | PARTIALLY VERIFIED | Stand-in for Ollama |
| Overview | Advisor: cloud AI with own key | PARTIALLY VERIFIED | Stand-in provider. Private details removed, key bound to its address. No real provider was contacted |
| Overview | Voice: talk, speak, install | PARTIALLY VERIFIED | Stand-in; no microphone or speech program |
| Overview | "Was I hacked?" quick and deep check | PARTIALLY VERIFIED | Logic and request handling; not on an infected PC |
| Storage | Cache sizes, largest downloads | VERIFIED | |
| Storage | Clean Safe Caches, Disk Cleanup | PARTIALLY VERIFIED | Deleting was replaced by a stand-in |
| Backdoors, Ports | Ports, outgoing connections, startup apps, extensions | VERIFIED | Reading |
| Backdoors, Ports | Block port, block address, block extension, disable startup item | PARTIALLY VERIFIED | Generated scripts and refusals checked; not applied |
| Backdoors, Ports | Wi-Fi and Bluetooth device list | PARTIALLY VERIFIED | Home label rule checked; no real neighbors |
| Backdoors, Ports | Honeypots | PARTIALLY VERIFIED | Policy and generated scripts; locked folder checked on disposable Windows |
| Backdoors, Ports | Apps phoning home, bloatware | PARTIALLY VERIFIED | Lists and refusals; no app removed or blocked |
| Privacy and Network | Control matrix and details | VERIFIED | |
| Privacy and Network | VPN buttons | PARTIALLY VERIFIED | Signature rules; no VPN installed |
| Script Builder | Modules, presets, own modules, import, export, edit | PARTIALLY VERIFIED | Page and saving; the generated changes were not applied |
| Script Builder | Verified Run: fingerprint, full text, type RUN, network guard | VERIFIED | Without administrator rights |
| Script Builder | Verified Run with the Windows administrator prompt | UNVERIFIED | Needs a person |
| Other Devices | iPhone and Android backup and bug report checks | PARTIALLY VERIFIED | Made-up backups only |
| Other Devices | Connected iPhone, Android or Chromebook | UNVERIFIED | No device |
| Family Plan | PIN, lock, save, damaged file | VERIFIED | Real server, temporary files |
| Family Plan | Generated script: web blocks, hours, bedtime, DNS | PARTIALLY VERIFIED | Valid PowerShell; bedtime folder locked on disposable Windows; never applied to a child account |
| Family Plan | Timed blocks | PARTIALLY VERIFIED | Logic only |
| Recovery | Snapshot, list, preview | VERIFIED | |
| Recovery | Restore, defaults, repair, network, hosts, Safe Mode | PARTIALLY VERIFIED | Real script with Windows commands replaced |
| Recovery | Restart into recovery, System Restore | UNVERIFIED | Needs a disposable PC |
| Reports and Logs | Reports, logs, bug report file | VERIFIED | |
| Browser Privacy | Companion extension in Chromium | VERIFIED | Existing suites |
| Browser Privacy | Companion in Firefox | PARTIALLY VERIFIED | Load and checks only |
| Browser Privacy | Companion in Edge and Brave | UNVERIFIED | |
| Browser Privacy | Scheduled review, Defender scan of one folder | VERIFIED | On disposable Windows |
| Browser Privacy | HitmanPro, Malwarebytes | PARTIALLY VERIFIED | Official files and their signatures checked on disposable Windows; not started |
| Browser Privacy | Secure file disposal preflight | VERIFIED | Erasing stays off by design |
| Browser Privacy | Empty Windows Sandbox | UNVERIFIED | Not available on hosted machines |

## Separate Windows tools

| Tool | Status | What was and was not checked |
|---|---|---|
| Watch Mode | PARTIALLY VERIFIED | Ran for eight minutes on Windows 11; alert logic with made-up data; camera and microphone alert on disposable Windows |
| Spy Check | PARTIALLY VERIFIED | Logic only; no fake access point |
| Network Rescue: diagnose | VERIFIED | |
| Network Rescue: fix | PARTIALLY VERIFIED | Logic only; no broken PC |
| Rescue Link | PARTIALLY VERIFIED | Folder lock and undo record; the cable link between two PCs is UNVERIFIED |
| File Shredder | PARTIALLY VERIFIED | Made-up files |
| One-file installer: install, update, failed update, damaged package | VERIFIED | Local stand-in for the download |
| Setup wizard | PARTIALLY VERIFIED | Silent installation on hosted Windows Server 2025: files, folder permissions, Start menu, entry in Installed apps. Not checked: its pages, updating with it, Windows 10 and 11, and the Windows warnings for an unsigned program |
| Uninstaller | PARTIALLY VERIFIED | Silent removal on the same machine: program and Start menu folders gone, a report kept. Not checked: the choice to remove settings and logs, and a file that cannot be moved (O03) |
| USB Peripheral Defense | NOT APPLICABLE | Issue #65, owned by Antigravity. Not touched and not reviewed here |
