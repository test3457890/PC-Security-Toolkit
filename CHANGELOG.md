# Changelog

Scan-only safety preview (based on v3.1 source); not a published v3.2 release.

This record summarizes verified repository development milestones, not necessarily published software releases. Dates follow GitHub commit records. Future entries should distinguish released versions from unreleased work and describe features, fixes, security and known limitations as applicable.

## 2027-01-02 (unreleased, branch `build/qa-64-cross-platform`)

- **Pre-release QA (issue #64).** The whole toolkit was tested while running, on Windows, macOS and Linux. 43 defects were fixed, each described in `Docs/Pre-Release QA/Defect Register.md`. Nothing was released.
- **Safer changes.** If the safety snapshot cannot be saved, nothing is changed. Recovery restores only what the toolkit tracks, and says so when Windows refuses a step. Verified Run refuses text that the window cannot show truthfully. Scripts that run as SYSTEM are kept in a folder that is locked first.
- **Honest messages.** Saves, downloads, blocks, open buttons and clean-up now report failures. macOS and Linux show no score when no protection could be read.
- **Privacy.** The iPhone backup check goes online only if you tick the box for it. Local AI refuses models that run in the cloud. A saved AI key belongs to one address. Wi-Fi names are removed from text for AI and bug reports.
- **Updates.** A failed update with the one-file installer puts the old version back. The update button no longer replaces program files.
- **Dashboard.** Readable text in every theme, names for every control, no sideways scrolling in narrow windows, a clear message when the server is not running, and faster repeat scans.
- **Monkey testers.** `Tests/monkey_api.py` and `Tests/monkey_ui.py` use the real server and page at random, with a seed that repeats a run. A new workflow, `qa-cross-platform.yml`, runs them on Windows 11, Windows Server, macOS (Intel and Apple Silicon) and Linux.

## 2026-12-17 (unreleased, branch `build/review-fixes-4`)

- **Fourth round of outside-review fixes (small).** *Shredder:* if the read-only mark was cleared and Windows then refused the write, the message no longer says nothing was changed; it says the mark was removed. *Android tools:* every tool file is copied beside its destination and then swapped in, and an old AndroidQF is removed only after the new one is in place, so a failed copy never leaves you without a working version. New tests.

## 2026-12-17 (unreleased, branch `build/review-fixes-3`)

- **Third round of outside-review fixes.** *Shredder:* if Windows gives no file identity the file is refused (it was skipped before); the read-only mark is cleared only after the file is verified, through the verified handle; the file is opened with Windows directly (never following a link in the last part of the name), and the final delete is made on that same handle instead of by name, so a replacement file can never be deleted. The random-rename step was dropped (it needed a name-based move). *Android tools:* the release lookup goes through the same redirect-checked download (api.github.com only); both downloads are checked in a temporary folder and only then installed, so a failed AndroidQF check no longer leaves adb copied. New tests for each.

## 2026-12-17 (unreleased, branch `build/review-fixes-2`)

- **Second round of outside-review fixes.** *Shredder:* it now remembers which file you confirmed (drive and file number) and, on the very handle it writes to, checks that it is still that file, in the same place, with one name; a swapped or newly linked file is refused and left alone, and the final delete is skipped if the name now points somewhere else. *Android tools:* redirects are no longer followed automatically; every hop is checked against the allow-list before it is requested; the adb signer must be exactly `Google LLC` (a name that only starts with Google is refused). New tests for each.

## 2026-12-17 (unreleased, branch `build/review-fixes`)

- **Fixes from an outside review (another AI read the new code).** *File shredder:* the protected-folder check now runs on the file's real path (`..` in the path, 8.3 short names and links or junctions in parent folders are followed first) and the real path is what gets shredded; files with more than one name (hard links) are refused instead of only warned about. *Android tools:* it now asks YES before contacting GitHub at all, checks the Google signature on all three adb files (not just `adb.exe`), and checks where each download ended up after redirects. *Bloatware check:* maker tools are protected by name anywhere in the program name (and any maker program that says update, support, driver or firmware), and the maker entries match the program name only, never just the publisher. New tests for each; docs updated.

## 2026-12-17 (unreleased, branch `build/more-makers`)

- **ChatGPT test prompt.** New `Docs/ChatGPT Test Prompt.md`: a paste-in prompt that has another AI (for example a school ChatGPT account on a virtual machine) download the project, run only the fake-data tests, read the new features for anything unsafe, and report in a fixed layout. It must not run anything else or change the machine.

## 2026-12-17 (unreleased, branch `build/more-makers`)

- **More PC makers in the Bloatware check.** Adds MSI App Player, Razer Cortex, Toshiba/Dynabook registration, VAIO messages, and sponsored apps that ship on many makes (Alexa, Hulu, X, Adobe Photoshop Express, Keeper trial, sponsored games). Update and support tools of MSI, Razer, GIGABYTE, VAIO, Toshiba/Dynabook, LG, Huawei and Samsung are protected. Only names that are well known are listed; makers not covered yet (Samsung, LG, Huawei, Xiaomi, Fujitsu, Medion and others) are still to do. **Not tested on a real PC yet.**

## 2026-12-17 (unreleased, branch `build/deep-debloat`)

- **Bloatware check now knows the PC makers' extras.** New entries for Dell Customer Connect; HP Registration/Welcome/Privacy Settings; Lenovo Welcome/Reach/Feedback; ASUS GiftBox; Acer Collection/Jumpstart/Registration; and the preinstalled Microsoft 365 shortcut app, Clipchamp, personal Teams, Feedback Hub and Tips. Maker update and support tools, and drivers, stay protected. **Not tested on a real PC yet** (fake-data tests only, run by GitHub). Driver cleanup and maker background tasks, services and start-up items are noted as later work in the Master Build Plan.

## 2026-12-17 (unreleased, branch `build/android-sac-check`)

- **Android check warns about Smart App Control.** The Android spyware check now reads Smart App Control's state (read-only, no admin) before anything else. If it is ON it stops at once with a plain message (AndroidQF's Windows file is unsigned, so Windows would block it; use another PC) instead of failing later; in evaluation mode or when unknown it warns and continues. `Get Android Tools.ps1` also ends with the live warning. Smart App Control is never changed. New pure functions `Get-SacStateName` / `Get-SacState` / `Get-SacAndroidWarning` with tests.

## 2026-12-17 (unreleased, branch `build/android-tools-setup`)

- **Android tools in one step.** New `Tools/Get Android Tools.ps1` fetches adb (Google Platform-Tools, `adb.exe` must be signed by Google) and AndroidQF (Amnesty International; SHA-256 must equal GitHub's published digest) from their official sources, after you type YES. The Android spyware check now offers to run it first (before the Linux step) and puts `Tools\adb` on the path. Never runs what it downloads, no admin, nothing changed in Windows; WSL and MVT are still set up by the check itself and explained honestly, and the unsigned AndroidQF file is noted as blocked by Smart App Control. New: `Engine/Android Tools Library.ps1` (pure), `Tests/Android Tools Tests.ps1` (in CI), `Docs/Android Tools.md`.

## 2026-12-17 (unreleased, branch `build/installer-keep-data`)

- **Fix: updating with the one-file installer no longer deletes your Backups or downloads.** Found while testing the update path: `Install-PC-Security-Toolkit.cmd --update` kept Reports, Config and Logs but threw away `Backups` (the Network Guard and Recovery snapshots) and the downloads you chose (`Tools\Offline Voice`, `GeoIP`, `MacVendors`, `adb`, `androidqf`). It now keeps them all. Checked on a scratch copy with the old and new installer side by side, and `Tests/Installer Tests.ps1` now fails if the keep list ever drifts from the setup wizard's data folders.
## 2026-12-17 (unreleased, branch `build/file-shredder`)

- **File shredder.** Overwrites one file with random data (1 to 3 passes), cuts it to nothing, renames it and deletes it. Always asks first with a Yes/No window whose default is No. Start it from the shield icon (**Shred a file (asks first)...**), from right-click > Send to (optional, `-InstallSendTo`, no admin), or the command line (`-Preview` changes nothing). Refuses Windows, program, ProgramData and toolkit files, profile data, drive roots, folders, links and shares; a file in use is left intact. Warns about SSDs and USB sticks, cloud-synced folders, hard links and copies in the Recycle Bin or backups. The local log keeps the file name only. New: `Engine/File Shredder.ps1`, `Engine/File Shredder Library.ps1` (pure rules), `Tests/File Shredder Tests.ps1` (in CI), `Docs/File Shredder.md`.

## 2026-12-17 (unreleased, branch `build/bait-vm-and-sac`)

- **Tested on a real PC; two fixes.** Network bait worked end to end on the owner's PC: a High alert within a second, and the go-offline countdown was cancelled. But the knock came from the Docker Desktop/WSL virtual machine on the same PC (MAC 00-15-5D), and the alert called it just *a device*. Knocks from Microsoft virtual network cards are now named *a virtual machine on this PC* and are **Medium**, with no go-offline countdown, since Wi-Fi off would not stop them. The installer was **blocked by Smart App Control**, which refuses every unsigned program with no Run anyway. `Docs/Install and Update.md` now explains this and says never to turn Smart App Control off. Signing the installer is the real fix (owner decision).

## 2026-12-17 (unreleased, branch `build/phase0-safe-install`)

- **Safe install (Phase 0).** New Inno Setup installer (`Installer/PC Security Toolkit.iss`). It installs per-machine to Program Files and adds Start menu shortcuts (Start Here, Watch Mode, Network Rescue, Recovery Mode, Check for updates) and an uninstall entry. `Installer/Install Steps.ps1` is a list of named one-time steps, each with an Undo: the install record, and making only the data folders writable. Uninstall keeps your Logs, Reports, Config and Backups (moved to `%LOCALAPPDATA%\PC Security Toolkit\Kept after uninstall`) unless you choose to remove them. `Engine/Update Check.ps1` asks before updating and checks SHA-256 against the release's `SHA256SUMS.txt`; it refuses on any mismatch. CI (`build-installer.yml`) builds the installer and SHA256SUMS, really installs and uninstalls it on the throwaway runner, and uploads them as an artifact. It never publishes a Release. New tests: `Tests/Installer Tests.ps1` (in CI).

## 2026-12-17 (unreleased, branch `build/phase4-network-bait`)

- **Network bait (Phase 4, network).** Off until you turn it on (shield icon > Network bait, one admin prompt for a `LocalSubnet`-only firewall rule). On a network labelled Home only, Watch Mode opens fake printer (9100), camera (554), router-page (8081), remote-desktop (3389), FTP (21) and telnet (23) ports, skipping any already in use. Each accepts a connection, records the device, and closes it without reading anything. A touch from another device is a High alert naming the device (from Home Network when known), offers the go-offline countdown, and goes in the evidence report. **This was me** trusts a device. The listeners close as soon as the network is not Home. New: `Engine/Network Bait Library.ps1` (pure), `Tests/Network Bait Tests.ps1` (in CI), `Docs/Network Bait.md`.
## 2026-12-17 (unreleased, branch `build/phase4-file-bait`)

- **More bait (Phase 4, files).** The honeypots add fake bank statements, a passport and driver's license scan, a Chrome password export, an old SSH key and a ransomware early-warning file at the top of Documents. That is 9 decoy files in all, with random fake values made at setup. **Decoys never go in a synced folder:** if Documents or the Desktop is in OneDrive, Dropbox, Google Drive or iCloud, they go to a local folder in your profile, and Remove also cleans up the old places. The alert window has **Go offline now** (Wi-Fi and Bluetooth off), records the touching program's SHA-256, and bait alerts are part of the Defend evidence report. Existing setups show **Re-arm honeypots** to pick up the new decoys. Network bait follows in its own pull request.
## 2026-12-17 (unreleased, branch `build/phase3-home-devices`)

- **Home Network (Phase 3).** On a network labelled Home only (refused in code on School, Work and Public), `WATCH MODE Windows.bat` option 8 and the shield menu list every device on the home network: name, type, address and maker. One light ping pass (/24 or smaller only) and one SSDP question fill the list, with no port scans, logins or passwords. Makers come from the offline IEEE list (option 9, `Tools/Get MAC Vendor Data.ps1`). Private (random) phone addresses are shown as such, and can be merged and named. Watch Mode reads Windows' neighbour table about once a minute (passive) and raises a Medium alert when a new device joins, after a 7-day learning week. New: `Engine/Home Network Library.ps1` (pure), `Engine/Home Network Reader.ps1`, `Engine/Home Network.ps1`, `Tests/Home Network Tests.ps1` (fake data, in CI), `Docs/Home Network.md`. Built by Claude instead of Gemini, at the owner's request.

## 2026-12-17 (unreleased, branch `build/build-plan-docs`)

- **The Master Build Plan is in the repo.** `Docs/Master Build Plan.md`, the per-AI instruction files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`) and the Phase 0 and Phase 3 build briefs were written on 2026-12-11 but never reached main. The plan now has a status column: Phase 1 Spy Check merged, Phase 2 Defend buttons merged. It also records two owner decisions: Windows first, and Claude may merge its own pull requests after every required check passes.
## 2026-12-17 (unreleased, branch `build/phase2-defend-buttons`)

- **Defend buttons (Phase 2).** Watch Mode's shield menu has a new **Defend this PC** list: go offline (Wi-Fi and Bluetooth off through Windows' own radio switch, no admin), turn them back on, disconnect from this Wi-Fi, forget this Wi-Fi, stop saved open networks joining by themselves, block an address on this PC (both directions, refuses your router and this PC), remove those blocks, reset DNS, proxy and hosts, and save an evidence report (times, addresses and SHA-256 fingerprints, no legal claims). On School and Work networks, **Report to IT** copies a short summary without your file paths; nothing is sent. After a High spying alert Watch Mode offers airplane mode with a **30-second countdown** and Cancel / Go offline now. Admin changes take a recovery snapshot and go through Verified Run (you see the script and type RUN). The hosts reset keeps the toolkit's own sections (AI blocks, Family Plan, Family Schedule) and Docker Desktop's `*.docker.internal` names. New: `Engine/Defend Library.ps1` (pure), `Engine/Defend Actions.ps1`, `Tests/Defend Tests.ps1` (fake data, in CI), `Docs/Defend Buttons.md`.

## 2026-12-17 (unreleased, branch `build/spy-check`)

- **Spy Check is now actually in the toolkit.** It and the network labels were built on 2026-12-11 and described in that day's entry below, but their code never reached main. Watch Mode now asks "Is someone watching my traffic?" about once a minute: fake Wi-Fi copies (evil twin), the router's address being taken over (ARP spoofing), new trusted root certificates, DNS changes and new network adapters. Everything is read-only and needs no admin. `WATCH MODE Windows.bat` option 7 and the tray menu label a network Home, School, Work or Public. Tests: `Tests/Spy Check Tests.ps1` and `Tests/Network Label Tests.ps1` (fake data, in CI).

## 2026-12-17 (unreleased, branch `build/flag-chat`)

- **Country flag behind the Advisor chat.** Settings → Appearance → *Advisor chat background*: pick one of 41 country flags (or Plain). The flags are simple drawings made in the page, so nothing is downloaded. A see-through layer in the theme's own colour keeps messages readable on dark and light themes, and the flag stays put while the chat scrolls. Saved in this browser.
## 2026-12-17 (unreleased, branch `build/bloatware`)

- **Bloatware check** (Privacy & Network). Finds trial antivirus, preinstalled games and streaming apps, driver updaters, PC cleaners, toolbars and apps from companies in China or Russia. Each item says honestly whether it sells your data, sends it abroad, shows adverts or is just clutter. Tick and remove through Verified Run (Store apps for all users; desktop programs open their own uninstaller). Drivers, PC-maker update tools and Windows parts are never listed. Also detects and can switch off firmware reinstalls (WPBT). Logic in `Engine/Bloatware Policy.ps1`, tests in `Tests/Bloatware Policy Tests.ps1` (run in CI), guide in `Docs/Bloatware Check.md`.
## 2026-12-17 (unreleased, branch `build/win7-theme`)

- **Windows 7 Aero theme.** A new theme in Pick a Theme; the existing themes are unchanged. It gives the dashboard a blue Windows 7 desktop, white windows with glass title bars, glossy grey buttons that glow blue on hover, a dark glass taskbar for the tabs, Windows 7 list headers, text boxes and balloon-style notices, Aero-framed dialogs, the green Windows 7 progress bar and Windows 7 scrollbars. The theme id is `aero`, because saved theme names are letters only.

## 2026-12-17 (unreleased, branch `build/offline-voice`)

- **Offline natural voice for the Advisor.** Optional install (about 197 MB, no admin): whisper.cpp listens and Piper speaks with the natural-sounding Lessac voice, both on this PC. Your local Ollama model or the offline rules still answer. The Conversation button then works like a phone call: it stops listening when you pause, answers aloud, and listens again, and nothing goes to Microsoft or Google. Every download is pinned to a version and checked against its SHA-256 before it's kept. Logic in `Engine/Offline Voice.ps1`, tests in `Tests/Offline Voice Tests.ps1` (run in CI), guide in `Docs/Offline Voice.md`.
- **Slower Windows Vista loading bar.** The segmented bar now takes 5 seconds per sweep instead of 2.2, closer to the real Vista bar.
## 2026-12-17 (unreleased, branch `build/local-checks`)

- **Run every check on your own PC.** `Tests/Run All Checks.ps1` runs the same checks as GitHub: every PowerShell suite listed in the workflow (read from the workflow, so the list stays current), the Python suite, an Engine parse, the ASCII rule and node --check on the page. It prints PASS or FAIL for each, and `-SkipPython` skips the 8-minute Python run.
- **macOS test job removed.** The toolkit is Windows-first, and GitHub's Mac runners often stalled until they were cancelled without running a step, which held up every merge. The Python suite still runs on Ubuntu and Windows. `guest-http (macos-latest)` was also removed from main's required checks.

## 2026-12-17 (unreleased, branch `build/russia-phone-home`)

- **Stop phoning home now covers Russia too, the same way as China.**
  - Apps from Russian companies: Kaspersky, Doctor Web, Yandex, VK / Mail.ru, Lesta Games and 1C. Each can be blocked from the internet with per-program firewall rules, and Allow again undoes it. For the two antiviruses the card warns that blocking stops virus updates and suggests Windows Security instead. Companies that left Russia (Wargaming, ABBYY, Telegram, JetBrains) aren't listed.
  - Russian AI sites: GigaChat, Kandinsky, YandexGPT / Alice and Shedevrum get their own hosts-file block, separate from the Chinese one. Yandex search and Sber banking keep working.
  - Russian-made AI models (GigaChat, YandexGPT, T-Pro, Saiga, Vikhr and others) are never used by the Advisor or the honeypot review, and are listed with a Remove button if they're in Ollama.
  - Tests: `Tests/Phone Home Policy Tests.ps1`.
- **Fix: an app could stay PARTLY BLOCKED forever.** Windows PowerShell's `*.exe` search also matched leftovers like `WSHelper.exe_temp` (an empty file from a 2024 Wondershare update). The block script rightly skipped it, but the count still included it. Now only real `.exe` files are counted.

## 2026-12-17 (unreleased, branch `build/score-ring`)

- **Score ring drawn as a real circle.** The CSS gradient ring rendered with flattened, jagged edges. It is now an SVG circle (grey track plus a coloured arc that fills to the score), smooth at any size and zoom.
- **Conversation button in the Advisor.** One click turns on spoken replies and listening, and after each answer it listens again, like a phone call. Click End conversation, or stay silent twice, to stop. It was already possible through Settings; now it's one visible button.
- **Fix: refreshing the page could stop the no-window server.** On a reload the old page's closing message could reach the server after the new page's first requests, so the server stopped 20 seconds later. The page now checks in 3 and 12 seconds after loading, which cancels a late closing message. Checked by reloading three times in a row: the server stayed up.

## 2026-12-17 (unreleased, branch `build/vpn-trust`)

- **VPN already on this PC.** The VPN card now lists any VPN that is installed or connected and says whether to trust it. Proton, Mullvad and IVPN are trusted; audited paid VPNs (NordVPN, ExpressVPN, Surfshark, Windscribe, PIA) are fine to keep and left alone. Hola, Urban VPN and Turbo VPN / VPN Proxy Master / Snap VPN / Thunder VPN get a warning with the documented reason. An unexplained connected tunnel is shown as unknown. Read-only: it never removes or switches off a VPN. Logic in `Engine/VPN Trust.ps1`, tests in `Tests/VPN Trust Tests.ps1` (run in CI).

## 2026-12-17 (unreleased, branch `build/route-hardening`)

- **Security fix: honeypot alerts no longer run a file you can edit without admin rights.**
  - The problem: the alert and undo tasks run with admin rights but started `Engine\Honeypot Alert.ps1` from the toolkit's own folder. Any program running as you could have edited it, then touched a decoy, and got admin rights without a prompt.
  - The fix: setup now copies the alert script and the two libraries it loads into `C:\ProgramData\PC Security Toolkit\Honeypots\Engine` and checks each copy against the SHA-256 taken when you clicked. That folder gets a fresh permission list: Administrators and SYSTEM can change it, Users can only read, and Administrators own it. Alert history, the block list and the setup record move to `...\Honeypots\State`, which is also admin-only, so other programs can't hide their own alerts or forge blocks.
  - If you already set up honeypots: the card shows **Security update: Re-arm honeypots**.
- **Family Plan schedule folder** gets the same stronger lock, adding owner and reset to the earlier `icacls` grant, so a folder another program created in advance can't keep control of the SYSTEM runner.
- **Undo** never passes a rule name containing `* ? [ ]` to `Get-NetFirewallRule -DisplayName`, which treats them as wildcards.

## 2026-12-16 (unreleased, branch `build/cross-platform-plan`)

- **Plan for Mac, Android and Chromebook** (document only, nothing built): `Docs/Mac Android Chromebook Plan.md`. It covers what exists today, the phased branches, what each platform can and cannot do honestly (Mac honeypots limited to change/delete tripwires; Android per-app blocking through a local VpnService; Chromebook via the Android app plus a checklist), and four decisions for the owner.

## 2026-12-16 (unreleased, branch `build/family-schedules`)

- **Family Plan sections.** The page is split into tabs: Kids & hours, Websites, Schedules, Safe browsing & DNS, Test my blocks, iPad / iPhone.
- **Timed blocks**, for example "no social media 21:00-07:00 on school nights". A SYSTEM task runs only at the start and end times, at start-up and at sign-in, and rewrites its own marked hosts section. Its runner holds its own logic and settings in an Administrators-only folder. Recovery's "remove Family Plan" removes the task, the section and the runner.
- **Test my blocks** asks this PC's resolver what each blocked site points to. Timed blocks are expected to be reachable outside their hours. It also shows browser rules, SafeSearch and the DNS filter. Read-only. See `Docs/Family Plan Schedules and Block Test.md`.

## 2026-12-16 (unreleased, branch `build/phone-home`)

- **Stop phoning home.** A new card lists installed apps from companies based in China (Wondershare, ByteDance, Tencent, NetEase and others). **Block internet** adds outbound firewall rules ("Toolkit Block Outbound ...") for the app's program files, so it keeps working offline. Updates that add files show as partly blocked.
- **Block Chinese AI chat sites** (DeepSeek, Qwen, Kimi, Doubao, GLM, ERNIE, MiniMax and others) with a marked hosts section. Block, unblock and allow-again go through Verified Run.
- **Advisor never uses Chinese-made models.** DeepSeek is removed as a cloud provider. Chinese-made models are hidden from Load models, refused on save and in chat, and skipped by the local auto-pick. They can be removed from Ollama with a confirm. See `Docs/Stop Phoning Home.md`.

## 2026-12-16 (unreleased, branch `build/honeypots`)

- **Honeypots.** Decoy files (Documents and Desktop), a fake saved PuTTY password in HKCU and a disabled `admin_backup` account. Windows audit events start a scheduled task only when a decoy is touched: no resident process, no CPU use while you work. The task gets only the event record number. Defender, Search, svchost and OneDrive are ignored only from their real folders.
- When a decoy is touched, a local Ollama model (only if already running, never a Chinese-made model) explains the alert and a window asks "Was this you?". **Block** adds a `Toolkit Quarantine ...` firewall rule for that one program or address; nothing is deleted or killed, and one click on Undo removes it. Auto-block after a countdown (15-600 s) is opt-in.
- Setup and Remove go through Verified Run; Remove restores the previous audit settings. New pure library `Engine/Honeypot Policy.ps1` with tests in CI. See `Docs/Honeypots.md`.

## 2026-12-16 (unreleased, branch `build/hidden-launch`)

- **No console window.** The installer's new "PC Security Toolkit (Owner Mode)" shortcut starts the server with `conhost --headless ... -Hidden`. "Is this your own computer?" becomes a Yes/No dialog, remembered per PC and user as a hash. Startup errors show as dialogs. The server stops by itself 20 s after the dashboard closes, or after 15 minutes with no requests; the page pings every 2 minutes. The batch files are unchanged.
- **No fixed port.** Without `-Port`, each launch uses a random port in 49152-65535 from the crypto RNG, skips the last 8 used and checks it can bind. The server refuses to start unless the prefix is exactly `http://127.0.0.1:<port>/`. A second launch reopens the running Owner server, using a session file that holds port, pid and mode, never the token. New pure library `Engine/Launch Policy.ps1` with tests in CI. See `Docs/Hidden Launch and Random Port.md`.

## 2026-12-16 (unreleased, branch `build/vpn-launchers`)

- **VPN buttons** on Privacy & Network for Proton VPN, Mullvad and IVPN. Open starts the installed app only after its signature is checked against that VPN company. Install runs `winget install --id <id> --exact --source winget` through Verified Run, so you see the script and type RUN. winget checks the installer's fingerprint, and you accept the VPN's licence yourself; the toolkit never auto-accepts or installs silently. With no winget, the official download page opens. New pure library `Engine/VPN Launchers.ps1` with fake-path tests (`Tests/VPN Launcher Tests.ps1`, in CI). See `Docs/VPN Buttons.md`.

## 2026-12-16 (unreleased, branch `build/matrix-explain`, part 2: logs, bug reports, AI and voice)

- **Bug reports now carry the diagnostics.** "Make file & email" builds `Reports\Diagnostics\PCST Diagnostics <date>.zip` with your description, the dashboard activity and debug logs, the last 3 days of server logs, recent Verified Run logs and a scan summary. It shows the ZIP in File Explorer and opens the email draft telling you to attach it. User name, PC name, profile path, Wi-Fi name, emails, passwords, API keys and the session token are replaced first. Nothing is sent by the toolkit. New pure library `Engine/Diagnostic Bundle.ps1` with 18 fake-data tests (`Tests/Diagnostic Bundle Tests.ps1`, in CI).
- **Logger.** Dashboard logs are kept between visits (300 activity / 800 debug lines), record tab changes, failed actions with the server's message, script errors with stack, and console warnings. Every WARN/ERROR is also written to the server log in the Logs folder (rate-limited). Settings shows the activity, debug or today's server log, with "warnings & errors only", Copy, Open Logs folder and Clear.
- **AI.** The page gave up after 35 seconds while the server waited up to 5 minutes for a local model, so slow local answers were lost. The page now waits, shows "Thinking... Ns" and has a Stop button. The quick Ollama route skips embedding models (such as `nomic-embed-text`, which cannot chat), prefers the model chosen in AI settings, removes `<think>` sections and reports why it failed instead of failing silently.
- **Back and Forward, like a browser.** The header has ‹ Back and › Forward. Alt+Left / Alt+Right, the mouse's side buttons and a two-finger sideways swipe on the touchpad do the same (the swipe works the same way as in StudyGOAT). Opening a new tab after going back clears Forward, as in Edge or Chrome. The browser's own swipe can no longer take you off the dashboard.
- **Voice.** Voice settings are remembered. Pick the voice (voices "on this PC" are listed first) and speed, with a Test button. Long replies are spoken sentence by sentence so they are not cut off. Talking stops the advisor speaking. You see your words as you speak. Clear messages for a blocked or missing microphone. Hands-free stops after two silent turns. Voice typing uses the browser's online speech service (Microsoft in Edge, Google in Chrome); the toolkit now says so and asks once before using it.

## 2026-12-16 (unreleased, branch `build/matrix-explain`)

- **Privacy & Network matrix explains itself.** Click any tile to see what the toolkit found on this PC, what it means, and (for EXPOSED tiles) exactly what ⚡ Fix will change and how to undo it. Each tile also shows a one-line summary. New pure library `Engine/Control Details.ps1` with 51 fake-data tests (`Tests/Control Details Tests.ps1`, added to CI). Plain-words page: `Docs/Privacy Matrix.md`.
- New tile states: **UNKNOWN** (Windows would not say) and **N/A** (does not apply, for example no Wi-Fi connected). Before, anything unreadable showed as EXPOSED.
- Fixed: Disk Encryption showed EXPOSED on Windows 11 Home when Windows reported no status. It now shows UNKNOWN, explains Home's Device encryption, and opens that Settings page.
- Fixed: the Wi-Fi NetBIOS check looked only at the first Wi-Fi adapter and used a different adapter match from its Fix. It now checks every Wi-Fi adapter, lists every adapter (virtual ones such as VirtualBox, WSL and GNS3 are labelled as reachable only from this PC) and shows where port 139 is open.
- Fixed: the NetBIOS ⚡ Fix firewall rule was named `PCST ...`, which Recovery Mode does not recognise, so restoring a snapshot left it behind. It is now `Toolkit Block NetBIOS 139 (Wi-Fi)`, applies to Wi-Fi only, and is not added twice.

## 2026-12-16 (unreleased, feature branch `feature/mobile-wearable-scanner`, Phase 1)

- New Owner-only `Engine/mobile_scanner/` (Python standard library only). It analyses one Android or Wear OS bug report file that the device user exported, locally and read-only. This is Option A, the approved method. No ADB, device connection, download or installation is involved.
- How it handles consent and data:
  - Consent is asked before the file is opened.
  - Archives are read in memory with decompression limits and are never extracted.
  - The source file is hashed before and after the scan.
  - Reports are redacted and written to a new folder readable only by the current user.
- Reports use the six classifications. A device is never declared clean.
- Indicator files are supplied by the owner, never downloaded. Reports carry the CC BY 4.0 attribution when the Echap stalkerware indicators are used.
- ADB, AndroidQF, Wear OS over wireless debugging, iOS backup (MVT), the Apple Watch method and vendor export review stay disabled in code.
- Tests: 42 synthetic-data tests (`Tests/test_mobile_scanner.py`). The Guest package test now fails if any mobile scanner file appears in the Guest ZIP.
- iPhone/iPad backup description-file reader (`ios-backup`, `ios-list`). It reads Info.plist, Manifest.plist and Status.plist only. It needs no password, does not use MVT and never decrypts anything. It is tested on synthetic backups (15 tests). After the licence review in assessment 5.4, the owner approved enabling it on 2026-12-16. The MVT method is now the `ios-mvt` command and is still disabled.
- Owner dashboard: a new **🛡️ Phone & Watch Check** card in the 📱 tab, with official Apple, Android and Echap links. It starts the scanner's new `guided` menu in a console window, through the `phone-check` target of `/api/privacy-open`. It needs Python 3 to be installed already and never installs it.
- **Scan log:** every scan writes `scan.log` (steps, timings, counts, errors with a scrubbed traceback, no personal data) next to its report; `--verbose` prints it live. Unexpected errors now leave the log and a "Scan incomplete" report and exit with code 5 instead of crashing. Five new tests check this, including that a planted path and e-mail in an error message are masked.
- Reports, the guided menu and the dashboard card now end with **"When you are done (remove or protect the files)"**:
  - delete the backup in Apple's app, or archive it as evidence; delete the bug report and report folder
  - turn on BitLocker or Device encryption; deleting cannot guarantee removal on SSDs and flash drives
  - keep evidence on an encrypted USB drive

  The toolkit itself still deletes nothing. The card also gained Microsoft Store buttons and links for Apple Devices and iTunes (new `itunes` target in `/api/open`), plus Apple's iTunes for Windows page.
- Assessment revision 4: Apple's backup pages and the iTunes for Windows and macOS licences were read directly. 5.4(c) is resolved and 5.4(a) is mostly resolved (the Apple Devices app licence was not found). The owner then approved switching on the iOS reader.
- New `Docs/Phone Emergency Quick Card.md`: a printable card covering travel preparation, phone versus carrier faults, keeping a number reachable legally, emergency calling, SIM-swap protection and privacy settings. Section 7 lists official links: Apple and Google links were checked; FCC links are marked as not checked.
- **Independent review fixes (review of 92006bc):**
  1. The older phone routes (`/api/mobile-scan`, `/api/android-uninstall`, `/api/apple-action`, `/api/apple-spyware-check`, `/api/android-spyware-check`) are switched off in the server and the dashboard; their code is kept for review.
  2. Consent is now asked before any backup's description files are opened, including `ios-list` and the guided menu's backup list. The guided menu asks once and the same consent covers the scan.
  3. Reports are written only to verified encrypted storage: BitLocker on (checked without admin rights), otherwise per-file DPAPI encryption to the Windows account (`.protected` files, a new `view` command), or FileVault on a Mac; anything else is refused. Network paths, links, junctions, reparse points, cloud-synced folders and source folders are refused before anything is created. The Windows ACL is read back and verified.
  4. `scan.log` is now structured: only listed events and fields, values limited to short tokens, and errors record only the exception type and code location (never messages or tracebacks). Users are no longer told to send the log.
  5. Device metadata is checked against expected formats before it reaches any report, the console or the log (iOS model, version and build; Android manufacturer, model, version, patch and boot state). Indicator lists are named by source, not file name, and threat names are limited to plain text.
  6. "No known indicators detected" now needs usable indicators of a kind the scan can check; empty or unsupported-only lists make the scan incomplete.
  7. Domains are extracted and matched as whole names (`example.com.evil.test` no longer yields `example.com`); a subdomain match is a review item, not a known indicator. Only a defined STIX subset (`=` comparisons joined by `OR`) is read.
  8. The output path is checked before the source is read and before any folder is created; output inside a backup or the standard backup folders is refused.
  9. The dashboard starts Python only from a PEP 514-registered, Python Software Foundation-signed `python.exe`, in isolated mode (`-I -B`), through `Engine/run_mobile_scanner.py`.
  10. Reports are staged and renamed into place only when complete; Ctrl+C or a failed write leaves a "Scan incomplete" report and no partial files. New tests cover bounded memory, domain floods, interruption, failed writes and recovery.
  - Tests: 49 new regression tests in `Tests/test_mobile_review_fixes.py`, one class per review item.
- Mobile reports now verify the actual destination volume, keep existing folder permissions intact, and require a completed report set before viewing.
- Limitation: validated on synthetic bug reports and backups only. Not reviewed, merged or released.
## 2026-12-16 (unreleased, security hardening, PR #18, awaiting independent review)

Builds on the merged integration (#16); nothing was reverted. Test evidence and limits are in `Docs/Integration Test Report.md`.

**Follow-up from the independent review of 833b8e3:**

- `Engine/Vendor Verification.ps1` now requires the signer certificate to carry exactly one Enhanced Key Usage extension that includes Code Signing (1.3.6.1.5.5.7.3.3). A certificate with no EKU extension is refused (`certificate_without_code_signing_eku`) instead of being treated as valid for any purpose, matching the documented condition. New policy tests cover the pure decision and real in-memory synthetic certificates (no EKU, server-auth only, code signing).
- The Hyper-V lab assessment treats missing or unreadable shared-device information as unknown, not as passed. The collector records which categories it read (pass-through disks, host optical drives, assigned devices); a missing `Get-VMAssignableDevice` cmdlet is now reported as `assigned devices unknown`. If the list is missing, `$null`, or any category was not read, the VM does not meet the preliminary minimum and the issue says to check Hyper-V Manager.

**Follow-up from the independent review of commit 716f923:**

- **Scheduled task: files verified before any code loads.** The scheduled review now hashes its six script files and compares the result with the hash recorded in the registered task *before* it loads any supporting module. The files are held open (no writing, renaming or deleting, including of their folders) from hashing until loading has finished, so the bytes checked are the bytes loaded. Before this, the supporting modules were loaded first and checked afterwards, so tampered module code could run before the refusal.
- **Scheduled task: permissions checked on every run.** Folder and file permissions are now checked again before each scheduled run, not only at registration. The check is an allowlist: only you, SYSTEM, Administrators and TrustedInstaller may hold modify rights on the toolkit files, the toolkit folders or any folder above them. A specific other account is refused, not just broad groups. The owner of each file and folder must also be one of those accounts, and permissions that cannot be read are refused.
- **VM check is preliminary.** The Hyper-V check is now labelled preliminary and never reports a VM as "ready" or isolated. Checkpoints are listed, not trusted: the toolkit cannot tell whether a checkpoint was taken while the VM was clean. A Private virtual switch is no longer accepted as isolation; any connected adapter is an issue.
- **Disposal lab file identity.** The synthetic-only lab now records each fixture's volume serial number and NTFS file ID when it creates the fixture. It then requires the whole file to still be the exact synthetic pattern, not just the header. All checks are repeated through the single exclusive handle that does the overwrite, rename and delete, so the file cannot be swapped between check and use. Production file erasure stays disabled.
- **Defender contradictions.** Contradictory output is now reported as `ambiguous`. Examples: a detection list together with an error, "found no threats", exit code 0, a missing threat list, or a list longer than the count. Output with no usable evidence is reported as `incomplete`. Neither state is ever clean or a confirmed detection; threat names from ambiguous output are shown only as "possible".
- **Settings shortcuts wording.** The Owner settings shortcuts now answer `launch: requested` and `windowVerified: false`, and say the toolkit cannot confirm that a window opened. The documentation no longer presents a successful API response as a verified settings window.


- **Guest/Owner separation.** The dashboard now declares its mode (`X-Toolkit-Mode`). A busy port is reopened only if the server there is a toolkit in the same mode. Otherwise a separate session starts on a free port. A Guest launch can no longer reopen an Owner dashboard, and the reverse is also blocked. Both can run side by side, and Guest stays read-only.
- **Malware-analysis VM check fails closed.** Unknown settings count as unsafe, and a checkpoint alone never qualifies. The check covers:
  - network adapters (none; since the review follow-up, a Private switch is an issue too)
  - the guest file-copy service
  - enhanced session (clipboard, drive and device redirection)
  - automatic start
  - pass-through disks and DVD drives, and assigned devices
  - checkpoints

  The result is a preliminary configuration check, not a statement that the VM is safe or isolated.
- **Verified vendor launch (HitmanPro, Malwarebytes, Microsoft Defender).** Before launch the toolkit checks:
  - Authenticode status is `Valid`
  - the certificate allows code signing
  - the certificate's own Organization (O=) field exactly matches the vendor, read with a quote-aware parser

  It then starts the program while holding a handle that blocks writes, renames and deletes, so the file cannot be replaced between check and launch.
- **Microsoft Defender results.** Exit code 2 counts as a detection only when the output names threats. Contradictory output is `ambiguous`, and error or empty output is `incomplete`; neither is ever clean (see the follow-up above). Threat names are printed; raw output is not.
- **Scheduled review task.** The registered task is checked against what the toolkit would register:
  - user, Limited run level, Interactive logon
  - exactly one action, with the expected executable, arguments and working folder
  - one daily trigger with a 1, 7 or 30 day interval
  - an integrity hash of the toolkit files

  A changed task, or toolkit files changed since registration, refuses to run, shows `Task definition check FAILED` and can still be removed. Scheduling is refused when other users could write to the toolkit folder. Last-run codes are explained: 0x0 means success; everything else is reported as not succeeded, with its code.
- **Secure-disposal preflight.**
  - Windows is asked for the file's final path. Short 8.3 names, junctions, mount points, `subst` drives, links and network paths are blocked, as are trailing dots and spaces, `\\?\` prefixes and `..` segments.
  - Custom cloud-sync folders are found: OneDrive accounts (registry and environment), Dropbox `info.json`, iCloud and Box. Cloud placeholder files are blocked too.
  - Wording follows NIST SP 800-88 Rev. 2 and never claims every copy is unrecoverable. **Erase is still disabled.**
- **Browser companion.**
  - Firefox first-party isolation: before this fix, the review failed outright when isolation was on. Isolated cookies are now protected, and removal passes Firefox's isolation key.
  - Website names are checked more strictly: no IP addresses, shared suffixes (`co.uk`, `github.io`, ...), credentials, ports or paths.
  - Sign-in cookie protection is broader: common framework session, CSRF and remember-me names, `__Host-` and `__Secure-` prefixes, and SameSite=Strict cookies.
  - Existing per-cookie allowlist entries keep their key and still work. Automatic deletion remains off.
- **Network Guard.** The check now resolves simple variables and line continuations, and recognizes more ways to disable a service:
  - `-StartupType:Disabled`, `-StartMode`, `ServiceStartMode` and `.SetValue(...)`
  - `reg /d 0x4`

  It flags dynamic code it cannot verify. The STOPPED message says pattern matching cannot prove a script is safe.
- **Analysis workspace (Owner menu 9-12).**
  - Cases now have an ID and title.
  - Append-only notes, status (open, monitoring or closed), linked Defender detections and manual tool results. Quarantine stays managed by Defender.
  - Each authorized hash lookup is recorded.
  - A printed (never executed) plan builds an offline Hyper-V analysis VM that meets the lab checks.
- **Disposal lab (development only).** A candidate single-file overwrite routine that can act only on synthetic fixtures inside a marked temp lab folder, on a machine flagged disposable, with an explicit acknowledgement phrase. It is not reachable from any menu and not packaged. It never claims physical removal, and on SSDs it reports that file overwrite is not effective.
- **Owner menu** exits cleanly at end of input instead of looping.
- **Tests added or made stricter.**
  - A failed or timed-out Defender scan no longer passes. The harmless file must be `no_detections_reported`; EICAR must be `detections_reported`, named, and the file retained.
  - Task Scheduler must return 0x0 and write a report.
  - Tamper tests: run level, extra action, modified toolkit file, broad folder permissions, foreign task.
  - Scheduled Defender QuickScan run through Task Scheduler.
  - Vendor lock, look-alike signer, tampered and unsigned tests. Real HitmanPro (Sophos Ltd) and Malwarebytes (Malwarebytes Inc) downloads had their signatures verified; they were never run.
  - Real Firefox with first-party isolation, and Firefox's native site-access prompt (decline, then accept).
  - Google Chrome, Microsoft Edge and Brave.
  - Disposal alias and cloud-root tests, the disposal lab, Watch Mode camera/microphone detection, Owner settings shortcut API responses (launch accepted; windows not verified), and mode-isolation tests.

## 2026-12-16 (unreleased, integration of PRs #10, #11 and #12)

- Merged Network Rescue (#10), Watch Mode (#11) and Browser Privacy / Guest inventory / Owner Security Review (#12). Conflicts were only in the CI workflow, README and changelog; both sides were kept.
- Security: Owner Mode now starts HitmanPro only when its Authenticode signature is valid and the signer is Sophos Ltd or SurfRight B.V. Before this, any file with the expected name in `Tools\` was launched. Signer matching for Malwarebytes and HitmanPro is a shared, tested pure function (`Test-VendorSigner`).
- Owner Security Review:
  - The Defender cache scan reports `no_detections_reported`, `detections_reported`, `failed` or `timed_out`. Unknown exit codes are never reported as clean.
  - The secure-disposal preflight refuses protected files (toolkit, profile files, `.git`, cloud-sync folders, containers and backups) and explains, per storage type, what HDD, SSD and unknown media allow. Erase remains disabled.
  - The VM isolation review grades each Hyper-V VM for lab use and lists checkpoints. It also lists Defender's quarantine read-only, lists saved hash-only cases, and offers an optional hash-only VirusTotal lookup.
- Browser companion 0.2.0: Firefox 128+ manifest support, a site-level "keep signed in" list, and interval validation.
- Tests:
  - new `Engine/Owner Review Policy.ps1` fixtures
  - hostile synthetic disposal fixtures on Windows (hard link, alternate stream, hidden, read-only, open handle, junction, outside scope, protected names)
  - Task Scheduler register/inspect/run/duplicate/remove tests and Defender cache scans (harmless file and the EICAR test string), only on disposable GitHub Windows runners (`PCST_DISPOSABLE_WINDOWS=1`)
  - a read-only Windows integration probe and Firefox `web-ext lint`
- Known limitations: see `Docs/Integration Test Report.md`. Edge, Brave and a real Firefox run, Hyper-V, Windows Sandbox, the Rescue Link two-PC cable mode and native permission prompts have not been tested on a real or disposable desktop Windows VM.

## 2026-12-15 (unreleased prototype)
- Owner Mode Browser Privacy & Tools tab: optional local browser companion, Windows privacy/security settings links, Malwarebytes launcher with vendor fallback, empty isolated Sandbox profile, and official security-tool and secure-disposal guidance.
- Guest Mode browser presence inventory on Windows/macOS/Linux; no cookie database content or new Guest permissions. Missing registry observations remain unknown.
- Windows Owner Security Review: selected Defender cache scan, visible opt-in limited Task Scheduler review/optional Defender QuickScan, Defender history, Hyper-V audit, persistent local hash-only cases and secure file disposal preflight (erase disabled).
- Companion: limited tracker matching, exact-cookie allowlist, explicit selective deletion, optional periodic review. No automatic deletion or whole-PC antivirus. See [scope, limitations and next steps](Docs/Browser%20Privacy%20and%20Security%20Expansion.md). Windows and installed-browser validation pending.

## 2026-12-11 (unreleased)

- Added Spy Check ("Is someone watching my traffic?") to Watch Mode, read-only and no admin (`Engine/Spy Check Library.ps1`, `Docs/Spy Check.md`):
  - Evil twin / WiFi Pineapple: open or weaker copies of your Wi-Fi, open networks using a saved secured network's name, joining an open copy. Needs Windows location permission for Wi-Fi scanning; says so instead of failing.
  - Risky saved open networks that join automatically.
  - ARP spoofing: another device claiming the router's MAC address, or the router's MAC changing.
  - New trusted root certificates, with known-bad (Superfish, eDellRoot), inspection-tool, security-product and policy-installed cases explained separately.
  - DNS changes (quiet while a VPN is up) and new virtual network adapters.
  - Learning week per network, each change reported once, two medium signs together become High, School/Work explanations for IT-installed certificates.
- Added network labels (`Engine/Network Label Library.ps1`): Home, School, Work or Public per network, keyed on name plus router MAC; unlabelled networks are Public, and home-only features are refused elsewhere. Label from `WATCH MODE Windows.bat` > 7 or the tray menu.
- Watch Mode tray menu: "This network is..." and "Test the alarm".
- Added `Tests/Spy Check Tests.ps1` and `Tests/Network Label Tests.ps1` (fake data only) to CI.
- Added `Docs/Master Build Plan.md`, the shared rulebook for building the next features with several AI assistants, with `CLAUDE.md`, `AGENTS.md` and `GEMINI.md` pointers and build briefs.
- Added Watch Mode (`WATCH MODE Windows.bat`, `Engine/Watch Mode.ps1`), a visible, read-only guard with a tray icon:
  - Camera: reads Windows' camera service log, which is how newer Windows 11 records camera starts, plus the consent-store usage record. It names the likely app, groups repeats, and alerts for apps not on the approved list (`Config/watch-approved.json`).
  - Microphone: reads Windows audio recording sessions, which give the exact program in real time. High for unsigned programs; signed Windows components are log-only.
  - Connections: reports which program talks to which network owner and country (offline). High alerts for incoming connections from the internet, remote-control software, unsigned programs, and programs in Temp or Downloads. It also reports programs that open ports to the network.
  - Changes: startup items, services, scheduled tasks, accounts, Defender, firewall, hosts file, proxy, Remote Desktop, network-critical services, USB drives.
  - Alerts are rate-limited (once an hour), and each one says what it means and what to do.
  - Logs go to `Reports/Watch Mode/` as JSONL, plus a compact daily digest for AI assistants.
  - Other modes: `-Once` for a one-time "who is my PC talking to" view, `-Json`, and `-Install` for a Startup-folder shortcut (no admin needed).
- Added `Engine/Watch Library.ps1`, pure, testable functions for consent parsing, verdicts, GeoIP range lookup, snapshot diffing and rate limiting.
- Added `Tools/Get GeoIP Data.ps1`, which downloads DB-IP Lite country and ASN data (CC BY 4.0) into git-ignored `Tools/GeoIP/`. Lookups are offline after that.
- Added `Tests/Watch Mode Tests.ps1` (54 checks, fake data, no OS changes) and ran it in CI.
- Docs: added `Docs/Watch Mode.md`, including "a country is not proof" guidance.

## 2026-12-09 (unreleased)

- Added Network Rescue (`NETWORK RESCUE Windows.bat`, `Engine/Network Rescue.ps1`):
  - offline Diagnose, Check and Fix for a PC that lost Wi-Fi or internet
  - Diagnose walks the real service dependency chain (WlanSvc -> Wcmsvc -> WinHttpAutoProxySvc ...), flags disabled network-critical services, adapter, radio, proxy and firewall problems, and Service Control Manager errors since boot
  - Fix restores only Disabled services, after timestamped registry backups. It falls back to the registry Start value when a service refuses `sc config` by design, and reports when a restart is needed. It never restarts the PC.
- Added `Engine/Network Guard.ps1`: the shared list of network-critical services, script scanning, the dependency walk, the subnet picker and tweak-tool trace detection.
- Verified Run now refuses scripts that would disable a network-critical service (Set-Service, sc.exe, or a registry Start value of 4). It fails closed if the guard file is missing.
- Recovery Mode:
  - snapshots now include network-critical services
  - restoring a start type falls back to the registry when `sc.exe config` is denied (previously it reported success without checking)
  - Defaults repairs Disabled network-critical services
- Added Tweak Tool Audit (`Engine/Tweak Tool Audit.ps1`):
  - detects traces of Win11Debloat, WinUtil and O&O ShutUp10, plus start-type changes from event 7040
  - `-Mode Launch` takes a snapshot and a restore point, then opens the official page only (nothing is bundled or downloaded)
- Added Rescue Link (`Engine/Rescue Link.ps1`), a two-PC repair over a direct Ethernet cable:
  - WinRM bound to the cable address, with the firewall scoped to the helper's IP and TrustedHosts limited to one IP
  - state recorded before every change, auto-close after 4 hours, and verified undo on both PCs
  - helper menu: Diagnose, Check, Fix, Collect, send file, install driver, run command
  - JSON actions for AI assistants (read-only unattended; changes need a typed confirmation)
  - USB-only Collect mode
- Docs:
  - `Docs/Network Rescue and Rescue Link.md` (incident, lessons learned, 20 scenarios)
  - `Docs/AI Rescue Guide.md`
  - both Master Prompts now say never to disable WinHttpAutoProxySvc and other network-critical services (WPAD is turned off with WpadOverride/AutoDetect only)
- Added `Tests/Network Rescue Tests.ps1`: guard detection, the dependency walk and the subnet picker, using fake data and no system changes.
- Known limitation: the Rescue Link cable mode has not yet been tested end to end on two PCs.

## 2026-12-04 (unreleased)

- Added Owner Mode for Windows: `START HERE Owner Mode Windows.bat` starts the full v3.1 toolkit (`-Mode Owner`) after the user confirms the PC is theirs. Guest Mode remains the default and the curated preview stays Guest-only.
- Owner Mode: admin changes run only through Verified Run (SHA-256 fingerprint, full script shown, type RUN); same token/Host/Origin/JSON checks as Guest Mode, with an 8 MB request limit.
- Owner Mode features: AI advisor (offline, local or cloud API with DPAPI-encrypted keys and redaction), user script modules and presets, "Was I hacked?" read-only check, Apple/Android/Chromebook checklists, iPhone/Android spyware checks (Amnesty MVT/AndroidQF in WSL), parent PIN upgraded to PBKDF2-SHA256 600k with lockout, cache cleanup keeps `.cache` and Playwright.
- Fixed Windows-only test flakiness: the Mac/Linux server now drains small request bodies before refusing, so Windows no longer resets the connection before the client reads the refusal.
- Added `Tests/test_owner_mode.py` (Windows): Guest stays default, Owner Mode keeps the request checks, and refuses to start without the full dashboard.

## 2026-11-28

- Hardened CI workflow permissions and pinned actions; improved log path handling and guest-boundary tests (PRs #5 and #6).

## 2026-11-20 to 2026-11-21

- Integrated read-only scan preview, safer evidence handling and packaging; added Windows test checklist and authentic preview captures (PRs #2 and #4).

## 2026-11-17 to 2026-11-19

- Documented v3.1 source and clarified recovery, USB safety and project limitations.

[Full commit history](https://github.com/test3457890/PC-Security-Toolkit/commits/main) | [Published releases](https://github.com/test3457890/PC-Security-Toolkit/releases)
