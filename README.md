# PC Security Toolkit

[Install and update safety guide](Docs/Install%20and%20Update.md)

[Update history and changelog](CHANGELOG.md)

A local, portable security assessment project for computer owners and learners.
Main branch: scan-only safety preview, based on the documented v3.1 source.
This is not a released v3.2 build or a validated hardening/recovery product.

## Install

Easiest way on another Windows 10 or 11 PC: download [Install-PC-Security-Toolkit.cmd](Install-PC-Security-Toolkit.cmd) (choose **Download raw file**) and double-click it. It fetches the official `main` branch from GitHub and sets the toolkit up in your own user folder, with no admin rights and no signing needed. A setup wizard (`PC Security Toolkit Setup.exe`, to Program Files, with Start menu shortcuts) is built by CI as an optional extra, but it is unsigned, so Windows with Smart App Control on blocks it; see [Install and update](Docs/Install%20and%20Update.md). The ZIP folder works too.

## Start a read-only scan

On Windows 10 or 11, open [Install-PC-Security-Toolkit.cmd](Install-PC-Security-Toolkit.cmd),
choose **Download raw file**, and run it. Setup downloads the official `main` branch archive
from GitHub using built-in Windows tools (`curl.exe` and `tar.exe`), verifies the required
files and PowerShell syntax, installs into `%LOCALAPPDATA%\PCSecurityToolkit\app`, adds
**PC Security Toolkit** (Guest Mode) to the Start menu, and opens the dashboard. Run it
again with `--update` to refresh while keeping `Reports`, `Config`, and `Logs`, or with
`--check-install` to verify an existing copy.

Prefer a manual portable folder or USB copy? [Download the main branch source ZIP](https://github.com/test3457890/PC-Security-Toolkit/archive/refs/heads/main.zip).
For a curated single-folder preview with checksums and without legacy launchers or bundled
binaries, use the latest successful CI artifact. See [Download and Run](Docs/Download%20and%20Run.md).

Download the curated preview or clone main, extract it, and open the launcher for your OS:

| System | Launcher | Requirement |
|---|---|---|
| Windows | `START HERE Windows.bat` | Windows PowerShell; basic checks use current-user permissions |
| macOS | `START HERE Mac.command` | Python 3 |
| Linux | `bash "START HERE Linux.sh"` | Python 3 |

The launcher opens a local dashboard. Confirm that you own the computer or have
permission to inspect it and that its policies allow this software, then choose
Scan this PC. No scan starts automatically. Do not run as administrator for Guest
Mode. If application controls block execution, stop and ask the administrator for
an approved option. Do not disable Defender, Smart App Control, Secure Boot, firewall,
UAC, updates or organization controls to run this project.

The preview does not change OS controls, run elevated actions, install helpers,
launch external tools or automatically save toolkit logs/config/reports. Graphite
is the default. Choose Graphite Light for white panels, or Classic Midnight for
the original dark theme. Guest theme changes last only for the page session.
Export JSON report is an explicit browser download;
the browser chooses its location. The restricted summary excludes raw evidence and
free-text findings by allowlist. Review every export before sharing it.

Choose End session, confirm the launcher finishes, close the page and safely eject
the drive. Closing a browser tab alone does not stop the server. OS/browser/network
records can remain. This software makes no zero-trace or anonymity guarantee.

## Owner Mode (Windows, your own PC only)

Guest Mode above stays the default. For a computer you own, the full v3.1 toolkit
(with fix buttons) can be started separately with `START HERE Owner Mode Windows.bat`.
It asks you to type YES to confirm the PC is yours, then runs
`Engine\Toolkit Server.ps1 -Mode Owner`, which serves `Engine/Live Toolkit.html`.

- Every administrator change goes through `Engine/Verified Run.ps1`: the script gets a
  random name and a SHA-256 fingerprint, is shown in full, and runs only after you type RUN.
  It stops if the file changed after it was fingerprinted.
- The same token, Host, Origin, JSON and request-size checks as Guest Mode apply
  (Owner Mode allows larger bodies, up to 8 MB, for scripts, saved modules and reports).
- Owner Mode keeps logs, settings and reports in the toolkit folder (`Logs`, `Config`, `Reports`).
- Included: Script Builder with your own modules, presets and an editable final script;
  AI advisor (offline rules, local AI, or a cloud API with your own key, encrypted with
  Windows DPAPI and with personal details redacted before sending); "Was I hacked?"
  read-only check; Apple, Android and Chromebook checklists; iPhone/Android spyware checks
  with Amnesty International's MVT and AndroidQF (run in WSL); Family Plan with a
  PBKDF2-SHA256 (600,000 rounds) parent PIN; Recovery Mode.
- Apple devices are read-only. Android app removal is limited to apps the user installed.
- The curated preview ZIP stays Guest-only: it does not include the Owner launcher or
  `Live Toolkit.html`, and `-Mode Owner` refuses to start without them. Use `git clone`
  for Owner Mode.

Guest and Owner sessions never share a server. Each dashboard declares its mode, and
a launcher reopens an existing window only when the server already running on that
port is a toolkit in the *same* mode. Otherwise it starts a separate session on a free
port, so a Guest launch can never land in an Owner dashboard.

Owner Mode is the restored v3.1 toolkit, not the planned Secure Session USB below, and
the rollback limits in "What changed from v3.1" still apply. Never use it on a borrowed,
school or work computer.

## Network Rescue (Windows, no internet needed)

`NETWORK RESCUE Windows.bat` is for a PC that lost Wi-Fi or internet access:

- **Diagnose** (read-only) walks the real Windows service dependency chain and names the service that broke it. For example: `WlanSvc -> Wcmsvc -> WinHttpAutoProxySvc` is Disabled, giving error 1068.
- **Fix** (type `FIX`) puts Disabled network-critical services back to their Windows defaults, after timestamped backups.
- **Tweak audit** finds traces of Win11Debloat, WinUtil and O&O ShutUp10. It does not bundle them. `-Mode Launch` takes a snapshot and restore point, then opens the official page.
- **Rescue Link** lets a second PC fix the broken one over one Ethernet cable:
  - scoped to the cable and the helper's single address
  - recorded before any change
  - closes itself automatically
  - prints PASS or FAIL for each undo step
- **Collect** saves reports to the USB stick for a helper or an AI assistant ([AI Rescue Guide](Docs/AI%20Rescue%20Guide.md)).
- **Verified Run** refuses scripts that would disable a service networking depends on. The check follows simple variables, line continuations and the common registry and service commands. It also warns when a script builds code at run time and so cannot be checked. It is a pattern check, so it cannot guarantee that every possible script is caught.

[Read Network Rescue and Rescue Link](Docs/Network%20Rescue%20and%20Rescue%20Link.md). It covers the incident, the lessons learned and 20 scenarios where a second PC is the way out. Rescue Link has been checked for syntax and its read-only parts have been run. The cable link itself still needs testing on two real PCs.

## Watch Mode (Windows, your own PC)

`WATCH MODE Windows.bat` starts a visible, read-only guard with a shield icon near the clock. It alerts when:
- the **camera or microphone** is turned on by an app you did not approve, or by an unsigned program
- a computer on the internet connects **in** to your PC, remote-control software is connected, or an unsigned program (or one in Temp/Downloads) talks to the internet
- Defender or the firewall is turned off, a new admin account or startup program appears, Remote Desktop is turned on, or a Wi-Fi/network service is disabled
- someone may be **watching your traffic**: a fake copy of your Wi-Fi (evil twin / WiFi Pineapple), another device pretending to be your router (ARP spoofing), a new or dangerous root certificate, or DNS changes ([Spy Check](Docs/Spy%20Check.md))

Every program's connections are shown with the **country and network owner**, looked up offline from free DB-IP Lite data, never online. Country is shown as context, not as proof. Watching never blocks, deletes or uploads anything by itself.

**Defend buttons** (right-click the shield > Defend this PC): go offline (airplane mode), disconnect or forget this Wi-Fi, stop open networks joining by themselves, block an address on this PC, reset DNS, proxy and hosts, save an evidence report, and on school or work networks copy a short report for IT. After a High spying alert Watch Mode offers to go offline with a 30-second countdown you can cancel. Every change is a click; admin changes show the exact script first ([Defend buttons](Docs/Defend%20Buttons.md)).

**Bloatware check for PC makers**: finds preinstalled welcome, registration and offer programs from Dell, HP, Lenovo, ASUS, Acer, MSI, Razer, Toshiba, VAIO and Microsoft, and keeps each maker's update and support tools, and drivers, safe. Not tested on a real PC yet ([Bloatware check](Docs/Bloatware%20Check.md)).

**Android tools in one step**: the Android spyware check offers to fetch and verify adb (from Google) and AndroidQF (from Amnesty International) for you, after you type YES ([Android tools](Docs/Android%20Tools.md)).

**File shredder**: overwrite a file with random data and delete it, from the shield icon or right-click > Send to. It always asks first (default No), refuses Windows, program and toolkit files, and tells you plainly what it cannot promise on SSDs and cloud folders ([File shredder](Docs/File%20Shredder.md)).

**Network bait** (Home networks only, off until you turn it on): fake printer, camera, router-page, remote-desktop, FTP and telnet ports that only something looking around your network would touch. They accept, record and close, and are reachable from your own network only ([Network bait](Docs/Network%20Bait.md)).
**Home Network** (only on a network you labelled Home): option 8 lists every device on your home Wi-Fi with its maker and type, and Watch Mode says when a new device joins. It never scans ports or tries passwords ([Home Network](Docs/Home%20Network.md)).

[Read Watch Mode](Docs/Watch%20Mode.md). Option 2 is a one-time look at who your PC talks to and whether anyone is watching your traffic. Option 7 labels the current network as Home, School, Work or Public.

## Browser privacy and security tools (unreleased prototype)

The Windows Owner Mode dashboard adds a Browser Privacy & Tools tab:

- **Browser companion** for Chrome, Edge, Brave and Firefox 128+.
  - Reviews cookie metadata (never values) and lets you remove one suspected tracker at a time.
  - Supports per-cookie and per-site "keep" lists and an opt-in periodic count-only review.
  - Sign-in, session, CSRF, SameSite=Strict and partitioned or first-party-isolated cookies are always protected. Automatic deletion is off.
  - It is not a malware scanner.
- **Owner Security Review console** (`START HERE Security Review Windows.bat`):
  - Defender scan of one browser cache folder: results are reported, never auto-cleaned, and a contradictory result is reported as ambiguous and an unusable one as incomplete, never as clean.
  - Optional scheduled review or Defender QuickScan: a visible, limited task. Before each run it verifies its files against the hash recorded at registration (before loading any of them) and re-checks folder permissions, and it refuses to run if anything changed.
  - Defender detection history.
  - Hyper-V lab check: preliminary and fail-closed. Checkpoints are listed but never assumed clean, and a Private switch is not treated as isolation.
  - Hash-only analysis cases with notes, status and linked detections, plus a printed offline-VM setup plan.
  - Read-only secure-disposal preflight that resolves aliases and cloud-sync folders.
- **Vendor tools.** HitmanPro, Malwarebytes and Microsoft Defender start only after their Authenticode signature is checked and the signer's organization is confirmed, with the file locked against replacement until it starts.
- **Still gated.** File erasure stays disabled. A development-only disposal lab exists for synthetic test files and is not reachable from any menu. Custom quarantine and VM creation are not automated.

Tested on disposable GitHub runners: Defender, Task Scheduler, the disposal checks, and the companion in Chrome, Edge, Brave and Firefox (including Firefox's own permission prompt). Not tested: Windows Sandbox, the Rescue Link two-PC mode, real camera and microphone hardware, and desktop Windows 10/11. See [the expansion scope](Docs/Browser%20Privacy%20and%20Security%20Expansion.md) and the [integration test report](Docs/Integration%20Test%20Report.md).

## Three separate USB roles

| USB | Intended experience | Status |
|---|---|---|
| Toolkit USB | Open launcher, confirm permission, scan an authorized PC | Implemented as a preview; Windows runtime evidence pending |
| Secure Session USB | Insert into an owned, enrolled Windows machine; a visible, deliberately installed helper verifies the credential and starts a reviewed temporary profile | Design only; no host helper or automatic activation included |
| Disposable Workspace USB | Restart an authorized computer and boot a separate, nonpersistent live OS from USB | Design only; no boot image included |

[Read the three USB specification](Docs/Three%20USB%20Modes.md). The third role is
a separately booted OS proposal inspired by disposable live systems. It is not a
Windows insert-and-erase feature. An ordinary USB cannot replace the running OS
on insertion. No mode promises to erase audit logs or bypass managed-device rules.

## What changed from v3.1

The ordinary launchers serve `Engine/Guest Dashboard.html` (Owner Mode, above, is the
separate opt-in exception for your own Windows PC). Servers enforce a
small route allowlist before the legacy dispatch code, require scan consent, check
methods and browser Origin, and bound JSON request sizes. APIs for arbitrary scripts,
cleanup, family/mobile changes, recovery, persistent reports/settings, external tools
and AI are unavailable in this preview, including requests from the old dashboard.

The legacy dashboard, profiles, recovery engine and optional feature code remain in
the source for controlled migration. Their presence does not make them validated.
Standalone profiles and the legacy Recovery launcher still modify Windows and are
outside Guest Mode. Do not use them on borrowed/managed machines or rely on their
snapshots for complete rollback. Broad snapshot restoration can overwrite later
changes; deletions, software updates and several settings have incomplete/no undo.
Back to Windows defaults is not restoration of the user's original configuration.

## Results and known limitations

Selected control observations now distinguish true, false and unknown. Failed macOS
queries and unavailable Linux checks no longer automatically become disabled-state
findings. Windows firewall needs all three readable profiles before returning true;
missing Defender, UAC, BitLocker and Secure Boot observations remain unknown. This
does not certify the other legacy evidence fields. A failed rescan clears the prior
report so it cannot be exported as a current result.

Existing checks are heuristic. Missing APIs/permissions can still produce incomplete
or misleading legacy findings; the preview explicitly displays that limitation and
does not present the old score as a protection percentage. A port or unsigned binary
is not proof of malware. Some Windows queries require elevation; unavailable data
must not be treated as a passed check. Improving per-check evidence and availability
is a subsequent priority.

Windows 10 standard support ended October 14, 2025. Edition-specific lifecycles and
Extended Security Updates need separate verification. Scan capability does not imply
OS support. The toolkit does not automatically upgrade Windows.

The server binds to loopback and uses a fresh per-run API token. These reduce exposure,
but do not establish that the project is invulnerable. Local processes/browser
extensions and a compromised host remain relevant threats. Do not expose the server
through port forwarding, a proxy or public hosting.

No Windows VM restoration, physical USB-loss or elevated-action test evidence is
available for this preview. The new Windows policy can be parsed and fixture-tested
without changing security settings. CI checks are not a substitute for VM evidence.
The package suite also tests actual platform server startup/API shutdown from an
extracted ZIP, with spaces/non-English paths, without invoking host security scans.

## Privacy and dependencies

Scans read system settings, identifiers, processes, ports, startup entries, extension
metadata, conventional browser profile/cache/cookie-store presence counts, and file names/sizes. No browser database or cache contents are read in Guest Mode. They do not request document contents or BitLocker
recovery keys. Results stay in the running page unless explicitly exported. OS and
browser caches/logs are outside that promise. Do not clear logs to conceal activity.
This preview does not invoke optional Ollama/mobile/proprietary utilities through
the dashboard. Outbound behavior of the complete legacy toolkit and optional tools
has not been independently packet-capture validated.

The 34 bundled Windows binaries have a [local byte inventory](Docs/Bundled%20Binary%20Inventory.json).
Upstream package provenance, licenses, notices and redistribution obligations remain
unverified. No root software license has been selected. Public availability alone
does not resolve redistribution rights. Do not publish a binary release until those
questions and the required safety gates are resolved.

## Development and review

- [Verified source review](Docs/Safety%20Review.md)
- [Implementation order and grouped backlog](Docs/Implementation%20Plan.md)
- [Safety testing and VM requirements](Docs/Safety%20Test%20Plan.md)
- [Current preview validation and remaining work](Docs/Preview%20Validation.md)
- [Windows checklist for owner and Claude](Docs/Windows%20Testing%20Checklist.md)
- [Security reporting](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

Run `python -m unittest discover -s Tests -p "test_*.py" -v` with Python 3 and Node
available. On Windows, run `powershell -NoProfile -File "Tests/Guest Policy Tests.ps1"`.
These tests use fixture scans/pure request policies and do not modify OS controls.
Runtime changes need the separately documented disposable-VM evidence before release.
Build the curated source preview with `python "Build Preview.py"`. The ZIP and its
checksum are written to Dist. Existing outputs are never overwritten; use a new
`--output` folder for another build. No raw drives are opened, formatted or imaged.

Keep security updates, endpoint protection, backups and disk encryption in place.
The toolkit is a learning and assessment aid, not a replacement for those controls.

## Screenshots

### Toolkit themes

| Graphite (default) | Graphite Light |
| --- | --- |
| ![Live Toolkit with charcoal panels and blue controls](Docs/Screenshots/Themes/graphite.webp) | ![Live Toolkit with white panels and blue controls](Docs/Screenshots/Themes/graphite-light.webp) |

[Classic Midnight and the Graphite Light mobile preview](Docs/Screenshots/Themes/README.md)

### Scan-only preview

These earlier captures show the scan-only preview in hosted Chromium. The sample
results and mobile Daylight images use a labeled CI test fixture.

![Consent screen of the scan-only preview](Docs/Screenshots/Preview/01%20Consent%20screen.webp)

![Sample results with unknown controls and a visible test fixture label](Docs/Screenshots/Preview/02%20Sample%20results.webp)

![Mobile layout in the light theme with labeled sample results](Docs/Screenshots/Preview/03%20Mobile%20light%20theme.webp)

[View the preview gallery and capture details](Docs/Screenshots/Preview/README.md).
The [legacy v3.1 gallery](Docs/Screenshots/README.md) has nine SIMULATED
Windows examples of the old dashboard and does not represent the scan-only preview.

## Platform references

- [Windows 10 lifecycle](https://www.microsoft.com/en-us/windows/end-of-support)
- [Microsoft AutoRun](https://learn.microsoft.com/en-us/windows/win32/shell/autoplay-reg)
- [Debian Live](https://live-team.pages.debian.net/live-manual/html/live-manual.en.html)
- [Tails limitations](https://tails.net/doc/about/warnings/index.en.html)
