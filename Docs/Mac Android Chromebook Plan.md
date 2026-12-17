# Plan: PC Security Toolkit on Mac, Android and Chromebook

Status: **plan only**. Nothing in this document is built yet. Each phase below gets its own
`build/...` branch, tests and docs, like the Windows work.

## What exists today

| Platform | What runs | State |
|---|---|---|
| Windows | `Engine/Toolkit Server.ps1` + `Live Toolkit.html` | Full: Guest and Owner modes, fixes through Verified Run, Family Plan, honeypots, VPN, phone-home blocks |
| macOS / Linux | `Engine/Mac and Linux Server.py` (Python standard library) + the same HTML | **Scan-only, v3.1.** Mac checks FileVault, firewall + stealth, Gatekeeper, SIP, LaunchAgents, ports. Fixed port 8765. No Owner Mode. |
| Android | `Engine/mobile_scanner` reads an Android **bug report** on the PC | Phase 1, synthetic data only. Nothing runs on the phone. |
| iPhone / iPad | `ios_backup_info.py` reads a local backup on the PC | Works from the PC only. |
| Chromebook | nothing | — |

The HTML dashboard is already shared. The work is giving each platform its own small,
honest "engine" behind it.

## Ground rules (same as Windows)

- Defend, never attack back. Nothing leaves the device. Nothing changes without a click.
- Every change shows its script or steps and needs the owner's OK. The platform's own admin
  prompt is never skipped.
- Where a platform can't do something safely, the toolkit says so and points to the built-in
  tool instead (Screen Time, Family Link, and so on). No half-working imitation.

## macOS

### M1. Mac server to Windows parity (read side)
- Port the launch policy to Python:
  - random loopback port from `secrets`, no recent reuse
  - loopback-only bind
  - session reuse
  - stop when idle
- Same tests as `Tests/Launch Policy Tests.ps1`, written in Python.
- Owner / Guest modes with the same route allowlist idea as `Guest Policy.ps1`.
- New read-only checks:
  - automatic updates (`softwareupdate --schedule`, the `com.apple.SoftwareUpdate` defaults)
  - Remote Login / Screen Sharing / File Sharing (`systemsetup -getremotelogin`, `launchctl print`)
  - login and background items (`sfltool dumpbtm`)
  - configuration profiles (`profiles list`)
  - XProtect version
  - firmware password / Activation Lock state where readable
- Privacy matrix explanations come from a platform-neutral catalog, so the Windows and Mac
  wording stays in step.
- **Launcher:** current macOS doesn't ship a usable `python3`. `/usr/bin/python3` is a stub
  that offers to install the Command Line Tools. Options:
  - (a) keep Python and have `START HERE Mac.command` explain the one-time install
  - (b) ship a small signed binary (Swift or Go)

  Recommend (a) for M1 and decide on (b) before any public release.

### M2. Mac fixes ("Verified Run" for Mac)
- Fixes open in Terminal: the script is shown, the owner types RUN, then macOS asks for the
  admin password itself (`sudo`). The toolkit never sees the password. Snapshot first
  (current settings saved to JSON), and the Mac Recovery page can undo.
- First fixes:
  - firewall + stealth mode
  - Gatekeeper on
  - automatic security updates on
  - Remote Login / Screen Sharing off
  - remove a LaunchAgent the owner picks (moved to a quarantine folder, not deleted)

### M3. Mac Family, phone-home and honeypots
- **Family:** Screen Time is the real tool, and the toolkit walks the parent through it. For
  website blocks it can write a marked `/etc/hosts` section. Timed blocks use a root
  LaunchDaemon with `StartCalendarInterval`, which runs only at the set times, the same idea
  as the Windows "Family Schedule". "Test my blocks" works the same way.
- **Stop phoning home:**
  - Chinese AI sites: the same marked hosts section as Windows.
  - Per-app blocking: pf can't block by app. That needs a Network Extension content filter,
    which needs an Apple Developer ID and Apple's approval. Until then the toolkit lists
    Chinese-vendor apps and recommends **LuLu** (free, open source, by Objective-See) to
    block them, with step-by-step rules.
- **Honeypots, honestly:** without Apple's Endpoint Security entitlement, macOS can't report
  a file being *read* without a resident process. A LaunchAgent `WatchPaths` job can report a
  decoy being *changed or deleted*, which is still a good ransomware tripwire with no CPU use.
  The Mac card will say exactly that.

## Android

There's no PowerShell and no admin rights, so it has to be a small native app.

### A1. Read-only Android app
- Kotlin. The UI is the same dashboard HTML in a WebView, with a narrow JS bridge.
- **No INTERNET permission at all.** Android itself then guarantees nothing can leave the phone.
- Checks Android lets an app read:
  - security patch date (`Build.VERSION.SECURITY_PATCH`)
  - screen lock set (`KeyguardManager.isDeviceSecure`)
  - USB debugging / developer options
  - device-admin apps (`DevicePolicyManager.getActiveAdmins`)
  - enabled accessibility services and notification listeners (the usual stalkerware hooks)
  - apps allowed to install other apps
  - apps from Chinese vendors (installer + package name + signing certificate)
  - offline stalkerware indicators (the same Echap list the PC scanner uses)
- **Distribution:** listing every app needs `QUERY_ALL_PACKAGES`, which Google Play restricts.
  Plan for GitHub releases (and maybe F-Droid) first.

### A2. Stop phoning home on Android
- Per-app internet blocking without root uses Android's local `VpnService`: traffic stays on
  the phone and blocked apps get nothing. This is the same approach as NetGuard. Written from
  scratch, because NetGuard is GPLv3.
- Chinese AI sites are blocked by DNS inside the same local VPN.
- **Limit:** Android allows one VPN at a time, so it can't run alongside Proton VPN or Mullvad.
  The app will say so and let the owner choose.

### A3. Family on Android
- Google Family Link is the real tool, and the app guides the parent through it.
- The app explains **Private DNS** (`family.cloudflare-dns.com`). Apps can't set it
  themselves, so the owner sets it in Settings.
- The A2 local VPN can carry timed blocks too.

**Honeypots on Android:** not offered. An app can only watch its own files, so a decoy would
prove nothing.

## Chromebook

- ChromeOS runs Android apps, so the **A1/A2 Android app is the Chromebook app too**. Recent
  ChromeOS lets an Android VPN app cover the whole system, which makes A2 useful here.
- The Linux container (Crostini) could run the Mac/Linux server, but it can only see inside
  the container, not ChromeOS. It would show misleading results, so the toolkit won't use it.
- **C1. Checklist mode:** a page in the dashboard walks through what ChromeOS doesn't expose to
  apps, ticking items off as the owner confirms them:
  - Enhanced Safe Browsing
  - Secure DNS setting
  - extension review
  - Family Link
  - auto-update / end-of-support date

## Order and size

| Phase | Branch | Size | Needs from the owner |
|---|---|---|---|
| M1 Mac read side | `build/mac-parity` | medium | a Mac to test on, or a tester |
| A1 Android read-only app | `build/android-app` | large | an Android phone for testing |
| C1 Chromebook checklist | `build/chromebook-checklist` | small | none (a Chromebook helps) |
| M2 Mac fixes | `build/mac-fixes` | medium | a Mac |
| A2 Android per-app blocking | `build/android-firewall` | large | an Android phone |
| M3 Mac family / phone-home / tripwire | `build/mac-family` | medium | a Mac |
| A3 Android family | `build/android-family` | small | an Android phone |

## Decisions for the owner

1. **Test devices:** which of Mac / Android phone / Chromebook do you have for testing?
   No phase ships untested.
2. **Mac launcher:** keep Python (one-time Command Line Tools install) or pay for an Apple
   Developer ID ($99/year) to ship a signed, notarized app?
3. **Android distribution:** GitHub-only download (sideload), or also Google Play, which costs
   $25 once and has stricter rules that would limit the app list check?
4. **Android VPN conflict:** when a commercial VPN is on, should the app tell you per-app
   blocking is paused, or offer to switch?
