# Mobile & Wearable Security Scanner: Feasibility, Licensing and Security Assessment

Status: **Assessment, revision 3.** Written before implementation. Phase 1 (synthetic-data architecture and the approved Android/Wear OS bug report file analysis) has since started on branch `feature/mobile-wearable-scanner`; see `Docs/Mobile and Wearable Scanner.md` for what was built and how it differs from this plan. PR #18 (security hardening) is separate.
Date: 2026-12-16 (revision 3: owner decisions recorded; CC BY 4.0 attribution; Apple documentation; backup password handling; AOSP adb research)

## 0. Owner decisions (revision 3)

| # | Decision | Effect |
|---|---|---|
| D1 | **Option A approved for the initial release.** | The initial Android scanner analyses a bug report the user exports with Android's built-in tool and gives to the toolkit. The toolkit analyses it locally. **No ADB is required or used.** |
| D2 | **Option C stays on the future roadmap.** | AndroidQF and ADB collection stay **disabled** in code. |
| D3 | **Research an AOSP-based adb alternative** (section 5.3a). | Research only. Not implemented, distributed or enabled until its licensing and security implications have been reviewed. |
| D4 | **Credit the stalkerware indicator list under CC BY 4.0** (section 5.2). | Any report that uses those indicators must carry the attribution. |
| D5 | **Apple documentation:** the owner's reviewer read Apple articles 108353 and 108796 and the SLA directory. Apple supporting encrypted local backups is **not** blanket approval of third-party forensic software. | iOS backup analysis stays **disabled** until the Apple licensing questions in 5.4 are resolved. |
| D6 | **Backup password handling** (section 6.2a). | The user types the backup password only into MVT. The toolkit never captures, stores or logs it. |
| D7 | **Development may start** on a separate feature branch with the synthetic-data security architecture and approved local analysis only. | Branch `feature/mobile-wearable-scanner`, kept separate from PR #18. No merge or release without independent review. |

---

## 1. Summary

| Area | Verdict |
|---|---|
| iPhone / iPad | **Feasible.** Use an encrypted local backup the user makes themselves, then analyse it locally with MVT. This is mostly what `Engine/Apple Spyware Check.ps1` already does, but it needs hardening. |
| Android phones/tablets | **Feasible, with one compliance blocker.** AndroidQF pushes and runs a binary on the phone, which conflicts with the "read-only" rule. Section 4.2 covers this, and you have to decide before implementation. A fallback that needs only a bug report fits the rules. |
| Apple Watch | **Limited.** We can only use whatever watch data is inside the paired iPhone's encrypted backup. There is no direct watch inspection and no watch-specific IOC checks. |
| Wear OS (Pixel Watch, Galaxy Watch 4+, others) | **Partly feasible.** The user enables Wireless/ADB debugging, then we run a fixed list of read-only commands (package list, permissions, OS version). MVT and AndroidQF do not officially support watches, so detection is limited to configuration and app-inventory checks. |
| Samsung Galaxy Watch (Tizen, pre-2021) | **Inaccessible or unsupported.** |
| Garmin | **Inaccessible or unsupported** for malware detection. We can only offer a checklist and an optional review of the user's own data export. |
| Fitbit | **Inaccessible or unsupported** for malware detection. Same checklist approach, plus a review of the user's Google account export. |
| Windows | MVT does **not** officially support native Windows. WSL is recommended. Per your rule, the toolkit must detect whether WSL and MVT are present and tell the user, but never enable WSL or install anything itself. |
| macOS / Linux | MVT is supported. Today these platforms only get the Guest server, so the mobile module would be **Owner-only** and need an Owner entry point there. Section 7 covers this. |

**Three items must stop for your decision** (the "stop and report" rule): the AndroidQF on-device collector (4.2), the Android SDK licence's purpose limit on `adb` (5.3, new in revision 2), and the bundled `adb` question (5.3). None of them blocks the iOS work.

---

## 2. What the repository already has

I inspected these files:
- `Engine/Apple Spyware Check.ps1`
- `Engine/apple-spyware-check.sh`
- `Engine/Android Spyware Check.ps1`
- `Engine/android-spyware-check.sh`

Today's flow:
- **Apple:** you make an encrypted backup with the Apple Devices app. The script finds it in the standard MobileSync folders, then runs `mvt-ios download-iocs`, `decrypt-backup` and `check-backup` inside WSL.
- **Android:** you download AndroidQF into `Tools\androidqf` and enable USB debugging. AndroidQF collects to `Reports\...\collection`, then `mvt-android check-androidqf` runs inside WSL.

Gaps measured against your new rules:

| # | Gap | Rule affected |
|---|---|---|
| G1 | Both scripts offer to run `sudo apt-get install pipx; pipx install mvt` after a y/n prompt. | "Do not automatically install dependencies" |
| G2 | AndroidQF output (the APKs, `packages.json`, settings, logs, possibly SMS backups) is written **unencrypted** to `Reports\`, which may be on a USB drive. | Encryption and restricted permissions |
| G3 | The decrypted iOS backup sits unencrypted in a WSL temp folder while the scan runs. It is deleted by a trap, but not if WSL is killed. | Encryption; temporary data |
| G4 | Reports are not redacted. MVT's JSON contains phone numbers, contacts, URLs, message snippets and Wi-Fi names. | "Redact sensitive personal information" |
| G5 | There is no consent step. MVT's own licence requires it (see 5.1). | Consent |
| G6 | The Android script header claims "nothing on the phone is changed". **That is not accurate.** AndroidQF writes, runs and deletes a collector binary in `/data/local/tmp/` (confirmed in `adb/collector.go`: `Push`, `chmod +x`, then `rm`). The script's advice to answer "remove trusted keys: YES" is also confused. That prompt actually removes *trusted-signed APK copies from the archive*. It does not revoke ADB keys. | Read-only; accuracy of claims |
| G7 | There is no disconnect step, so the ADB authorisation is never revoked. | "Disconnect safely" |
| G8 | `download-iocs` needs the internet. It is a download, not an upload, so it does not break the no-upload rule, but it should be shown to the user and allowed to work offline from a cached IOC set. | Local processing |
| G9 | The final message says "No known spyware signs were found". That is close, but it should follow the required classification wording exactly. | Reporting |

None of these scripts is in the Guest package allowlist (`Build Preview.py`), so the Guest boundary is intact today.

---

## 3. Detection capability matrix

Legend: ✅ supported · ◐ partial / heuristic · ✖ not possible without breaking the rules

| Detection | iOS (backup + MVT) | Android (AndroidQF + MVT) | Android (bug report only) | Wear OS (read-only adb) | Apple Watch | Garmin / Fitbit |
|---|---|---|---|---|---|---|
| Known spyware IOCs (Pegasus, Predator, etc.) | ✅ domains, processes, file paths | ✅ | ◐ | ◐ (package names and hashes only) | ◐ via iPhone backup only | ✖ |
| Stalkerware | ◐ (iOS stalkerware mostly abuses iCloud or MDM) | ✅ package names and certificates via stalkerware IOC lists | ◐ | ◐ | ✖ | ✖ |
| Potentially malicious apps | ◐ app list only | ✅ APK hashes and signing certificates | ◐ | ◐ | ✖ | ✖ |
| Suspicious permissions | ✖ not in backups | ✅ `dumpsys package`, accessibility, device admin, notification listeners | ✅ | ✅ | ✖ | ✖ |
| MDM / configuration profiles | ◐ backups contain some profile data. The user must check Settings › VPN & Device Management (we can show a checklist) | ✅ device owner/admin, work profile | ✅ | ✅ | ✖ | ✖ |
| Network activity records | ◐ DataUsage / OSAnalytics where present | ◐ only with Intrusion Logs (Advanced Protection, Android 16+) | ✖ | ✖ | ✖ | ✖ |
| Outdated OS / patch level | ✅ | ✅ `getprop` | ✅ | ✅ | ◐ | ◐ from the export, if recorded |
| Security configuration risks | ◐ passcode, backup encryption | ✅ unknown sources, ADB, developer options, Play Protect state | ✅ | ✅ | ✖ | ✖ |
| System and diagnostic anomalies | ◐ crash logs (sysdiagnose is out of scope at first) | ✅ logcat, dumpsys, tmp files | ✅ | ◐ | ✖ | ✖ |

Every heuristic result (permissions, sideloaded apps, accessibility services, MDM) is reported as **"Suspicious finding requiring review"** or **"Security configuration concern"**. It is never reported as infection. Only a match against a known IOC can produce **"Known indicator detected"**.

---

## 4. Platform architecture and findings

### 4.1 Apple (iPhone, iPad, Apple Watch)
- **Acquisition:** the user makes an encrypted backup in Finder (macOS), the Apple Devices app or iTunes (Windows), per Apple support article 108967. The toolkit only *reads* existing backup folders. It never triggers a backup and never talks to the device.
- **Analysis (disabled until 5.4 is resolved):** `mvt-ios check-backup`. The backup password is typed into MVT's own prompt by the user (section 6.2a). We never read it, store it or log it, and no command-line argument or environment variable may carry it.
- **Decrypted data:** MVT writes decrypted files to disk. Mitigation: decrypt into a per-run folder whose ACL is current-user-only, on an encrypted volume if one exists (BitLocker/FileVault/LUKS detected; warn if absent). Delete it in a `finally` block, and check for leftovers on the next start. Inside WSL, the decrypted copy stays in the WSL ext4 home, never `/mnt/c`.
- **Source backup preservation:** open it read-only, verify the `Manifest.db` hash before and after the scan, and never write into the backup folder.
- **Apple Watch:** report what the paired-iPhone backup contains (for example, watch pairing records and the installed watch app list where present). Everything else is shown as "Inaccessible or unsupported". There is no direct watch access.
- **Not allowed:** we do not use libimobiledevice to pull from the device directly, and we do not use sysdiagnose in phase 1. Sysdiagnose is user-initiated and Apple-supported, so it could be a later option.

### 4.2 Android: AndroidQF review (you asked for this before approval)

Confirmed from the AndroidQF README, docs and source (`adb/collector.go`, `acquisition/acquisition.go`):

| Behaviour | Finding | Conflict? |
|---|---|---|
| On-device collector | Pushes `collector_arm`/`collector_arm64` to `/data/local/tmp/`, runs `chmod +x`, runs it, and removes it on cleanup. | **Yes: it writes and runs a binary on the device.** It is not an "app install" and needs no root, but it is not strictly read-only. |
| Bundled adb | Standard release builds embed `adb` binaries. An `unbundle` build tag uses the system `adb` instead. | Redistribution question (5.3) |
| `adb backup` (SMS/all) | Optional. The user must confirm on the phone. | Collects SMS. Must default to **none**. |
| APK download | Optional: all, non-system or none. | APKs are personal data and potentially malware samples. They must stay encrypted locally, never be uploaded, never be executed. |
| Intrusion Logs | Optional. The user taps "Access Logs / Download and Decrypt" on the phone. The logs contain browsing history. | Needs separate, specific consent. |
| Root-only modules | Browser history and Magisk modules, only if `su` already works. It never roots the device. | Must default to **no**. |
| On-device hashing | Optional and resource-intensive. | Default **no** |
| Encryption | If `key.txt` contains an age recipient, the output is `<UUID>.zip.age` with no plaintext archive. | ✅ Use this. It lets us meet the encryption rule. |
| Network | The CODE_SIGNING privacy statement says it does not connect to the internet. | ✅ |
| Unattended flags | `-backup none -download non-system -remove-trusted yes -intrusion-logs no -hash-files no -browser-history no -magisk-modules no -non-interactive` | ✅ Lets us force the safest defaults. |
| Bug report | It also generates a new `bugreport.zip`. This writes to `/bugreports` on the device (system-managed). | Minor device-side write |

**Decision needed (Android).** Choose one:
- **A. Bug-report-only mode (fully meets "read-only").** The user generates a bug report themselves (Developer options › Take bug report, or `adb bugreport`) and gives us the zip. We run `mvt-android check-bugreport` locally. Detection is weaker: no APK hashes and fewer artifacts.
- **B. AndroidQF with a documented exception.** Allow the transient collector binary, disclose it explicitly in the consent screen ("a small program is copied to the phone's temporary folder, run, and deleted; no app is installed"), and verify it was removed afterwards. This gives the strongest detection.
- **C. Both,** with A as the default and B as an opt-in "advanced collection" behind a second consent.

My recommendation is **C**. Without your decision, I would implement only A.

**MVT and ADB:** confirmed that current MVT has **removed** direct ADB analysis (`docs/android/adb.md`). The supported inputs are `check-androidqf`, `check-bugreport` and `check-intrusion-logs`.

**MVT VirusTotal option:** `check-androidqf --virustotal` sends APK hashes to VirusTotal. It must be blocked, because it is an upload of data derived from the device.

### 4.3 Wear OS and Samsung Galaxy Watch (Wear OS)
- The user enables Developer options › ADB/Wireless debugging on the watch and pairs it with the computer's `adb` (pairing code shown on the watch). Google's adb page (confirmed) documents `adb pair` for phones on Android 11+, and for Wear OS on **Android 13+** only. Wear OS on Android 11 needs the separate Wear OS debugging guide. Older watches are reported as "Inaccessible or unsupported" unless that guide's method is reviewed.
- The toolkit runs only a **fixed allowlist** of read-only commands. Examples: `getprop ro.build.version.*`, `pm list packages -f -i -U`, `dumpsys package <pkg>` limited to permissions, `settings get secure enabled_accessibility_services`, `dumpsys device_policy`. There are no `install`, `push`, `rm`, `setprop`, `settings put` or `am` commands, and no shell passthrough.
- **Disconnect:** `adb disconnect`. The user is told to turn off Wireless debugging and revoke USB debugging authorisations on the watch. We never toggle these settings ourselves, because that would be a security-settings change.
- **Limits:** no IOC sets target watches, and AndroidQF and MVT do not support them. Results are mostly configuration and app-inventory checks, which must be stated in the report.

### 4.4 Garmin and Fitbit
- There is no supported way to inspect the device software for malware. Connect IQ apps and Fitbit apps are sandboxed and store-reviewed, but not inspectable.
- What we can offer: a guided checklist (paired phones, connected apps, account sessions, sharing settings) and an optional local review of the user's *own* data export (Garmin data export or Google Takeout for Fitbit). The review looks at connected third-party apps and sharing settings, if those fields exist in the export (**unverified**).
- Classification: **"Inaccessible or unsupported"** for malware, with the checklist as next steps.

---

## 5. Licensing and compliance

Items marked ⚠ are **uncertain and must stop for your review** before implementation.

### 5.1 MVT and AndroidQF: MVT License 1.1 (confirmed from the LICENSE files)
- This is a modified MPL 2.0. **Section 3.0, Consensual Use Restriction:** use of the software, *or of any Larger Work*, is permitted only if "the Data Owner must explicitly consent to the procedure, free from any form of coercion, and must be fully informed about the nature of the procedure, its privacy implications, and any data retention and disposal policy." Clause 3.0 is a **condition of the licence grant**.
- **Effect:** if the toolkit calls MVT or AndroidQF it is arguably a "Larger Work", so our consent screen is a *licence obligation*, not just good practice. The consent screen must explain the procedure, the privacy implications, retention and disposal.
- "Data Owner" includes anyone who made legitimate use of the device. A shared family tablet means several data owners, so the consent flow must ask about this.
- **Redistribution:** do **not** bundle MVT or AndroidQF. The user installs them from the official sources. If we ever ship modified MVT source, it must stay under MVT 1.1 (file-level copyleft, as in MPL).
- ⚠ Whether a PowerShell wrapper that runs MVT as a separate process is a "Larger Work" under MVT 1.1 is a legal interpretation. I assume yes, and comply either way.

### 5.2 IOC data
- `mvt-project/mvt-indicators` is under the **MIT** licence (confirmed). The individual indicator collections come from third-party research (Amnesty, Citizen Lab and others), each with its own sources and README.
- Stalkerware indicators (AssoEchap `stalkerware-indicators`): **CC BY 4.0** (confirmed from its README, which also invites contact if the licence is a problem). Use is allowed with attribution, so reports must credit the source. CC BY 4.0, section 3(a), requires anyone who shares the material, or an adaptation of it, to:
  1. **Identify the creator** ("Echap" / the stalkerware-indicators contributors) in the manner they request.
  2. **Keep any copyright notice**, a notice that refers to the licence, any disclaimer notice and a link or URI to the material, where these are supplied.
  3. **Name the licence** (CC BY 4.0) and link to it: https://creativecommons.org/licenses/by/4.0/
  4. **Say whether the material was modified**, and keep an indication of earlier modifications.
  5. Not suggest endorsement by the licensor (section 2(a)(6)), and add no extra terms or technical measures that restrict others (section 2(a)(5)(C)).

  Toolkit implementation:
  - Reports that matched against this list carry this attribution: "Indicators: Echap stalkerware-indicators (https://github.com/AssoEchap/stalkerware-indicators), licensed CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Not modified; converted for matching only." The wording changes if the data is modified.
  - The toolkit does **not** bundle the list. If a future release does, it must ship the same attribution in its NOTICE file.
  - MIT-licensed mvt-indicators require their copyright notice if redistributed. They are not bundled either. The list also covers "watchware" (watch-based tracking apps), which helps the Wear OS checks. It is published as STIX2 that MVT can read. Plan: download at run time, show the source and date, and do not bundle.
- No commercial threat-intelligence feeds are planned. Any future feed needs a separate licence review.

### 5.3 Android SDK, ADB and AOSP
- `adb` source is Apache-2.0 (AOSP). The **prebuilt platform-tools** binaries from developer.android.com come under the Android SDK License Agreement. Confirmed from developer.android.com/studio/terms (page dated 27 July 2021):
  - **§3.4:** "you may not copy (except for backup purposes), modify, adapt, redistribute, decompile, reverse engineer…". So we must **not** bundle Google's platform-tools.
  - **§3.1:** the licence is granted "solely to develop applications for compatible implementations of Android". **§3.4:** "You may not use the SDK for any purpose not expressly permitted".
  - **§3.5:** open-source components are "governed solely by the terms of that open source software license".
  - ⚠ **New, stop and report:** using Google's prebuilt `adb` to inspect a phone for spyware is not app development, so it is arguably outside §3.1. §3.5 may cover `adb`, because it is open-source AOSP code, but the agreement never names platform-tools or adb. I cannot settle this; it is a legal interpretation. Options:
    - **(i)** Bug-report-only mode (4.2 option A) needs no `adb` on the computer at all, because the user creates the report on the phone and shares the zip.
    - **(ii)** Use an `adb` built from AOSP source under Apache-2.0, for example the Debian/Ubuntu `adb` package.
    - **(iii)** Accept the §3.5 reading after your own or legal review.
  - The toolkit already tells users to install platform-tools for the existing Android check, so this question applies to current behaviour too.
- **Plan:** never bundle `adb`. Detect it on PATH (from developer.android.com or the OS package manager) and tell the user where to get it.
- ⚠ AndroidQF standard releases **embed adb** (and the §3.1 question above applies to that copy too). That is AndroidQF's own distribution and not ours, as long as we don't redistribute AndroidQF. The user downloads it from GitHub. We verify the release's SHA-256 against the published checksums and check the Authenticode signer on Windows (SignPath Foundation), reusing PR #18's vendor-verification approach.

### 5.3a AOSP-based adb alternative (research only, decision D3)

| Option | Licence (verified where marked) | Platforms | Security and maintenance notes |
|---|---|---|---|
| Debian/Ubuntu `adb` package (source `android-platform-tools`) | **Apache-2.0** for AOSP code, plus Expat, BSD and public-domain parts. Verified from `debian/copyright` in Ubuntu's `android-platform-tools_34.0.5-13ubuntu1` source package. | Linux (distribution package) | Built from AOSP source by the distribution and updated through the OS. Usually behind Google's current release (34.0.x in Ubuntu). Older versions may lack fixes. |
| `nmeum/android-tools` (CMake build of AOSP adb/fastboot; used by Alpine, Arch, Void and other distributions) | Repository LICENSE: **Apache-2.0** (verified). The bundled AOSP parts carry their own licences, which were not reviewed one by one. | Linux, and possibly macOS from source | We would build it ourselves. That makes us responsible for the supply chain, reproducible builds, signing and NOTICE files. |
| Homebrew `android-platform-tools` | Google's prebuilt binaries, so the SDK licence applies (not an alternative). | macOS | Same question as Google's download. |
| Windows | No AOSP-built adb from a trusted distributor was found. | Windows | We would have to build and sign it ourselves (Apache-2.0 allows this with NOTICE). Highest supply-chain risk. |

**Status:** research only. Before any of these could be enabled, it needs:
- a full licence review of the bundled components
- a check of the source-to-binary build path
- a pinned version with checksums
- a decision on how users obtain it, because we will not auto-install anything
- a security review of the ADB attack surface (USB debugging authorisation keys and wireless pairing)

### 5.4 Apple
- We use only the backups Apple's software creates, and never redistribute Apple software (Apple Devices, iTunes, MobileDevice frameworks).
- **Revision 3:** the owner's independent reviewer read Apple support articles https://support.apple.com/en-us/108353 and https://support.apple.com/en-us/108796, and the licence directory https://www.apple.com/legal/sla/. Apple supports encrypted local backups. That support does **not** amount to approval of third-party forensic software. Apple hosts are blocked from this environment, so I could not read these pages myself, and I have not quoted them.
- **Revision 4 (2026-12-16): Apple pages read directly.** The owner approved allowing the Apple hosts in a personal environment.
  - **(c) Resolved.** Apple's "About encrypted backups" page (https://support.apple.com/en-us/108353) says encrypted backups can include information that unencrypted backups don't: saved passwords, Wi-Fi settings, website history, Health data and call history. They don't include Face ID, Touch ID or device passcode data. The backup pages for Windows (108967, published 2026-09-15) and Mac (108796, published 2026-10-05) describe the "Encrypt local backup" option and warn that the backup cannot be recovered without its password. The consent screens follow this.
  - **(a) Mostly resolved.**
    - *iTunes for Windows* licence (https://www.apple.com/legal/sla/docs/iTunesWindows.pdf, English section): its restrictions cover the Apple Software itself. No decompiling, reverse engineering or decrypting the Apple Software or its services (2C). Apple's DLLs are licensed only for use with the Apple Software (2B). No renting or redistribution (3). The licence says nothing about backup files the user creates, or about other programs reading the user's own data.
    - *macOS Tahoe* licence (https://www.apple.com/legal/sla/docs/macOSTahoe.pdf, used by Finder backups): its restrictions also cover the Apple Software (section N, No Reverse Engineering).
    - **Open:** the *Apple Devices* app for Windows licence could not be located (it is not at the guessed `/legal/sla/docs/` addresses). It is distributed through the Microsoft Store.
  - **(b) No Apple terms on the backup data format were found** in these documents.
  - **What the toolkit's reader does:** it uses none of Apple's software or DLLs, decrypts nothing, and reads three unencrypted description files that the user's own backup contains.
  - **On that basis I proposed enabling the reader on the feature branch.** The change was held for the owner's explicit approval and is **not enabled** in this revision. This is a reading of the licences, not legal advice. The independent reviewer should check it, together with the open Apple Devices item.
- No use of private Apple frameworks, no device pairing records, no lockdown-protocol tools.

### 5.5 Other dependencies
- age (BSD-3-Clause) is used if we encrypt with age. Alternatives are Windows DPAPI/EFS or .NET AES-GCM, which need no dependency.
- libimobiledevice (LGPL-2.1) is **not planned**.
- Python standard library only for any helper parser.

### 5.6 Branding
- No manufacturer logos or names in product branding. The UI says "works with backups created by Apple's Finder/Apple Devices app" (nominative use only), plus a disclaimer: "Not affiliated with, endorsed by or approved by Apple, Google, Samsung, Garmin, Fitbit, Amnesty International or the MVT project."

### 5.7 Consent and legal context
- Covert inspection of someone else's device can be illegal (wiretap and computer-misuse laws). It is also exactly the stalkerware pattern this tool detects. The consent design (6.1) has to make covert use difficult and discourage it.

---

## 6. Security design (proposed)

### 6.1 Consent gate (required, Owner-only)
- A per-scan consent screen covers: device type, what will be read, where it is stored, encryption, retention period, deletion, the MVT licence notice, the AndroidQF collector disclosure (if B/C), and that nothing is uploaded.
- It asks the device user to confirm they are present and consenting, and asks whether others use the device. If they do, those people must also consent, or the scan is limited to non-personal artifacts. That limited mode is **⚠ hard to define for Android logs**, so the simpler rule is "do not proceed".
- The typed confirmation is logged (timestamp and device model only, no names) in the case record. Refusal aborts cleanly; a test covers this.

### 6.2 Data handling
- A per-scan workspace under `Toolkit\Mobile Cases\<case-id>\` with the ACL limited to the current user and SYSTEM (or `0700` on POSIX), reusing `Test-InstallAclRules` from PR #18.
- **At rest:** AndroidQF output uses age to a recipient key generated per case. The private key is protected with DPAPI (CurrentUser) on Windows, or the Keychain/permissions on macOS/Linux. Decrypted working copies live only for the duration of the scan.
- **Retention:** default 7 days, then the case is offered for deletion. The user can delete it immediately from the menu.
- **Passwords:** never accepted by the toolkit. The iOS backup password goes straight to MVT's prompt, and Android needs none.
- **No uploads:** no telemetry, no VirusTotal, no sample submission. The only network call is the optional IOC download, shown to the user, with an offline cached option.
- **No execution:** APKs are never installed, run or opened. We only hash them and match certificates.

### 6.2a Device passcode vs. backup password (decision D6)

| Secret | What it is | Who enters it, where | Toolkit handling |
|---|---|---|---|
| **Device passcode** | Unlocks the iPhone, iPad or Android device. Also needed on the device to trust a computer or to export a bug report. | The device user, **on the device only** | Never requested, never prompted for, never accepted. If a step seems to need it on the computer, the toolkit stops. |
| **Encrypted backup password** | Set by the user in Finder, Apple Devices or iTunes. It encrypts the local iPhone/iPad backup. It is different from the device passcode. | The device user, **only into MVT's own prompt**, when MVT asks for it | Never captured, stored or logged. No command-line argument, environment variable, file, clipboard or dashboard field may carry it. The toolkit hands MVT the terminal directly: no output capture, no input pipe. Reports record only "password supplied to MVT: yes/no". |
| **Google/Apple account passwords, Android Intrusion Logs keys** | Account credentials | Never involved | Out of scope, never requested |

Tests (in a phase that enables iOS) will check that a planted fake password string never appears in reports, logs, case files or process arguments.

### 6.3 Redaction
- Reports pass through a redactor before display or export: phone numbers, email addresses, contact names, message text, full URLs (keep only the domain unless the domain is the IOC), Wi-Fi SSIDs, GPS coordinates, IMEI/serial numbers (partially masked) and account IDs.
- The raw MVT output stays inside the encrypted case only. The human report and any export contain redacted data only. Tests seed synthetic personal data and assert it never appears in the report.

### 6.4 Device interaction rules (enforced in code)
- **Android/Wear OS:** a single wrapper function with a hard-coded allowlist of `adb` sub-commands (fixed argv, no shell strings). Any other command throws. A static test scans the module for `install`, `push`, `uninstall`, `rm`, `setprop`, `settings put`, `pm disable`, `reboot`, `root` and `remount` outside the allowlist.
- **iOS:** no device communication at all.
- **Safe disconnect:** `adb disconnect`/`kill-server` (only a server we started), followed by instructions to revoke the authorisation and turn off developer options manually.

### 6.5 Guest boundary
- All mobile files are Owner-only. They are added to the `test_package_integration.py` Owner-marker list and excluded from `Build Preview.py`. New tests assert that no `Mobile Cases`, `.age`, `.ab` or `bugreport` paths can be included.
- The Guest UI may show a static "mobile checks require Owner mode" note only.

---

## 7. Cross-platform

| Host | Approach |
|---|---|
| Windows | Owner menu entry. Detect WSL and MVT and report what is missing, with manual install instructions. **Never enable WSL or install packages.** Optionally offer native MVT, clearly labelled "not officially supported by MVT" (⚠ the MVT docs report known Android issues). |
| macOS | New Owner-mode CLI (Python) that calls `mvt-ios` and `mvt-android` directly. This is new code, because macOS currently has only the Guest server. |
| Linux | Same as macOS. |

The existing removal of the y/n MVT install prompt (G1) would replace current behaviour. ⚠ That is a functional change to an existing feature. I propose "show the command and let the user run it" and need your OK.

---

## 8. Report format

Each finding gets exactly one of these classifications:
1. Known indicator detected
2. Suspicious finding requiring review
3. Security configuration concern
4. No known indicators detected
5. Inaccessible or unsupported
6. Scan incomplete

Each finding includes: **evidence** (redacted), **source artifact**, **IOC source and version/date**, **confidence** (high = exact IOC match; medium = heuristic plus corroboration; low = single heuristic), **limitations** and **next steps** (for example, contact Access Now Helpline, Amnesty Security Lab or a local CERT, and keep the device as it is). A fixed banner says: "This scan cannot prove a device is free of malware."

A test asserts the report never contains phrases such as "clean", "malware-free", "no malware" or "safe".

---

## 9. Phased implementation plan (after approval only)

| Phase | Scope | Exit criteria |
|---|---|---|
| **0. Compliance sign-off** | Done in revision 3: D1–D7. Still open: the Apple items in 5.4, the adb alternative in 5.3a, and 7 (removing the existing install prompt). | Decisions recorded in section 0 |
| **1. Core engine (no devices)** | Case workspace, ACL, encryption, consent gate, redactor, report classifier, Guest exclusion. Synthetic fixtures only. | Unit tests + package boundary tests green on Windows/macOS/Linux CI |
| **2. iOS backup (blocked on 5.4)** | Backup discovery, read-only verification, MVT invocation, cleanup of decrypted data, redaction of MVT JSON. Fix G1–G5, G8 and G9 for Apple. | Tests on synthetic MVT output; optional test on an authorised test iPhone (manual, documented) |
| **3. Android bug report (mode A, approved; may be built together with phase 1)** | User-supplied bug report zip, `check-bugreport`, permission/config heuristics. | Synthetic bug report fixtures, malformed zip tests |
| **4. AndroidQF (mode B, if approved)** | Verified AndroidQF binary, forced safe flags, age key, collector-removal check, G6/G7 fixes. | Android **emulator** on a CI runner (AOSP image, no personal data) |
| **5. Wear OS** | adb allowlist wrapper, pairing guidance, report limits. | Wear OS emulator on CI where available; otherwise documented as not tested |
| **6. Apple Watch / Garmin / Fitbit** | Data from the iPhone backup; checklists; optional export review. | Synthetic exports |
| **7. Docs and review** | README, user guide, threat model, Integration Test Report. Separate branch `feature/mobile-wearable-scanner`, draft PR for independent review. **No merge or release without your approval.** | Your approval |

---

## 10. Testing strategy
- **Synthetic forensic records:** hand-built MVT JSON outputs, a fake iOS `Manifest.db`, and AndroidQF-shaped zips with fake `packages.json`/`getprop.txt`/`dumpsys.txt`.
- **Simulated indicators:** a test-only STIX2 file with invented domains, package names and hashes (for example `com.example.pcst.fakespy`). No real malware and no real APKs.
- **Clean baselines:** fixtures with no indicators must produce "No known indicators detected" plus the limitation banner, never "clean".
- **Malformed and malicious inputs:** zip-slip paths, zip bombs (size and entry caps), symlinks, huge files, invalid UTF-8, SQLite with corrupt pages, JSON with deep nesting. The parser must fail safely as "Scan incomplete".
- **Unauthorised access and consent refusal:** no consent leads to abort with nothing written. A missing adb authorisation is reported, never worked around. A disallowed adb command throws.
- **Privacy and leakage:** seeded synthetic personal data must be absent from reports, logs and the Guest package. A network-deny test confirms no outbound calls except the explicit IOC download. Temporary-file cleanup is verified after both success and crash.
- **Regression:** all existing suites (Guest boundary, package integration, PR #18 suites) stay green.
- **Devices:** emulators on GitHub runners only. Real devices only if you provide an authorised test device, and only through a manual, documented procedure. **Nothing runs on your personal phone, watch or computer.**

---

## 11. Unresolved risks

1. **AndroidQF collector is not read-only** (4.2). This needs your decision.
2. **Licence items:** the Android SDK licence has now been read. It forbids redistribution, and its purpose limit raises the new `adb` question in 5.3. The stalkerware list is CC BY 4.0, so attribution is required. **Still unverified:** Apple's support article 108967 and the Apple SLAs, because apple.com cannot be reached from this environment. Please check them, or allow support.apple.com and www.apple.com so I can.
3. **The MVT 1.1 "Larger Work" interpretation** is a legal question, not a technical one. Consider a lawyer if the toolkit will be distributed publicly.
4. **Decrypted iOS data on disk:** MVT has to write decrypted files. We can reduce the exposure (ACLs, encrypted volume, prompt cleanup) but not remove it. A crash mid-scan could leave files behind until the next start.
5. **Consent cannot be technically proven.** A determined abuser could lie in the consent screen. The design reduces covert use but cannot prevent it.
6. **Detection limits:** iOS backups miss a lot (Pegasus-class IOCs often need sysdiagnose or a full filesystem dump, which is out of scope). Wear OS, Apple Watch, Garmin and Fitbit coverage is weak. Reports must say so plainly.
7. **IOC freshness:** offline use means stale IOCs. The report must show the IOC date.
8. **MVT on native Windows** has known Android issues. WSL is required for reliability, and the toolkit cannot set WSL up.
9. **Testing gap:** CI emulators cannot reproduce real-device vendor variations, and no real authorised test devices are available to me.
10. **Intrusion Logs:** depend on Android 16+, Advanced Protection and the user's Google account. Availability varies, and the logs contain browsing history (high sensitivity).
11. **Existing-feature change:** removing the in-script MVT installer (G1) changes current behaviour. It needs your approval under "preserve existing functionality".
12. **Upstream tool changes:** MVT already removed ADB analysis. Future AndroidQF or MVT changes could break integration, so we need to pin versions and verify checksums.

---

## 12. Sources consulted
- MVT docs (install, Android methodology, ADB removal notice), README and LICENSE: github.com/mvt-project/mvt
- AndroidQF README, LICENSE, CODE_SIGNING.md, docs/acquisition-archives.md, `adb/collector.go`, `acquisition/acquisition.go`: github.com/mvt-project/androidqf
- mvt-indicators README and LICENSE (MIT): github.com/mvt-project/mvt-indicators
- Android SDK License Agreement (developer.android.com/studio/terms, dated 27 July 2021) and the adb guide (developer.android.com/tools/adb), read in revision 2.
- AssoEchap stalkerware-indicators README (CC BY 4.0), read in revision 2.
- Not reachable from this environment, so the related claims stay flagged ⚠: docs.mvt.re (the same docs were read from the MVT GitHub repository instead), support.apple.com/108967 and apple.com/legal/sla.
