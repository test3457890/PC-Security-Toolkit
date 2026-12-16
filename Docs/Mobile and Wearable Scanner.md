# Mobile and Wearable Scanner: Phase 1

Status: **Phase 1, unreleased, Owner-only. Validated on synthetic data only.** It must not be merged or released until it has had an independent review. It has never run against a real device or a real bug report.

Background, licensing research and owner decisions D1–D7 are in `Docs/Mobile and Wearable Scanner Assessment.md` (revision 3).

## What Phase 1 does

It analyses **one Android or Wear OS bug report file** that the device user exported with Android's built-in tool (Developer options > Take bug report). It runs on the toolkit computer and nothing is uploaded. This is Option A, which the owner approved (D1).

```
cd "PC Security Toolkit/Engine"
python -m mobile_scanner methods
python -m mobile_scanner bugreport --file <bugreport.zip> --output <new empty folder> --stalkerware-indicators <ioc.stix2>
python -m mobile_scanner unsupported --device garmin --output <new empty folder>
```

It needs Python 3.9 or later and uses only the standard library. Nothing is installed.

**Exit codes:**

- `0`: report written
- `2`: consent refused; nothing was read or written
- `3`: method disabled
- `4`: input or output refused

## Methods

| Method | State | Why |
|---|---|---|
| Android bug report file (user-exported) | **Enabled** | D1 |
| Wear OS bug report file (user-exported) | **Enabled** | Same method. Coverage on watches is limited, and reports say so |
| Live Android inspection over ADB | Disabled | Roadmap, Option C (D2). The Android SDK licence purpose question is still open |
| AndroidQF collection | Disabled | Roadmap (D2). It writes and runs a collector on the device |
| Wear OS over wireless debugging | Disabled | Depends on a reviewed AOSP adb (D3, research only) |
| iPhone/iPad backup description files (`ios-backup`, `ios-list`) | **Enabled** (owner, 2026-12-16) | Reads only Info.plist, Manifest.plist and Status.plist, with no password, no MVT and no decryption. Tested on synthetic backups. It stays off until the owner resolves assessment 5.4 (a)–(c), because those questions ask exactly whether a third-party tool may read backup files the user created |
| iPhone/iPad encrypted backup with MVT | Disabled | Apple licensing questions (D5) and the open MVT licence questions |
| Apple Watch via the iPhone backup | Disabled | Depends on the iOS method |
| Garmin / Fitbit account export review | Disabled | Not researched. The `unsupported` command gives a manual checklist |

A disabled method raises `MethodDisabled` in code (`methods.require`). Its commands exit 3 before they ask for consent or touch any file.

## iPhone and iPad (enabled 2026-12-16)

`ios_backup.py` reads the three description files at the top of one backup folder. Finder, the Apple Devices app or iTunes creates these. They are not encrypted even in an encrypted backup, so **no backup password is needed, asked for or accepted**. The device passcode is never involved either.

- **What it reads:** model (for example `iPhone8,1` = iPhone 6s), iOS version, the installed app identifiers, whether the backup is encrypted, whether a passcode was set, and whether the backup finished.
- **What it never opens:** `Manifest.db` or any backed-up file. Messages, photos, browsing, passwords and Health data are never read. A test confirms that only the three files are opened and that the backup folder is unchanged byte-for-byte.
- **Results:**

  | Classification | When |
  |---|---|
  | Known indicator detected | an exact app-identifier match |
  | Suspicious finding requiring review | jailbreak tools listed (Cydia, Sileo, unc0ver, TrollStore and others) |
  | Security configuration concern | the backup is unencrypted, or no passcode was set |
  | Scan incomplete | no app list, the backup is unfinished, files are missing, or no indicator list was supplied |

- **The report's "Checks to do on the device yourself" section** covers what backup metadata cannot show. Most iPhone monitoring works through iCloud account access or management profiles. The section points the user to:
  - VPN & Device Management profiles
  - the Apple Account device list, the password and two-factor authentication
  - Safety Check on iOS 16 or later (an iPhone 6s cannot run iOS 16)
  - updating iOS
- The microphone and camera dots are not mentioned as proof either way. Malicious code with system-level access may avoid them.
- Device identifiers (name, serial, IMEI, phone number, ICCID, UDID) are masked everywhere, including the console output of `ios-list`.

**Licence status (assessment 5.4, revision 4):**

- (c) is resolved from Apple's own pages.
- (a): the iTunes for Windows and macOS licences restrict only Apple's software, not third-party reading of backup files the user created. The Apple Devices app licence was not found.
- The owner approved switching the reader on (2026-12-16). The independent review should still check this licence reading and the open Apple Devices item.

## Dashboard button

Owner Mode > 📱 tab > **🛡️ Phone & Watch Check** opens `python -m mobile_scanner guided --pause` in a new console window (`/api/privacy-open`, target `phone-check`). The guided menu works like this:

- **iPhone/iPad:** it lists backups in the standard folders, or you paste a folder path.
- **Android/Wear OS:** you paste the path of the bug report file.
- **Other devices:** it gives guidance only.
- **Indicator lists:** it asks for them and links to the Echap list. It never downloads anything.
- **Reports:** they go to `Reports\Phone check <date time>`.

Python 3 must already be installed: the server looks for the `py` launcher or a real `python.exe`, and ignores the Microsoft Store shortcut. If Python is missing, the server opens python.org and says so; it never installs anything. Guest Mode refuses the endpoint (403), and Guest builds do not contain the scanner.

## Scan log (`scan.log`)

Every scan writes `scan.log` next to `report.json` and `report.txt`, in the same folder that only your account can open. `--verbose` (on `bugreport`, `ios-backup` and `guided`) also prints the log lines to the console.

- **What it records:**
  - the start: version, Python, OS and command
  - consent given (yes/no only)
  - each indicator list: source, counts, date, hash prefix
  - the source: size and hash prefix
  - parse statistics: lines, sections found, package, permission and admin counts, device class, skipped entries
  - for iPhone/iPad: model code, iOS version, encrypted, finished, app count (whether a passcode was set appears only in the report, so no passcode-related field reaches the log)
  - whether the source was unchanged
  - the overall result and counts per classification
  - timings for every step
- **What it never records:** paths, names, serial numbers, phone numbers, e-mail addresses, package lists or file contents. Strings pass through the same redactor as the report. Input and output paths, the home folder and the user name are masked. Absolute paths in error messages become `[path]`.
- **Errors:** an unexpected error is caught. The log keeps the error type and a scrubbed traceback that shows where in the toolkit it failed. A "Scan incomplete" report, "The scanner stopped because of an internal error", is still written, and the exit code is 5.
- **Refusals:** a consent refusal writes nothing, not even a log.

For the live test, `scan.log` is the file to send back to the developer when something looks wrong.

## After a check: remove or protect the files

Every report ends with a "When you are done (remove or protect the files)" section. The guided menu prints it too, and the dashboard card repeats it. It covers:

1. **iPhone/iPad backup:** delete it in Apple's app (General > Manage Backups > right-click > Delete; https://support.apple.com/en-us/108809), or **Archive** it if it is evidence. **Android:** delete the bug report .zip from the PC and the device.
2. **Report folder:** delete it from `Reports\Phone check …` and empty the Recycle Bin. The dashboard's **Open Reports** button opens the folder.
3. **Encryption:** turn on BitLocker or Device encryption. **On SSDs and USB flash drives, deleting or overwriting cannot guarantee removal**; strong encryption is what keeps leftovers unreadable.
4. **Evidence:** keep it on an encrypted USB drive (BitLocker To Go) and unplug it.

The toolkit itself never deletes the backup, the bug report or the report, because the scanner must preserve source files. It does not overwrite either: the secure-disposal lab in PR #18 stays a synthetic-file test, and production erasure stays disabled.

## Getting Apple's backup app

The card has two **Microsoft Store** buttons. **Apple Devices** uses the existing `apple-devices` target; **iTunes** uses a new `itunes` target in `/api/open`. Both open a Microsoft Store search.

There are also web links:

- the Microsoft Store web searches for Apple Devices and iTunes
- Apple's iTunes page with the Windows download: https://www.apple.com/itunes/ (checked)
- the Apple Devices User Guide for Windows (checked)

Search links are used because the exact Store product pages could not be confirmed from the build environment.

## Live test on an iPhone 6s (not yet run)

The iOS reader is approved. This test still needs the independent review and the owner's approval to run this test version on their PC:

1. Install iTunes (or the Apple Devices app) and Python 3 yourself.
2. Plug in the iPhone, tap **Trust**, tick **Encrypt local backup**, choose a password, then **Back Up Now** (https://support.apple.com/en-us/108967). The password goes into Apple's app only.
3. Optional: download `ioc.stix2` from https://github.com/AssoEchap/stalkerware-indicators.
4. Start the toolkit in Owner Mode, open the 📱 tab and click **Start phone check**. Choose 1, pick the backup, give the indicator file, and answer the consent questions.
5. If anything goes wrong, or the result looks wrong, keep `scan.log` from the report folder. It holds no personal data and shows each step and any error.
6. Expected for an iPhone 6s: model `iPhone8,1`, iOS 15.x, "encrypted: yes", and the report's "Checks to do on the device yourself" section. Record what happened, including anything misread, in `Docs/Integration Test Report.md`.

## Security architecture

| Rule from the specification | How Phase 1 meets it |
|---|---|
| Explicit consent from the device user and data owners | `consent.py` asks five typed questions **before the file is opened**: device user, self-export, other data owners, all agreed, I CONSENT. A wrong answer, end of input or Ctrl+C stops the scan with nothing read or written. Only yes/no answers and a timestamp are recorded, never names. |
| Authorized connections only | No device connection exists. The only input is a file the user selected. |
| Read-only inspection; preserve source files | The file is opened read-only and hashed before and after the scan. A change is reported as "Scan incomplete". Archives are read in memory and **never extracted**. |
| Local processing; no uploads | The package does not import any network module. A test blocks sockets and the scan still completes. |
| Protect temporary forensic data | Nothing is extracted, so no temporary forensic files exist. The only output is the redacted report. |
| Restricted permissions | The output folder must be new or empty. It gets mode 0700 on macOS/Linux. On Windows it gets `icacls /inheritance:r` with access only for the current user SID and SYSTEM. Files are created with `O_EXCL` and are never overwritten. |
| Never retain passwords or credentials | No password is ever requested. Phase 1 needs none: the device passcode and the backup password are not involved. |
| Redact personal information | Every evidence string and the device label pass through `redact.py`. It masks e-mail addresses, URL paths, MAC and IP addresses, coordinates, IMEI/MEID/ICCID/IMSI, long numbers, phone numbers, account names and SSIDs. It also masks the device serial and similar properties exactly. Package names and indicator values are kept because they are the evidence. Raw report text is never written. |
| Disconnect safely | There is no connection. File handles are closed even when parsing fails. |
| Never root, exploit, bypass, install, modify, delete, quarantine or execute | The package has no device, adb, install or delete code. A test checks the source for process launches; `storage.py` is the only module that starts a process, and only for `whoami` and `icacls` on the output folder. |
| Guest builds | `Engine/mobile_scanner/` and its tests are not in `Build Preview.py`. `Tests/test_package_integration.py` fails if any of them appear in the Guest ZIP. |

### Hostile input handling (`safeinput.py`)

- The source must be a regular file and not a link. It must be non-empty and at most 2 GiB.
- **Zip archives:** at most 20,000 entries.
  - The main text is chosen from `main_entry.txt` or a single top-level `bugreport*.txt`.
  - Entries with unsafe names (`..`, absolute paths, drive letters), links, encrypted entries and nested archives are never used.
  - If such an entry could have been the report text, the scan is "Scan incomplete". Any other skipped entry is listed as a limitation.
- **Decompression is counted on the bytes actually produced, not the sizes the archive claims.** The limits are:
  - 512 MiB of report text
  - 1 GiB in total
  - a 200:1 ratio after the first MiB
  - lines read in pieces of at most 1 MiB
- Invalid UTF-8 is replaced, never executed or interpreted.

## Classifications

The six classifications are listed below, from most to least serious. That order also sets the overall result, with one exception: an incomplete scan outranks a configuration concern, so a partial scan is never read as mostly fine.

1. **Known indicator detected:** only an exact package-name or domain match against an indicator file the owner supplied, at high confidence. The code refuses any other confidence.
2. **Suspicious finding requiring review:** always low confidence, never proof of infection. It covers:
   - a non-system app with accessibility access
   - a non-system device owner, profile owner or administrator
   - an app from outside a known store that holds two or more sensitive permissions
3. **Scan incomplete:** sections the scan needs are missing, no indicator list was supplied, input was unsafe, or the file changed during the scan.
4. **Inaccessible or unsupported:** device types with no approved method (the `unsupported` command).
5. **Security configuration concern:** apps from outside a store, a security patch more than 180 days older than the report date, verified boot not green, a debuggable build, USB or wireless debugging on, the legacy unknown-sources setting, or app verification off.
6. **No known indicators detected:** only when indicator lists were used and nothing matched. It is always shown with the banner "This scan cannot prove that a device is free of malware or spyware…", the list of what was **not** checked, and the indicator list dates.

Every finding carries evidence, its source, a confidence level, limitations and next steps. The general next steps include personal-safety advice: removing a monitoring app can alert the person who installed it. Both report formats are checked for overstated wording before they are written (for example "malware-free", "device is safe" or "no malware").

## Indicator files and licensing

- Phase 1 **never downloads** indicators. The owner passes local STIX 2 files; only `app:id` and `domain-name:value` patterns are used, and other types are counted as not applicable.
- No indicator data is bundled in the repository. Test indicators are invented (`com.example.fakespy`, `c2.fakespy-test.com`).
- **Echap stalkerware-indicators (CC BY 4.0).** Any report that used them carries this attribution: "Indicators: Echap stalkerware-indicators (https://github.com/AssoEchap/stalkerware-indicators), licensed CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Not modified; read for matching only." This covers D4.
- **mvt-indicators (MIT):** credited as such.
- **Owner-supplied files:** marked "source and licence not verified".
- The scanner does not use or bundle MVT, AndroidQF, adb or any Apple software. **The assessment planned to use MVT `check-bugreport` for this mode. Phase 1 uses its own small parser instead**, so it avoids installing a third-party tool and the open MVT License 1.1 questions.

## Known limitations (be honest about these)

- **The parser has been tested only against synthetic bug reports written from documented layouts.** Real reports vary by Android version and manufacturer. Sections the scan cannot find are reported as "Scan incomplete" rather than passed.
- **Not checked:** APK files and signatures, network traffic, files and messages on the device, or anything not in the one report. Indicator matching covers only the lists supplied, up to their dates.
- Wear OS watch reports may omit sections, and no indicator list targets watches.
- Installer records can be missing for legitimate apps, so the "outside a known store" items are prompts for review only.
- Redaction is pattern-based. Unusual formats of personal data may get through, so treat the report as personal data.
- **The report folder is permission-restricted but not encrypted.** Delete it when it is no longer needed.
- Consent cannot be technically proven. The consent screen reduces covert use but cannot prevent someone from lying to it.
- **Windows:** the icacls check runs on the GitHub Windows runner only. Nothing has run on the owner's computer.

## Testing (Phase 1)

`Tests/test_mobile_scanner.py` contains 46 tests (including guided mode) and `Tests/test_mobile_ios_backup.py` contains 14 more, with fixtures in `Tests/mobile_fixtures.py`. They run in the existing `guest-http` CI job on Ubuntu, Windows and macOS. They cover:

- the method registry and the disabled commands
- every consent refusal, end of input and interrupt
- known, suspicious, configuration, none-known and incomplete outcomes
- precedence, and the KNOWN-requires-high rule
- blocked wording
- CC BY, MIT and owner attribution
- seeded personal details never appearing in either report or on the console
- no files outside the output folder and no new temporary files
- network blocked
- the source unchanged and change detection
- hostile inputs: zip slip, link entry, encrypted entry, nested archive, zip bomb ratio, total budget, long lines, bad zip, empty file, folder, invalid UTF-8, ambiguous main text, symlinked source, malformed indicator files
- output folder refusal and permissions
- Wear OS detection
- unsupported-device guidance
- `python -m` start-up

**Not tested:**

- real bug reports from any manufacturer
- real Wear OS watches
- the Windows ACL outside the CI runner
- usability with real users

## Roadmap (not started)

| Phase | Item | Status |
|---|---|---|
| 2 | iOS encrypted backup with MVT | Blocked on the Apple items (D5). If built, the user types the backup password into MVT only (D6). |
| 3 | Parser validation on real, consented bug reports | Needs authorised test devices and a documented manual procedure. |
| 4 | Option C: ADB / AndroidQF | Roadmap only (D2). Needs separate approval. |
| 5 | Wear OS over wireless debugging | Waiting on the AOSP adb review (D3). |
| — | Dashboard integration | Done: the guided console behind the 📱 tab button. An in-browser results view is not started. |
