# Compatibility matrix

Only systems where the toolkit really ran are marked VERIFIED. The hosted machines are GitHub runners from the workflow `qa-cross-platform.yml`. They have no real user desktop, no Wi-Fi and no phone.

Owner Mode, Recovery, Watch Mode, Network Rescue, Verified Run and the installers exist on Windows only. They are NOT APPLICABLE on macOS and Linux.

## Windows

| System | PowerShell 5.1 | PowerShell 7 | What ran |
|---|---|---|---|
| Windows 11 Home, build 26300, Intel or AMD, a real PC | VERIFIED | VERIFIED | All suites, API and browser monkey tests, real read-only scan, Watch Mode. No administrator rights |
| Windows 11 Enterprise, build 26200, ARM, hosted | VERIFIED | VERIFIED | All suites, folder permissions with administrator rights, API and browser monkey tests |
| Windows Server 2025, hosted | VERIFIED | VERIFIED | The same, plus the disposable integration suite and a silent installation and removal with the setup wizard |
| Windows Server 2022, hosted | VERIFIED | VERIFIED | The same as Windows 11 on ARM |
| Windows 10 | UNVERIFIED | UNVERIFIED | No hosted machine exists. Windows Server 2022 is the nearest relative, which is not proof |

## macOS, Guest Mode only

| System | Status | What ran |
|---|---|---|
| macOS 26.7.3 on Apple Silicon, hosted | VERIFIED | Python suite, `START HERE Mac.command`, real scan, API and browser monkey tests |
| macOS 15.8.3 on Intel, hosted | VERIFIED | The same |
| Opening a downloaded copy past Gatekeeper | UNVERIFIED | Needs a person at a Mac |

On macOS the scan read Gatekeeper, firewall, stealth mode, FileVault and System Integrity Protection.

## Linux, Guest Mode only

| System | Status | What ran |
|---|---|---|
| Ubuntu 24.04 (Intel or AMD, and ARM) and 22.04, hosted | VERIFIED | Python suite, `START HERE Linux.sh`, real scan, API monkey tests. Browser monkey tests only on Intel or AMD, because the ARM machine has no browser |
| Debian 12, Fedora 45, Arch, openSUSE Tumbleweed, Alpine 3.25, in containers | PARTIALLY VERIFIED | Launcher, server, scan and API monkey tests. A container has no desktop or system services |
| A Linux desktop, started from the file manager | UNVERIFIED | Needs a person |

On Linux many protections are shown as Unknown without administrator rights. That is expected: the toolkit does not ask for them. When nothing at all can be read, there is no score.

## Requirements found

- macOS and Linux need Python 3. Versions 3.10 to 3.15 ran.
- Alpine also needs `bash` for the launcher.
- The one-file Windows installer needs the built-in `curl.exe` and `tar.exe` (Windows 10 1803 or newer).
