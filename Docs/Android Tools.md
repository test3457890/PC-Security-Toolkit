# Android tools: one step to get them

The Android spyware check needs two third-party programs. They are not in the GitHub copy of the
toolkit (their licenses do not allow re-sharing them), so **`Tools\Get Android Tools.ps1`** fetches
them from their official sources and checks them. The Android check offers to run it for you the
first time ("Get them now? [y/n]"), so nobody has to hunt for downloads.

| Tool | Source | How it is checked | Size |
|---|---|---|---|
| **adb** (`adb.exe`, `AdbWinApi.dll`, `AdbWinUsbApi.dll`) | Google's SDK Platform-Tools, `dl.google.com` | `adb.exe` must carry a valid signature from Google | about 8 MB |
| **AndroidQF** (Amnesty International's collector) | `github.com/mvt-project/androidqf` releases | SHA-256 must equal the digest GitHub publishes for that exact file | about 10 MB |

- It shows both sources and approximate sizes and **asks you to type YES before it contacts either site**. Only after YES does it ask GitHub which AndroidQF release is current.
- It follows no redirect automatically: **each redirect is checked before it is requested** (dl.google.com for adb; github.com and GitHub's own file servers for AndroidQF). Anything else is refused.
- The signer must be exactly `Google LLC`, not just a name that starts with Google.
- It downloads nowhere else, keeps only the three adb files from the zip, never runs what it downloaded,
  needs no admin rights and changes nothing in Windows.
- A file that does not check out is deleted and nothing is installed. A record of the sources and
  hashes goes into `Tools\androidqf\manifest.json`.
- Run it again any time to update.

## What it does not do

- **Linux (WSL) and MVT:** the check that reads the phone's data (MVT) runs in Linux on Windows. Installing
  WSL needs administrator rights and a restart, so this setup never does it. The Android check tells you
  the one step (`wsl --install`) and installs MVT inside Linux the first time, after asking. Docker
  Desktop's built-in Linux does not count.
- **Smart App Control:** AndroidQF's Windows file is published *unsigned*. With Smart App Control on, Windows
  blocks it and there is no Run anyway. The Android check now **reads Smart App Control's state first** (read-only, no admin) and, if it is ON,
  stops right away with a plain message to run the check on another PC, instead of failing later. In evaluation mode or when it can't
  tell, it warns and carries on. It never turns Smart App Control off and never tells you to.
- **A phone:** USB debugging on, USB cable, and you approve the connection on the phone.

## Run it by hand

`powershell -NoProfile -ExecutionPolicy Bypass -File "Tools\Get Android Tools.ps1"`

## Tested

`Tests/Android Tools Tests.ps1` (in CI) covers the allowed download places, picking the right AndroidQF
file, refusing a missing or malformed SHA-256, refusing unsigned or non-Google adb, taking only the three adb
files, the plain-words notes, and that the downloader asks YES first and never runs what it fetched. These are
fake-data tests with no network.
