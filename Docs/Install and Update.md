# Install and update

## Easiest: the one-file installer (no admin, no signing)

On any Windows 10 or 11 PC, including ones with Smart App Control on: download `Install-PC-Security-Toolkit.cmd` from the project page (choose **Download raw file**) and double-click it. It downloads the official main branch from GitHub and sets the toolkit up in your own user folder. Run it again later to update.

## Optional: the setup wizard (unsigned)

1. Get `PC Security Toolkit Setup.exe` and `SHA256SUMS.txt` from the person who gave you the
   toolkit. There is no public download yet.
2. Optional, but a good habit: check the fingerprint. In PowerShell:
   `Get-FileHash ".\PC Security Toolkit Setup.exe"` should show the same long number as
   `SHA256SUMS.txt`.
3. Double-click the setup file. Windows asks for admin permission once.

It installs to `C:\Program Files\PC Security Toolkit` and adds a **PC Security Toolkit** folder to
the Start menu: **Start Here**, **Watch Mode**, **Network Rescue**, **Recovery Mode**,
**Check for updates**, and **Uninstall**.

### "Windows protected your PC" (SmartScreen)

The installer is not signed yet, so Windows shows a blue box that says **Windows protected your
PC** and *Unknown publisher*. This is expected for new, unsigned programs. It does not mean the
file is harmful.

- Only continue if you got the file from someone you trust **and** the fingerprint matches.
- Click **More info**, then **Run anyway**.
- If Windows says **"Smart App Control blocked an app that may be unsafe"** (or "An Application
  Control policy has blocked this file"), Smart App Control is on. It blocks every unsigned
  program and has no Run anyway button. **Do not turn Smart App Control off**: once it is off,
  Windows only lets you turn it back on by resetting the PC. Use the ZIP folder until the installer
  is signed. (Tested 2026-12-17 on a Windows 11 PC with Smart App Control on: the unsigned
  installer was blocked, the ZIP copy kept working.)
- If there is no **Run anyway** button, your PC's settings (or the school or work IT) block
  unsigned programs. Ask them, or use the ZIP folder instead.

## Why Program Files

Programs in Program Files can only be changed by an admin. Malware running as you cannot quietly
edit the toolkit's own scripts. Only the folders the toolkit writes to are open for normal
accounts: `Logs`, `Reports`, `Config`, `Backups`, and the download folders in `Tools`
(`GeoIP`, `MacVendors`, `Offline Voice`, `adb`, `androidqf`).

Setup runs a short list of one-time steps (`Installer\Install Steps.ps1`). Each step has an Undo.
For now that means writing the install record and opening those data folders.

## Update

Start menu > PC Security Toolkit > **Check for updates**. It:

1. Looks at the newest release of this project on GitHub (one request, nothing about you is sent).
2. If it is newer, shows the installed and offered version plus release-note highlights, then asks you. Nothing happens without your yes.
3. Downloads the installer into a new temp folder and checks its fingerprint (SHA-256) against the
   release's `SHA256SUMS.txt`, and its signature once signing is switched on.
4. Starts it only if everything matches. If anything differs, it refuses and deletes the download.

There are no automatic updates and no background service. Offline or rate-limited checks keep the current copy rather than claiming it is current. A signed copy installs an update only if it has a valid signature from a publisher listed in `Engine/Trusted Publisher.json`. An empty or damaged list, another publisher, or an unclear install record refuses the update. Signing is not enabled and no production signing key or certificate is provided. Do not publish while the licensing and bundled-binary blockers remain. Until the first release is published,
it says *No published release was found*.

## Uninstall

Settings > Apps > Installed apps > **PC Security Toolkit** > Uninstall, or use the Start menu
entry. It asks: **Remove my settings and logs too?**

- **No** (the default): your reports, settings and backups are moved to
  `%LOCALAPPDATA%\PC Security Toolkit\Kept after uninstall <date>`.
- **Yes**: they are deleted, together with `%LOCALAPPDATA%\PC Security Toolkit`.

The program folder, Start menu folder and the Watch Mode start-with-Windows shortcut are removed.
Protections you switched on yourself (firewall blocks, hosts entries) stay. To undo those first,
use **Recovery Mode** before uninstalling.

## Without the installer

The ZIP folder still works the same way: extract it and run `START HERE Windows.bat`.

## For developers

- `Installer/PC Security Toolkit.iss`: the Inno Setup 6 script. Build with
  `ISCC /DAppVersion=1.0.0 "Installer\PC Security Toolkit.iss"`.
- `.github/workflows/build-installer.yml` builds it on every pull request. It writes
  `SHA256SUMS.txt`, really installs, checks and uninstalls it on the throwaway runner
  (`Tests/Installer Smoke Test.ps1`, which refuses to run anywhere else), and uploads both
  files as a workflow artifact. It never publishes a Release. The signing step runs only when the
  `SIGNING_ENABLED` repository variable is `true`.
- `Engine/Trusted Publisher.json`: who may sign updates. The list is empty until the owner has a
  code-signing certificate. Nobody else, and no tool, may fill it in. To set it up:
  1. Get the certificate. Keep its private key outside this repository.
  2. Show its SHA-256 fingerprint. In PowerShell, after `. '.\Engine\Update Check.ps1' -LibraryOnly`:
     `Get-CertificateSha256 ([Security.Cryptography.X509Certificates.X509Certificate2]'publisher.cer').RawData`.
     Compare it with the one that the certificate authority shows.
  3. Put the 64 characters in `certificateSha256` through a reviewed pull request, before the first
     signed build. Copies that are already installed keep the list they came with.
  4. To replace a certificate, first publish a version that lists both, signed with the old one.
     Remove the old one in a later version.
- `Tests/Installer Tests.ps1`: pure tests (fake data, no network).
