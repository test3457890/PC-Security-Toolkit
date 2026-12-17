# VPN buttons

**Privacy & Network > VPN** lists three VPNs: Proton VPN, Mullvad and IVPN. Each has
an independently audited no-logs policy and lets you sign up without giving much personal
information. Proton has a free plan. Mullvad and IVPN don't need an email address.

| Button | What it does |
|---|---|
| **▶ Open** | Starts the VPN app, only after checking its digital signature belongs to that VPN company. |
| **⬇ Install** | Installs it with winget, Windows' own installer. |
| **Website** | Opens the VPN's official download page. |

## How Install works

1. Windows asks for permission, and a recovery snapshot is saved.
2. A window shows the install script: `winget install --id <id> --exact --source winget`.
   Type RUN.
3. winget downloads the installer and refuses it if its SHA-256 fingerprint doesn't match
   the one recorded for that version.
4. **You accept the VPN's licence yourself** in that window. The toolkit never passes
   `--accept-package-agreements` and never installs silently.
5. Back in the toolkit, click **Check again**. The button changes to **Open**.

If winget isn't on the PC, Install opens the official download page instead.

## Signatures checked by Open

| VPN | winget id | Signer organisation accepted |
|---|---|---|
| Proton VPN | `Proton.ProtonVPN` | Proton AG, Proton Technologies AG |
| Mullvad VPN | `MullvadVPN.MullvadVPN` | Mullvad VPN AB, Amagicom AB |
| IVPN | `IVPN.IVPN` | Privatus Limited, IVPN Limited |

If a vendor changes its signing company, Open refuses with a message saying so. Add the new
name to `Get-VendorOrganizationList` in `Engine/Vendor Verification.ps1` once you have
checked it on a fresh official download.

## What a VPN does not do

A VPN hides your traffic from the Wi-Fi owner, but the VPN company can see it instead. It
doesn't stop malware, phishing or tracking by sites you sign in to.

Code: `Engine/VPN Launchers.ps1`. Tests: `Tests/VPN Launcher Tests.ps1` (fake paths, installs
nothing).
