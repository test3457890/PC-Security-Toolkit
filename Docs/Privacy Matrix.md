# Privacy & Network matrix

The **🔒 Privacy & Network** tab shows a grid of Windows security and privacy settings.
Each tile has one of four labels:

| Label | Meaning |
|---|---|
| **PROTECTED** | The setting is on, or locked down the safer way. |
| **EXPOSED** | Windows is using a less safe setting, often its own default. |
| **UNKNOWN** | Windows would not say. The toolkit does not guess, and it does not lower your score. |
| **N/A** | It does not apply right now, for example the Wi-Fi check when no Wi-Fi is connected. |

The small line under each name says what was found, for example "On for Intel Wi-Fi 6 AX201".

## Click a tile to see why

Clicking a tile opens a window with:

1. **What the toolkit found on this PC**: the exact setting or registry value it read, and
   for network checks, every adapter and whether port 139 is open on it.
2. **What it means**: why that matters, in plain words, and when it is normal (for example
   another antivirus turning Defender off on purpose).
3. For EXPOSED tiles: **what ⚡ Fix will change**, how to undo it, and the exact PowerShell
   it runs. Nothing changes until you approve the Windows prompt and type `RUN`.
   Recovery Mode saves a snapshot first.

Some things cannot be fixed by a script. Disk encryption, for example, opens Windows'
own Device encryption page so you can save the recovery key yourself.

## Two common questions

**Why is Wi-Fi NetBIOS EXPOSED?** Windows leaves NetBIOS "Default" (which means on) for
every network card. The tile names the card. Virtual adapters from VirtualBox, WSL or
GNS3 are listed too, but only this PC and its virtual machines can reach them; Fix leaves
them alone and changes Wi-Fi only.

**Why is Disk Encryption UNKNOWN on Windows 11 Home?** Home has no full BitLocker. Some
PCs have a simpler "Device encryption" switch in Settings > Privacy & security. If that
page is missing, your hardware does not support it; the choices are Windows 11 Pro
(BitLocker) or the free, open-source VeraCrypt.

## What it reads

All checks are read-only and need no admin. Nothing leaves the PC. The logic that turns
values into words is in `Engine/Control Details.ps1` and is tested with fake data in
`Tests/Control Details Tests.ps1`.
