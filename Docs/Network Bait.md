# Network bait

Fake services on this PC that nothing in a normal home ever uses. If a device on your home
network knocks on one, it is looking around your network, and you get an alert.

**Home networks only.** The bait opens only while this PC is on a network you labelled Home,
and closes as soon as you are somewhere else. The check is in the code itself.

## The bait

| Bait | Port | Why nothing should touch it |
|---|---|---|
| Fake network printer | 9100 | Nothing should send print jobs to this PC. |
| Fake security camera | 554 | Nothing should ask this PC for a camera stream. |
| Fake router admin page | 8081 | Nothing should look for a router admin page on this PC. |
| Fake remote desktop | 3389 | Windows Home has no remote desktop server. |
| Fake file server (FTP) | 21 | Nothing in a normal home uses FTP on this PC. |
| Fake telnet login | 23 | Only attack tools and very old gear use telnet. |

A port that another program already uses is skipped, because it may be real.

## Dumb on purpose

Each bait accepts the connection, notes which device it was (address and hardware address,
and its name from [Home Network](Home%20Network.md) if known), and closes it at once. Nothing the
device sends is read, nothing is sent back, and the device is never scanned or attacked.

One firewall rule (`PC Security Toolkit Network Bait`) lets the bait be reached from **your own
network only** (`LocalSubnet`), never from the internet. Turning bait on adds the rule with one
admin prompt (Verified Run: you see the script and type RUN). Turning it off removes it.

## Turn it on

Right-click the shield icon > **Network bait (Home only)** > **Turn on (admin, once)**.

## When bait is touched

- A **High** alert: which device, which bait, and what to do.
- Watch Mode offers to **go offline** with a 30-second countdown you can cancel
  ([Defend buttons](Defend%20Buttons.md)).
- The touch goes into the **evidence report**.
- **This was me** (in the same menu) trusts that device's hardware address, for example your
  phone running a network-scanner app like Fing. It will not alert again.

Connections from this PC itself never alert. A knock from a virtual machine on this PC (WSL,
Docker Desktop, Hyper-V or Windows Sandbox; hardware address starting 00-15-5D) is a **Medium**
alert named "a virtual machine on this PC". It has no go-offline countdown, because switching
Wi-Fi off would not stop something running on the same PC.

Tested on a real PC (2026-12-17): with the network labelled Home and the firewall rule added, a
connection to the fake printer from the Docker Desktop Linux VM raised an alert within a second.
The go-offline countdown appeared and was cancelled, and the PC stayed online.

## Turn it off

Shield icon > **Network bait** > **Turn off**. The ports close at once, and the firewall rule is
removed (admin prompt). Recovery Mode also removes every `PC Security Toolkit` firewall rule.

## For developers

Pure logic: `Engine/Network Bait Library.ps1`, tested in `Tests/Network Bait Tests.ps1`. The
listeners and menu are in `Engine/Watch Mode.ps1`. Settings are in
`%LOCALAPPDATA%\PC Security Toolkit\network-bait.json` (enabled, trusted hardware addresses,
bait turned off one by one).
