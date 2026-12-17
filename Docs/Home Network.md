# Home Network

**Which devices are on my home Wi-Fi, and did a new one just join?**

Home Network works **only on a network you labelled Home**. On school, work and public
networks it refuses, because other people's devices there are not yours to look at. To
label your home network: `WATCH MODE Windows.bat` option 7, or right-click the shield icon >
**This network is... > Home**.

## How to use it

- `WATCH MODE Windows.bat` option **8**, or the shield icon > **Devices on my home network**:
  a list of every device, with its name (when it says one), type, address and maker.
- Option **9** (once): downloads the free IEEE list of device makers so the list can show
  "NETGEAR" or "Roku" offline. After that no address is ever looked up online.
- While Watch Mode runs on your home network it checks about once a minute and tells you
  when a **new device joins**.

## What it does to the network

| | What happens |
|---|---|
| Watching (automatic) | Nothing is sent. It reads the list of nearby devices Windows already keeps. |
| Device list (option 8) | One light "are you there?" ping to each address on your home network (/24 or smaller), once, and one standard "which devices are here?" question (SSDP) that TVs, printers and routers answer. About 30 seconds. |
| Names | Windows asks your router or the device for its name once, waiting at most 2 seconds. |

It never scans ports, never tries passwords, never logs in to a device, never blocks or
disconnects anything, and never uploads anything. A network bigger than a normal home
network (/24) is refused.

## Phones with private addresses

Phones, tablets and laptops often use a **private (random) address** for privacy, and they
change it now and then. Home Network shows these as "Private address (phone or tablet with
privacy on)" instead of guessing a maker. When one comes back with a new address but the same
name, that is not an alarm. Merge the two entries:

```
powershell -File "Engine\Home Network.ps1" -Merge DA:00:00:00:00:41 -Into 3C:22:FB:12:34:56
```

Give a device a name:

```
powershell -File "Engine\Home Network.ps1" -Name 54:07:7D:BE:96:50 -Text "Our router"
```

## New devices

For the first **7 days** on a home network, every device is recorded quietly (the learning
week). After that, a device that has never been seen before raises a Medium alert with its
maker, type and address. If you know it (a guest, a new gadget), name it. If you don't,
change your Wi-Fi password and check your router's device list.

## Where it keeps things

`%LOCALAPPDATA%\PC Security Toolkit\home-devices.json`, per home network. Delete the file to
start over. Nothing is ever uploaded.

## For AI helpers

`Engine\Home Network.ps1 -Json` prints a short summary (device count, learning week, one line
per device).

## For developers

Pure logic: `Engine/Home Network Library.ps1`, tested with fake data in
`Tests/Home Network Tests.ps1`. Reading Windows and the network: `Engine/Home Network Reader.ps1`.
Command line: `Engine/Home Network.ps1`. Maker list: `Tools/Get MAC Vendor Data.ps1`.
