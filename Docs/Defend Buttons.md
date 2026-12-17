# Defend buttons

Right-click Watch Mode's shield icon near the clock and choose **Defend this PC**. These
buttons protect **this PC** on any network: home, school, work or public. They never touch,
scan or attack anyone else's device or network.

Nothing changes until you click. Buttons marked **(admin)** open a Windows prompt, then show
the exact script that will run; you type `RUN` to go ahead. Before an admin change the toolkit
saves a recovery snapshot, so Recovery Mode can undo it.

| Button | What it does | Admin? |
|---|---|---|
| Go offline now (airplane mode) | Turns Wi-Fi and Bluetooth off through Windows' own radio switch. | no |
| Turn Wi-Fi and Bluetooth back on | The undo for going offline. | no |
| Disconnect from this Wi-Fi | Leaves the current Wi-Fi. Windows may rejoin it later. | no |
| Forget this Wi-Fi | Leaves it and removes it from saved networks. To use it again, pick it and type its password. | yes |
| Stop open networks joining by themselves | Saved networks with no password (hotels, airports) stay saved but only join when you pick them. | yes |
| Block an address... | Windows Firewall blocks traffic to and from one address, in both directions. It refuses your router (use Go offline instead) and this PC itself. | yes |
| Remove my address blocks | Removes every block made here. Other firewall rules are left alone. | yes |
| Reset DNS, proxy and hosts | DNS back to automatic, proxy off, hosts file back to the Windows default. Backups are saved first. | yes |
| Save an evidence report | A text and JSON report of the last two days' High and Medium alerts: times, addresses and SHA-256 fingerprints of the programs involved. | no |
| Report to IT (School and Work only) | Copies a short summary for your IT desk. It leaves out your file paths. Nothing is sent: you paste it yourself. | no |

## After a High spying alert

If Watch Mode sees something serious on the network, such as another device pretending to be
your router or this PC joining a fake copy of your Wi-Fi, it offers to go offline:

> Going offline in 30 seconds. **Cancel (stay online)** / **Go offline now**

If you do nothing, Wi-Fi and Bluetooth turn off when the count reaches zero. Cancelling is
remembered in the log. Camera, microphone and program alerts do not start a countdown,
because going offline would not help you decide about them.

## The hosts reset keeps the toolkit's own blocks

The reset keeps every section the toolkit added (the Chinese and Russian AI blocks, Family Plan
and Family Schedule) and Docker Desktop's `*.docker.internal` names. Every other active line is
removed, and the window lists them before you agree. If a toolkit section has no end marker,
the file is left alone instead of guessed at.

## Evidence reports

Reports are saved in `Reports\Watch Mode\<computer>\Evidence`. They say what was observed and
when. They do not prove who did it, and a country or network owner never identifies a person.
You can give a report to IT or the police.

## Undo

- Go offline: **Turn Wi-Fi and Bluetooth back on**, or Quick Settings.
- Address blocks: **Remove my address blocks**, or Recovery Mode.
- Forget / open-network changes: pick the network again in Wi-Fi settings.
- DNS, proxy and hosts: Recovery Mode, or the backups in `Backups\Defend`.

## For developers

The decisions are in `Engine/Defend Library.ps1` (no side effects) and tested with fake data in
`Tests/Defend Tests.ps1`. The parts that touch Windows are in `Engine/Defend Actions.ps1`, and
the menu is in `Engine/Watch Mode.ps1`.
