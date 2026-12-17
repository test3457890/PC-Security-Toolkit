# Watch Mode

Watch Mode is a visible, **read-only** guard. It watches your own Windows PC while you use it and tells you, in plain words:
- who is using the camera or microphone
- which programs talk to which networks
- what changed in the places malware likes to hide

Start it with **`WATCH MODE Windows.bat`**. A shield icon appears near the clock; right-click it for:
- Today's summary
- Open log folder
- Camera privacy settings
- Pause
- Stop

| Watches | How (read-only) | Alerts when |
|---|---|---|
| **Camera** | Windows' camera service log (`MF-FrameServer/Camera_FrameServer`, event 6) plus the older usage record (`CapabilityAccessManager\ConsentStore`), every 5 s | The camera turns on. Newer Windows 11 does not record which app asked, so Watch Mode names the likely apps: running apps that have camera permission, preferring one that just started. Alert if any of them is not approved. Repeats from the same app within 30 minutes are grouped. |
| **Microphone** | Windows audio recording sessions (Core Audio): the **exact program**, in real time | A program not on your approved list starts recording (Medium); an **unsigned** program does (High). Signed parts of Windows are logged only. |
| **Who your PC talks to** | Open TCP connections, the program that owns each one, its digital signature, plus **offline** country and network-owner data | A computer on the internet connects **in** to your PC; remote-control software is connected; an unsigned program, or one running from Temp/Downloads, talks to the internet; an unsigned program opens a port to the network (all High) |
| **Changes** | Startup programs, services, scheduled tasks, accounts, Defender, firewall, hosts file, proxy, Remote Desktop, network-critical services, USB drives; every 1–2 min | Defender or firewall turned off; new admin account; Remote Desktop turned on; a Wi-Fi/network service set to Disabled (High). New startup program, service or task; hosts or proxy changed (Medium). |
| **Spy Check** | Wi-Fi networks nearby and saved, the router's hardware address, root certificates, DNS, network adapters; about once a minute. See [Spy Check](Spy%20Check.md). | Open copy of your Wi-Fi (evil twin); another device pretending to be your router; dangerous certificate; two medium signs at once (High). New certificate, DNS change, router address changed (Medium). |

Each alert says what it means and what to do. The same alert shows at most once an hour.

Everything is written to `Reports\Watch Mode\<PC>\`:
- `events-<date>.jsonl`: one line per event
- `summary-<date>.json`: a short digest of a few KB, sized for an AI assistant to read instead of the full log

`Reports\` is git-ignored.

## "Is someone in China listening to me?"

Watch Mode shows the country and network owner for every connection, for example `Cloudflare, Inc. (AS13335), US`. But **a country is not proof of anything**:
- Websites, games and apps use servers and content networks all over the world.
- An attacker can rent a server in any country, including yours.

What actually matters:
1. **Which program** is connecting, and is it signed by a company you recognise?
2. Is it an **incoming** connection from the internet? Ordinary home PCs almost never accept those.
3. Is it **remote-control software** (AnyDesk, TeamViewer, ScreenConnect…) you did not install on purpose?
4. Did the **camera or microphone** turn on when you were not using them?

Watch Mode flags exactly those. If you get a High alert you do not understand:
1. Disconnect from the internet.
2. Run **"Was I hacked?"**.
3. Ask someone you trust.

Never pay or call anyone because of a pop-up.

## Country and network-owner data

Choose **5. Get country / network-owner data**, which runs `Tools\Get GeoIP Data.ps1`.
- It downloads the free DB-IP Lite databases (CC BY 4.0) once, into `Tools\GeoIP\`, which is git-ignored. Run it again monthly to refresh.
- Lookups then happen **on your PC**. No IP address is ever sent to a lookup website.
- Without this data, Watch Mode still works but shows "unknown network".

## Approved apps

Apps that normally use the camera (Windows Camera, Teams, Zoom, Discord, browsers and others) only get logged, not alerted. To add your own:
1. Edit `Config\watch-approved.json`.
2. Add program file names (`MyCam.exe`) or Store app names to `approved`.

## What Watch Mode never does

- It never blocks, kills, deletes or changes anything by itself, and never turns off camera access by itself. It opens the Windows setting for you. The [Defend buttons](Defend%20Buttons.md) change things only when you click one, or when you let the go-offline countdown reach zero after a High spying alert.
- It never captures or reads network traffic, and never installs a driver.
- It never uploads anything, and never runs hidden. While it runs, the shield icon is visible.
- It does not identify people. It shows the public network owner of an address, which is usually a cloud or internet company.

## Start at sign-in

Option **3** adds a shortcut to *your* Startup folder. No administrator rights or scheduled task are needed, and you can see it in Task Manager > Startup apps. Option **4** removes it.

## For AI assistants

```powershell
powershell -ExecutionPolicy Bypass -File "Engine\Watch Mode.ps1" -Once -Json   # one look, compact JSON
```

Or read `Reports\Watch Mode\<PC>\summary-<date>.json`. It is read-only and small, so it is cheap to send.

## Limits

- It checks every few seconds, so a connection that opens and closes in between can be missed. Camera use is still caught, because Windows records it.
- Without administrator rights, some Windows system processes show trust "unknown".
- Changes made while Watch Mode is not running are not reported. Use "Was I hacked?" for a full check.
- Cost: about 2% of one CPU core and about 200-230 MB of memory, most of it PowerShell itself and the offline country tables. Without the country data it uses about 120 MB less.
- The camera log shows *that* the camera turned on and *which camera*, not which app. The app named is Watch Mode's best guess; the microphone is exact.
- A program in your user folders whose file disappears while it runs is flagged Medium, even when it is just an updater (for example a CLI tool that updated itself). Store apps that update are Low.
- Watch Mode runs at the same rights level as you. Malware with administrator rights could hide from it, as from any user-level tool.
