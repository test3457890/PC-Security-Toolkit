# Bloatware check

Found in **Privacy & Network → Bloatware check**.

Bloatware is software you didn't choose: trial antivirus, preinstalled games and streaming apps, "driver updaters", "PC cleaners", browser toolbars, and apps that came bundled with something else.

**Is bloatware spyware?** Not always. The check labels each item honestly:

| Label | Meaning | Examples |
|---|---|---|
| SELLS YOUR DATA | Documented as selling or sharing your data | Avast, AVG (sold browsing history through Jumpshot; US FTC fine, 2024) |
| SENDS DATA ABROAD | Sends data to its company in China or Russia | 360 Total Security, Tencent PC Manager, Baidu tools, Yandex Browser, TikTok |
| ADVERTS / NAGS | Shows adverts, or scares you into paying | McAfee and Norton trials, driver updaters, PC cleaners, Candy Crush, Solitaire |
| CLUTTER | Harmless but unwanted | Preinstalled Disney+, Prime Video, Netflix, Spotify, CyberLink trials |

Items that sell data or send it abroad are ticked for you. The rest you tick only if you don't use them.

## Maker extras (Dell, HP, Lenovo, ASUS, Acer, Microsoft)

The list also offers each maker's *welcome, registration, survey and offer* programs, and a few preinstalled Microsoft apps that mostly advertise
or collect feedback: Dell Customer Connect; HP Registration, Welcome and Privacy Settings; Lenovo Welcome, Reach and Feedback; ASUS GiftBox; Acer
Collection, Jumpstart and Registration; MSI App Player; Razer Cortex; Toshiba/Dynabook registration; VAIO messages; plus sponsored apps that ship on many makes (Alexa, Hulu, X, Adobe Photoshop Express, Keeper trial, sponsored games); the Microsoft 365 shortcut app, Clipchamp, personal Teams, Feedback Hub and Tips. Their update and support
tools stay protected (see below).

> **Not tested on a real PC yet.** These entries are covered only by the fake-data tests that GitHub runs. Nobody has run them on a real Dell, HP,
> Lenovo, ASUS or Acer machine. The package names are the usual ones, and a name that is not found simply does not show up. Tick items yourself and
> read each reason before removing.
### Which makers are covered

| Maker | Offered for removal | Never offered (kept) |
|---|---|---|
| Dell | Customer Connect | SupportAssist, Command Update, Dell Update |
| HP | Registration, Welcome, Privacy Settings, Documentation | Support Assistant, HP Smart |
| Lenovo | Welcome, Reach, Customer Feedback | Vantage, System Update |
| ASUS | GiftBox | MyASUS, Armoury Crate |
| Acer | Collection, Jumpstart, Product Registration | Care Center |
| MSI | App Player | MSI Center, Dragon Center, Mystic Light |
| Razer | Cortex | Synapse |
| Toshiba / Dynabook | Registration, Online Product Information | Service Station |
| VAIO | Messages from VAIO, VAIO Registration | VAIO Care |
| Microsoft | 365 shortcut app, Clipchamp, personal Teams, Feedback Hub, Tips, News, Solitaire | Edge, .NET, Visual C++, Defender, Windows parts |
| Any make | Alexa, Hulu, X, Adobe Photoshop Express, Keeper trial, sponsored games, trial antivirus, toolbars, "cleaners" | Drivers |

Protected but with no junk entries yet: GIGABYTE, LG, Huawei, Samsung.
**Not covered yet:** Samsung, LG, Huawei, Xiaomi, Fujitsu, Medion, Gateway, Packard Bell and others. Entries are only added for names that are well
known, because a wrong guess could offer something useful. To help: run the check on a real PC from that maker, then add what it finds to
`Get-BloatwareCatalog` in `Engine/Bloatware Policy.ps1` (with a test in `Tests/Bloatware Policy Tests.ps1` showing the maker's update tool is still kept).

### Not built yet (parked on purpose)

- **Drivers:** cleaning old copies out of the Windows driver store, and lighter driver choices. Removing the wrong driver can break Wi-Fi, sound or start-up,
  so this waits until the app list is proven on real PCs. See "Later: deeper debloat" in `Docs/Master Build Plan.md`.
- **Maker background items:** telemetry, feedback and promo scheduled tasks, start-up items and services.
### How the protection works (and its limit)

- A desktop program is skipped if its name contains a known maker tool (SupportAssist, HP Support Assistant, Lenovo Vantage, MyASUS, Armoury Crate, MSI Center,
  Razer Synapse and others), or if it comes from a PC maker and its name says update, support, driver, firmware, BIOS, diagnostic, recovery or hotkey.
- The maker entries match on the program **name only**, never just the publisher.
- A Store app is only offered if its package name is on the catalog.
- The list cannot know every maker tool. Read each reason before you tick an item, and keep anything you use.
## What is never listed

- Drivers (Intel, AMD, NVIDIA, Realtek, Qualcomm and others).
- Your PC maker's update tools (Dell SupportAssist, HP Support Assistant, Lenovo Vantage, MyASUS and similar). They deliver BIOS and driver fixes.
- Windows parts, Microsoft Edge and anything Windows marks as not removable.

## How removal works

1. Tick the items and click **Remove ticked items**.
2. Windows asks for permission, a recovery snapshot is saved, and Verified Run shows the script. Type RUN.
3. Store apps are removed for every user, and Windows won't add them for new users.
4. Each desktop program opens **its own uninstaller**. Follow its steps and decline any "keep a free version" offers.
5. Click **Check again**.

The page only sends which items you ticked. The server rebuilds the list itself and only runs the uninstall command each program registered with Windows. It refuses anything that isn't a plain uninstaller (for example `cmd`, `rundll32`, or commands joined with `&`).

## Firmware reinstalls (WPBT)

Some PCs store a program in the BIOS that Windows runs at every start-up (the *Windows Platform Binary Table*). PC makers use it to put their software back, even after a clean Windows install. If this PC has one, the card says so and **Stop it** sets `DisableWpbtExecution = 1`, so Windows no longer runs it. **Allow again** undoes it. It takes effect after a restart.

## Buying a PC from abroad

A new PC from any country can ship with extra software. The safest order:

1. Run this check and remove what you don't want.
2. If firmware reinstalls are ON, click **Stop it**.
3. For the most certainty, reinstall Windows from Microsoft's own download (Media Creation Tool), then install drivers through Windows Update.
4. Run **Stop phoning home** for anything left from companies in China or Russia.

## Tests

`Tests/Bloatware Policy Tests.ps1` uses fake program lists only: it checks the catalog, that drivers, maker tools, Edge, Chrome and Malwarebytes are never listed, that unsafe uninstall commands are refused, and that the removal and WPBT scripts parse.