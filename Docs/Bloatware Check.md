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