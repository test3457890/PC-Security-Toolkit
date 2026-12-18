# Master Build Plan

This is the rulebook for every AI (Claude, ChatGPT/Codex, Gemini/Antigravity) and every
person who builds the next part of PC Security Toolkit. Read it all before you change
anything. If a task conflicts with this plan, stop and ask the owner. Do not guess.

## 1. What we are building

A Windows security toolkit for the owner, their family and friends. It answers one
question in plain words: **"Is someone spying on me or my network, and what do I do?"**

It works on **home, school and work** networks. On every network it protects *this PC*.
On a network the user marked as **Home**, it can also look at the other devices.

### Promises (never break these)
1. **Defend, never attack back.** No deauth, jamming, spoofing, scanning or probing
   anyone else's device or network, and no "hack-back", ever, on any network.
2. **Nothing leaves the PC.** No telemetry, no uploads, no online lookups of addresses.
   Reference data (GeoIP, MAC maker list) is downloaded once and used offline.
3. **Nothing happens without a click.** Detection is automatic. Every action that
   changes something (airplane mode, firewall block, forget network, reset DNS) is a
   button the user presses, or a countdown the user can cancel.
4. **Plain words.** Every alert says: what happened, how worried to be, what to do.
5. **Admin is kept to a minimum.** One admin prompt at install, one per Block press. No
   always-running admin service.
6. **Everything can be undone.** Uninstall removes every file, bait item, firewall rule,
   audit setting and group membership the toolkit added.
7. Existing rules in `CONTRIBUTING.md`, `SECURITY.md` and `Docs/Safety Test Plan.md`
   still apply. In particular: never disable the network-critical services listed in
   `Engine/Network Guard.ps1`.

## 2. Rules for every change

### Network types
The user labels each network once. Unlabelled networks are treated as **Public**.

| Feature | Home | School / Work | Public |
|---|---|---|---|
| Watch this PC (Watch Mode) | yes | yes | yes |
| Spy check (evil twin, spoofing, certificates, DNS) | yes | yes | yes |
| Defend buttons for this PC | yes | yes | yes |
| Scan / list other devices | yes | **no** | **no** |
| Network bait (fake printer, share, camera, router page) | yes | **no** | **no** |
| Router checks | yes | **no** | **no** |

Code must check the network type itself and refuse. Do not rely on the UI hiding a button.

### Bait (honeypots)
- Bait is **never real**. No real passwords, keys, account numbers or personal data.
  Fake credentials must be random and must not work anywhere.
- File bait is kept out of OneDrive and other synced folders.
- Network bait is **dumb on purpose**: accept the connection, record who and when,
  close it. Never parse, store or act on what the other side sends. Firewall scope:
  local subnet only. Never reachable from the internet. Warn if UPnP is on.
- Touching bait only raises an alert. It never attacks the device that touched it.

### False alarms
- **Learning week:** new checks record quietly for 7 days before they alert.
- **Weak signals add up:** one weak sign is Info; two related signs together are High.
- **"This was me"** button on every alert. It is remembered.
- **"Test the alarm"** button for every check.
- Keep the existing once-an-hour limit per alert.
- Known Windows readers (Search indexer, Defender, OneDrive, backup) never trip bait.
- Mesh Wi-Fi and extenders share one name with different access points. Phones use
  random MAC addresses. Windows Update adds root certificates. VPNs change DNS.
  None of these alone is an alert.

### When bait is touched or a High alert fires
1. Alert with plain words.
2. Offer airplane mode with a **30-second countdown** and **Cancel / Do it now**.
3. Identify the source: the program (on this PC), the device from the device list (home
   network), or the network owner and country (internet). A country never identifies a
   person; say so.
4. Save an evidence report (time, source, what was touched, file hashes).
5. **Block** is a separate button the user presses.

### Code
- PowerShell 5.1 compatible (it ships with Windows). No new runtime dependencies.
- Pure logic goes in a library file with no side effects, and gets fake-data tests in
  `Tests/`, like `Engine/Watch Library.ps1` and `Tests/Watch Mode Tests.ps1`.
- Tests must not change the PC. Anything that changes the PC is tested in a disposable VM.
- Add new test files to `.github/workflows/guest-checks.yml`.
- Readable file names with spaces, like the rest of the repo.
- Every feature ships with: tests, a plain-words page in `Docs/`, a `CHANGELOG.md` entry.

### Working together
- **One phase = one branch = one pull request**, named `build/<phase>-<short-name>`.
- Two AIs never edit the same files at the same time. Each AI works in its own folder
  (git worktree) or its own branch. Stay inside the files your phase owns; if you need to
  change a shared file (`README.md`, `CHANGELOG.md`, workflow), keep the change small.
- **A different AI reviews every pull request.** The owner merges. CI must pass.
- No AI merges, force-pushes, or pushes to `main`.

## 3. Phases

Each phase is finished, tested and merged before work that depends on it starts.
Phases with no dependency on each other may run at the same time.

| # | Phase | Builder | Reviewer | Depends on | Status (2026-12-17) |
|---|---|---|---|---|---|
| 0 | Safe install | Claude (owner's choice, 2026-12-17) | Claude | – | **in review** |
| 1 | Spy check | Claude | Gemini | – | **merged** (#42) |
| 2 | Defend buttons | Claude | ChatGPT | 1 | **merged** (#43) |
| 3 | Home Network | Claude (owner's choice, 2026-12-17) | Claude | – | **merged** (#45) |
| 4 | Bait | Claude | Gemini and ChatGPT | 1, 2, 3 | **merged** (#46 file bait, #47 network bait) |
| 5 | Router checks | ChatGPT | Gemini | 3 | waiting for 3 |
| 6 | Family | decide later | | all | later |
| – | Security review of everything | Gemini | | 0–5 | later |

### Phase 0: Safe install
- Inno Setup installer `PC Security Toolkit Setup.exe` that installs to
  `C:\Program Files\PC Security Toolkit\` (admin-write only, so malware running as the
  user cannot edit the scripts).
- Start menu shortcuts (Start Here, Watch Mode, Network Rescue, Recovery Mode).
- Uninstall entry in Settings > Apps that removes everything listed in Promise 6.
- One-time admin setup step during install (later phases add their parts to it).
- GitHub Actions job that builds the installer and publishes `SHA256SUMS.txt`.
- Code-signing step present but switched off until the owner buys signing.
- Update check: compares against GitHub Releases, **asks before updating**, verifies
  the checksum (and signature, once signing exists) before running the new installer.
- **Blocker:** `CONTRIBUTING.md` says no release archive may be published until the
  license and bundled-binary questions are resolved. Build and test the installer, but
  do not publish a public GitHub Release until the owner says so.

### Phase 1: Spy check
New Watch Mode panel "Is someone watching my traffic?". All read-only, no admin.
- **Evil twin / Pineapple:** nearby networks with your network's name but a new access
  point *and* different security or maker; open networks pretending to be saved ones.
  Learn the home access points first (mesh).
- **Risky saved networks:** saved open networks that Windows auto-joins.
- **ARP spoofing:** the gateway's MAC address changes, or two IPs claim the gateway's MAC.
- **Traffic interception:** trusted root certificates that are not in Microsoft's root
  program. Explain that school/work devices often have one on purpose.
- **DNS / proxy / VPN:** DNS servers, proxy or new virtual adapters that change.
- Network-type labelling (Home / School / Work / Public) lives here, because later
  phases use it.

### Phase 2: Defend buttons
Airplane mode with countdown; disconnect and forget network; turn off auto-join for open
networks; firewall block of an address (admin prompt); reset DNS, proxy and hosts (reuse
Network Rescue); evidence report; "Report to IT" export for school/work.

### Phase 3: Home Network (Home networks only)
Device list from the ARP/neighbour table, plus an on-demand sweep of the home subnet when
the user presses Scan. Maker names from an offline IEEE OUI list (download script like
`Tools/Get GeoIP Data.ps1`). Names from mDNS/SSDP/NetBIOS replies. "New device joined"
alerts, naming devices, merging a phone's random MAC addresses.

### Phase 4: Bait
File bait (passwords, bank, ID scan, crypto wallet, SSH key, browser export, tax PDF);
credential bait; stealer/ransomware bait folders; network bait (printer, share, camera,
router page, remote desktop) on Home only. Setup turns on file-access auditing (SACL +
audit policy) and adds the user to Event Log Readers, once, with one admin prompt.

### Phase 5: Router checks (Home only)
UPnP on, router admin page reachable from the network, open ports on the router's local
address, guided "kick this device off" steps per common router brand. Never try
passwords on the router or any device.

### Phase 6: Family
Same install on each PC; each person's own summary. A shared view is optional and must
stay local (shared folder or USB), never a cloud service. Decide later.

### Later: deeper debloat (parked by the owner, 2026-12-17)

Not started. The owner wants to go beyond apps once the app list is proven on real PCs:

- **Driver clean-up:** old copies of drivers in the Windows driver store (keep the newest two, never touch storage, firmware or security drivers, save a backup of each copy before it is removed, undoable), and a look at "driver alternatives" (lighter drivers than the maker's bundle). Needs real-PC testing first.
- **Maker background items:** each maker's telemetry, feedback and promo scheduled tasks, start-up entries and services (set to Manual or off, never deleted, undoable).
- **Status of the maker app list:** merged in the Bloatware check, **not yet tested on a real PC**; the owner's other AIs will test it.
- **Makers still to add:** Samsung, LG, Huawei, Xiaomi, Fujitsu, Medion, Gateway, Packard Bell. Add only well-known names, each with a test that the maker's own update tool stays protected (see Docs/Bloatware Check.md).

## 4. Definition of done (every phase)
- [ ] Tests with fake data pass locally and in CI.
- [ ] Works on a fresh Windows 11 VM, and as a standard (non-admin) user after setup.
- [ ] Nothing is uploaded; no new outbound connections except downloads the user starts.
- [ ] One normal day of use produces no false High alerts.
- [ ] Uninstall removes everything the phase added.
- [ ] `Docs/` page in plain words, `CHANGELOG.md` entry, README updated.
- [ ] Reviewed by a different AI; owner approved.

## 5. Owner decisions

Decided defaults (the owner can change these):
- Windows first. Mac, Android and Chromebook are on hold (see `Docs/Mac Android Chromebook Plan.md`), and CI no longer runs on macOS (2026-12-17).
- Merging: on 2026-12-17 the owner allowed Claude to merge its own pull requests once every required GitHub check passes. Other AIs still leave merging to the owner. Nobody force-pushes or pushes straight to `main`.
- Code signing: **not yet**. Family installs show a SmartScreen warning until signing exists.
- Updates: **ask before updating**.
- Portable USB version: **not now**.
- Family accounts: support both admin and standard accounts.
- Evidence report: times, sources and file hashes, readable by IT or police; no legal claims.

Still open (do not guess):
1. License and bundled-binary decision (blocks public releases).
2. Which router brands the family uses (Phase 5).
3. Whether Phase 6 needs a shared family view.
