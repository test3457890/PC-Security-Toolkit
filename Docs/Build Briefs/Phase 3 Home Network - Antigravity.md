# Build Brief: Phase 3, Home Network

**Builder:** Gemini (Antigravity) **Reviewer:** Claude
**Branch:** `build/phase3-home-network`
**Folder:** `C:\Users\brett\Documents\GitHub\PCST-antigravity` (its own git worktree; work only here)

Read `Docs/Master Build Plan.md` first. It wins if this brief disagrees with it.

## Goal
On a network the user marked as **Home**, show every device on it (name, maker, type),
and alert when a new device joins. Like Avast Wi-Fi Inspector or Fing, but offline and
in plain words.

## Use this, do not rewrite it
`Engine/Network Label Library.ps1` already decides Home / School / Work / Public.
Before any scan, call:
```powershell
$id = Get-CurrentNetworkIdentity
$label = Resolve-NetworkLabel $id.Key (Import-NetworkLabels) $id.Category
if (-not (Test-NetworkFeatureAllowed 'DeviceScan' $label)) { <# refuse with a plain message #> }
```
The refusal must be in the scanning code itself, not only in the UI.

## Files you own (create or change only these)
- `Engine/Home Network Library.ps1` (pure logic, no side effects)
- `Engine/Home Network.ps1` (the runnable part: reads, scans, alerts)
- `Tools/Get MAC Vendor Data.ps1` (downloads the IEEE OUI list once, like `Tools/Get GeoIP Data.ps1`)
- `Tests/Home Network Tests.ps1`
- `Docs/Home Network.md`
- Small additions only to: `.gitignore` (the OUI data folder), `.github/workflows/guest-checks.yml`
  (one test step), `README.md`, `CHANGELOG.md`

Do not change Watch Mode, Network Rescue or other existing files. Phase 1 (Claude) is
editing Watch Mode at the same time. Hooking Home Network into the Watch Mode tray menu
happens after both are merged.

## What to build
1. **Passive device list (default):** read Windows' neighbour table
   (`Get-NetNeighbor`) for the home interface. Reachable/stale entries only; skip
   multicast and broadcast addresses.
2. **Scan button (on request only):** one light pass over the home subnet (ping or
   ARP-triggering connect) to fill the neighbour table. Only the local /24 or smaller;
   refuse bigger subnets. Rate-limited. No port scanning, no logins, no banner grabbing.
3. **Maker names:** offline OUI lookup. Mark locally-administered (random) MACs as
   "Private address (phone or tablet with privacy on)" instead of an unknown maker.
4. **Device names:** from replies devices already broadcast (mDNS, SSDP, NetBIOS name),
   listening or asking politely once. Time-boxed.
5. **Known devices:** stored in `%LOCALAPPDATA%\PC Security Toolkit\home-devices.json`,
   per home network key. The user can name a device ("Mom's iPhone") and merge two
   entries ("same phone, new private address").
6. **New device alert:** a device not seen before on this home network. Learning week
   from the Master Build Plan applies: first 7 days record only. Random-MAC devices that
   match a known device's name are Info, not an alert.
7. **Summary JSON** like Watch Mode's, small enough for an AI assistant to read.

## Tests (`Tests/Home Network Tests.ps1`, fake data only, no network)
Neighbour-table filtering, subnet-size refusal, OUI lookup (hit, miss, random MAC),
new-device detection, learning week, merge logic, and that a non-Home label refuses
the scan. Add the file to `guest-checks.yml`.

## Not allowed
- Running on School, Work or Public networks. No exceptions.
- Port scans, password tries, exploits, deauth, ARP replies, or anything sent to
  devices beyond the light pass above.
- Uploading anything, or online MAC/IP lookups.

## Done when
- `Tests/Home Network Tests.ps1` and all existing tests pass (see `GEMINI.md`).
- On a real home network the list matches the router's device list closely.
- On a network labelled Public, it refuses with a clear message.
- Pull request opened against `main` with a summary, marked for Claude to review.
