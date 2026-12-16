# Browser privacy and security expansion

Unreleased Owner Mode and Guest Mode prototype, integrated with Network Rescue (#10) and
Watch Mode (#11) on `integration/v3.3`. Destructive disposal stays disabled. Branded-browser,
Hyper-V and Windows Sandbox runtime checks still need a disposable Windows VM; see
[Integration Test Report](Integration%20Test%20Report.md) for what was and was not verified.

## Security hardening (PR #18, awaiting independent review)

- **Firefox first-party isolation.** With `privacy.firstparty.isolate` on, Firefox rejects
  `cookies.getAll({})`, so before this fix the review failed outright. The companion now
  asks for every first party (`firstPartyDomain: null`) and falls back to the plain query on
  Chromium. Isolated cookies cannot follow you across sites, so they are protected.
  Removal passes Firefox's isolation key, including an empty one. Tested in real Firefox
  (161 on CI, 162 locally).
- **Website names.** A "keep" entry must be a hostname. The companion refuses:
  - IP addresses, numeric endings and labels that start or end with a hyphen
  - URLs with a user name or password, ports, paths, and non-http(s) schemes
  - shared registry suffixes such as `co.uk`, `com.au` and `github.io` (a short built-in
    list, not the full Public Suffix List)
- **Sign-in cookies.** These are always protected:
  - common framework session names (PHP, Java, ASP.NET, Express, Laravel, WordPress)
  - CSRF/XSRF and remember-me cookies
  - Google `*SID` cookies, and the `__Host-` and `__Secure-` prefixes
  - SameSite=Strict cookies
- **Allowlists preserved.** Ordinary cookies keep their four-part key, so existing per-cookie
  exceptions keep working. Isolated or partitioned copies get a longer key, so two copies
  never collide.
- **Browsers tested on CI** with synthetic `.test` cookies only:
  - Playwright Chromium
  - Google Chrome 158, loaded through DevTools `Extensions.loadUnpacked`, because Chrome
    ignores `--load-extension`
  - Microsoft Edge 158 and Brave 159
  - Firefox 161, with first-party isolation on
- **Native permission prompt.** Firefox's own site-access prompt was driven with the
  unmodified release manifest: decline, then accept, then "Forget" revokes access. The
  Chromium-family prompt is not automated; those fixtures pre-grant access in a temporary
  manifest copy.
- Automatic cookie deletion stays off.

## Added during integration review

- **HitmanPro signature check.** `/api/hitmanpro` now starts HitmanPro only when its
  Authenticode signature is valid and the signer is Sophos Ltd (or SurfRight B.V. for older
  builds). Before this, any file named `HitmanPro x64.exe` in `Tools\` was launched.
- **Defender scan outcome.** The cache scan reports `no_detections_reported` (exit 0 with
  agreeing output), `detections_reported` (exit 2 with a consistent threat list),
  `ambiguous` (contradictory error, no-threat or detection output), `incomplete` (no usable
  result) or `timed_out`. Only exit 0 is
  shown as "no detections", and even then only for known signatures at that moment.
- **Disposal protections and disclosure.** The preflight now refuses toolkit files,
  `desktop.ini`/`NTUSER.*`, anything under `.git`, files in OneDrive/Dropbox/Google Drive/
  iCloud/Box folders (other copies likely) and containers/backups (`.pst`, `.ost`, `.vhdx`,
  `.vmdk`, `.bak`). It prints the storage type with what each method can and cannot do:
  HDD = overwrite candidate (still disabled), SSD = overwrite not effective (use TRIM,
  BitLocker or whole-drive crypto-erase), unknown = no method. Erase stays disabled.
- **Isolation review.** For each Hyper-V VM: a preliminary pass/fail of minimum
  configuration checks with reasons (any connected adapter, including a Private switch;
  Guest Service Interface; automatic start; enhanced session; no checkpoint). It never
  says a VM is isolated, and listed checkpoints are not assumed to be clean.
  Checkpoints are listed with the manual restore path. The toolkit still never starts,
  changes, checkpoints or restores a VM.
- **Quarantine and cases.** Menu 6 adds a read-only `MpCmdRun -Restore -ListAll` listing of
  Defender's own quarantine (usually needs an elevated prompt). Menu 10 lists saved
  hash-only cases. After saving a case, the owner may type `LOOKUP` to open the VirusTotal
  page for that SHA-256. Only the hash is sent, never the file.
- **Browser companion 0.2.0.** Firefox 128+ support: `background.scripts` + gecko ID, passes
  `web-ext lint` with 0 errors. Site-level "Keep site" / "Sites to keep signed in" list keeps
  every cookie of a site and its subdomains. Protected session/auth cookies are always kept
  first. Unlisted schedule intervals are refused.

## Implemented in this branch

- Owner dashboard: Browser Privacy & Tools tab, plus Malwarebytes next to HitmanPro.
- Optional Chromium MV3 companion: explicit site permissions, manual cookie metadata
  review, limited tracker heuristics, conservative keep-by-default classification,
  exact identity allowlist and individually confirmed removal via browser API.
- Opt-in daily, weekly or 30-day periodic aggregate review while browser alarms run.
  No auto-removal, no daemon, no whole-PC scan, no off-device service.
- Owner-only POST route with fixed launch targets (no client-supplied path or command).
  For Windows camera, microphone, location, firewall and security settings, the toolkit asks
  Windows to open the page; nothing is silently changed. A successful response means only
  that Windows accepted the launch request, not that a settings window was verified on screen. Malwarebytes launches only from the known Program Files location
  when Authenticode is valid and the signer matches the expected organization; otherwise
  opens the vendor page. Installed path and signer assumptions require Windows testing.
- Optional empty Windows Sandbox configuration, with network, clipboard, camera,
  microphone, printer and vGPU disabled and Protected Client requested. No mapped
  host folders or logon commands. It does not install/enable Sandbox, import samples,
  or persist its state. Availability and isolation depend on Windows edition/policy.
- Official links for Defender file/folder scans, Malwarebytes, Process Monitor, TCPView,
  Wireshark, SDelete and NIST sanitization guidance. Downloads/installations remain
  user's decision. Guest routes, package allowlist and default behavior are unchanged.

## Active follow-up prototypes

- Guest Mode (Windows/macOS/Linux) now reports bounded counts of conventional current-user
  Chrome, Edge, Brave, Chromium and Firefox profile folders, cookie-store presence,
  cache and extension folders. No browser database or cache content is read. No paths
  are returned in the inventory. Restricted exports still omit evidence. No new HTTP
  route, external launch, persistence, automatic Guest scan or cleanup is introduced.
  Missing/inaccessible/nonstandard locations are not proof of browser absence.
- Windows Owner Security Review is available via the dashboard or
  `START HERE Security Review Windows.bat`. It requires an owned-PC confirmation.
  No Python dependency. It provides status/metadata review, single observed browser
  cache scan via signature-validated Microsoft Defender MpCmdRun with explicit
  DisableRemediation, and an optional limited Task Scheduler job. Defender real-time
  protection remains independent and can act; output/exit codes do not certify absence.
- Schedule review only or optionally request Defender QuickScan under Defender's existing
  remediation policy every 1, 7 or 30 days at noon, when the user is logged on. Explicit
  confirmation, fixed local installation path, visible per-user task, status and remove
  controls. No silent installation, elevation, credentials, automatic cache removal or
  whole-disk wipe. The scan may fail under local permissions, policies or power state;
  check last task result and local aggregate report. Reports are created only in the
  owner-requested schedule or case workflow, under LocalAppData/PC Security Toolkit Reviews.
  Keep or remove reports manually according to your retention needs.
- Persistent analysis: inspect historical Defender detection metadata, open Windows
  Security Protection history and review existing Hyper-V VMs and connected network
  adapters/guest file-copy/automatic start observations. Hyper-V Manager can be opened
  explicitly. Create an optional hash-only local case for a user-selected personal file
  (up to 100 MiB); SHA-256, size and UTC time survive restart. It is not a quarantine
  vault, does not move or execute samples, and does not create/start a VM. Never infer
  complete VM isolation from an inventory.
- Secure disposal preflight: owner-selected individual personal file, local path and
  reparse-point checks, fixed/NTFS storage, hard-link and alternate stream observations,
  attributes, exclusive read access and unambiguous HDD identity. Refuse uncertain
  or unsupported evidence. No file overwrite or deletion is enabled until Windows VM
  destructive-operation tests and owner review. Open official Microsoft SDelete docs
  if desired, not an unverified bundled binary. No claim of total irrecoverability.

## Browser companion: operation and privacy

For an owned test browser profile, open the full clone's Owner Mode and go to Browser
Privacy & Tools > Open companion folder. In Chrome 132+ open its extensions page,
enable its developer tools for unpacked extensions if permitted, and select Load
unpacked > Browser Privacy. Click the extension icon, Scan cookies, and review the
website permission prompt. In Firefox, open `about:debugging` > This Firefox > Load Temporary Add-on and select
`manifest.json`. Edge and Brave load it the same way as Chrome. Do not bypass a managed
browser's policies. This is not a browser-store release.

The browser cookie API supplies whole cookie objects in memory; the companion projects
only name/domain/path/store and flags, does not access the value field, and does not log,
persist, export or transmit cookie values. It reads only the accessible default cookie
store, across all Firefox first parties; partitioned and first-party-isolated cookies are listed but always protected. Incognito is disallowed. An exact cookie
identity exception is local to this browser profile. A separate, explicit site entry keeps
every cookie of that site and its subdomains (for staying signed in).
Unknown cookies, likely authentication/session cookies and HttpOnly cookies are kept.
Tracker patterns are deliberately limited, heuristic, and versioned with source; no
malware verdict is made on cookies and unknown does not mean safe. Cookie removal is
irreversible, may log out the user, and may race site activity. The extension checks the
browser-selected cookie identity immediately before removal and checks the result;
there is no atomic compare-and-delete API. Sites can recreate removed cookies.

The allowlist is stored in chrome.storage.local. Schedule defaults off, can be stopped
anytime and stores the latest count summary and timestamp only. Browser alarms may
be delayed while closed/asleep and a reset can delay the next scan. Revoke site access
and clear preferences stops alarms, clears settings and revokes host access; uninstall
the extension when no longer needed. A scan may be incomplete or unavailable if
permissions are denied. No data is shared with the Owner Mode dashboard.

Example: for Google, _ga and _ga_* may be analytics candidates. SID and other likely
auth cookies are protected. Keeping sessions is a best-effort feature, not a guarantee.
Do not treat a site/domain as entirely safe or malicious.

## Remaining work and Windows test gates (not implemented or not validated)

### Browser/PC threat detection
- Extend the existing one-cache Defender scan to explicitly approved download folders (signature and
  availability checks, user-selected browser profiles and bounded file scope); scan-only
  first, no forced cleanup, no dumping browser passwords, token values, browsing history
  or raw cache contents. Differentiate malware detections from tracker/privacy findings.
- Integrate existing extension inventory with verified, dated reputation indicators,
  explain risk evidence and false positives. Add tracker blocking via browser-native
  protections; do not remove all cookies for a site. (Chrome, Edge, Brave and Firefox are
  now tested with disposable profiles on CI; real user profiles and Windows desktop runs are not.)
- Verify the implemented visible limited Windows Task Scheduler job on owned disposable Windows VMs, task duplicate and conflict handling, current-user permissions, battery/sleep behavior and execution timeouts. Verify QuickScan follows Defender policy only when expressly selected.

### Secure file disposal
- Complete review and Windows VM tests of the active preflight before adding any destructive Owner-only operation. No blanket drive wipe, no log clearing, no recursion or
  unattended deletion. File picker, dry-run showing selected file/volume/size, ownership
  and device type, explicit irreversible confirmation. Reject Windows/system locations,
  paths outside selected scope, reparse points, hard links, inaccessible files and
  policies; refuse when storage type is unknown or unsupported.
- Prefer vetted platform/vendor methods, do not add an unverified bundled executable.
  Verify outcome only within the supported method and report failures without claiming
  unrecoverability. HDD file overwrite and SSD media-level sanitization differ; SSD wear
  leveling, cloud sync, other copies, backups and snapshots defeat a file-level promise.
  Arbitrary RAM, pagefile or OS log wiping is not a feature. Recommend encryption at
  rest, appropriate vendor-supported media sanitization and backup lifecycle planning.
- Test explicit cancellation, aliases/reparse points, permissions, open handles, partial
  writes, low space, interruptions, unsupported media and truthful status in disposable
  Windows VMs. Require owner approval before destructive operations are enabled.

### Persistent quarantine and analysis
- Keep quarantined items separate from executable analysis environments. Extend the active historical Defender detection review and hash-only case record with existing
  endpoint protection quarantine where possible. For a future vault, design durable
  access-controlled non-executable storage, validated metadata, hashes, evidence review,
  restore only after explicit false-positive verification, and retention controls. No
  auto execution, no untrusted sample upload, no auto-restoration.
- For persistent analysis use an explicitly configured dedicated VM, separate from the
  host and personal data, with snapshots and no host sharing, credentials or internet
  by default. Only a controlled lab network if approved. Tools may be installed
  manually from official vendor sources; review signatures and licenses. Use safe
  synthetic test artifacts rather than live malware during routine development.
- Windows Sandbox is nonpersistent. Test actual isolation, network denial, no host
  clipboard/mappings and shutdown on supported Windows before enabling production use.

## Test requirements

Pure rules, manifest, JS syntax, Sandbox XML and Guest route checks:
`python -m unittest discover -s Tests -p "test_browser_privacy.py" -v`.
Windows negative-route coverage in `Tests/test_owner_mode.py` does not launch tools.
In an owned disposable Windows VM with synthetic browser data, verify denied permissions,
false positives, authentication preservation, ambiguous same-name cookies, partitioned
cookies, cancellation, removal/recreation, allowlist persistence, alarms and revocation,
browser compatibility, settings launches, signed app launch/fallback, and Sandbox
isolation. Do not run destructive actions on CI hosts. Hosted GitHub Actions passed the Windows parser/policy, Windows/macOS/Linux HTTP/package, and actual isolated Chromium synthetic-cookie smoke tests. The Chromium-family fixtures pregrant permissions in a temporary manifest copy. Firefox's native prompt is tested with the release manifest. The Chromium native prompt and real user profiles still need manual validation. Windows PowerShell exists on CI, not the local Linux executor. Actual Defender scanning/task registration, Hyper-V/Sandbox isolation, and destructive disposal require disposable Windows VM testing.

## Primary references

- Chrome Cookies API: https://developer.chrome.com/docs/extensions/reference/api/cookies
- Chrome Alarms API: https://developer.chrome.com/docs/extensions/reference/api/alarms
- Windows settings: https://learn.microsoft.com/en-us/windows/apps/develop/launch/launch-settings-app
- Firewall control panel: https://learn.microsoft.com/en-us/windows/win32/shell/controlpanel-canonical-names
- Windows Sandbox: https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file
- NIST SP 800-88 Rev. 2: https://csrc.nist.gov/pubs/sp/800/88/r2/final
- Microsoft SDelete: https://learn.microsoft.com/en-us/sysinternals/downloads/sdelete

- Defender CLI: https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus
- Scheduled tasks: https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtasktrigger
- Hyper-V integration services: https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/manage/Manage-Hyper-V-integration-services
