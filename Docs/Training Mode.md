# Training Mode (Read-Only Defensive Lab)

Training Mode provides a safe, offline sandbox for practicing alert interpretation, false-positive analysis, and plain-language escalation using **100% fabricated local scan reports**.

It never scans the host or network, never connects to the internet, never touches Windows services or files outside the export path you specify, and never enables recovery actions.

## Components

- `Engine/training_mode.py` — Standalone Python CLI and library with 4 fabricated scenarios, learner response self-checks, and watermarked `.md` / `.json` report export.
- `Engine/Training Library.ps1` — PowerShell 5.1 compatible pure helper library mirroring the same fabricated scenarios, self-checks, and text report formatting (zero network or destructive cmdlets).
- `Tests/test_training_mode.py` — Python unit tests and static ASCII/policy checks for the PowerShell files.
- `Tests/Training Mode Tests.ps1` — PowerShell fake-data test suite wired into `.github/workflows/guest-checks.yml` (`powershell-policy`).

Training Mode is intentionally kept separate from `Engine/Mac and Linux Server.py` so the Guest preview route allowlist and zero-write startup guarantees remain unchanged.

## Core Concepts Taught

1. **Observed Facts vs. Hypotheses**
   Every report separates directly observed evidence (for example, matching WPA2/WPA3 security mode or a user-started VPN adapter) from possible explanations (*hypotheses*), which must never be stated as confirmed facts.
2. **Common False Positives**
   - **Mesh Wi-Fi and extenders:** Share one SSID across multiple BSSIDs; roaming to a satellite node can look like a new access point if viewed in isolation.
   - **Random (private) phone MAC addresses:** Modern phones rotate addresses on Wi-Fi, so an unfamiliar MAC alone does not confirm an intruder.
   - **User-started VPN DNS changes:** VPN clients routinely redirect DNS resolvers to tunnel addresses.
   - **Windows Update root certificates:** Legitimate OS updates occasionally update trusted root stores; a certificate update alone is not evidence of interception.
   - **Known local file readers:** Windows Search indexer, Microsoft Defender, OneDrive, and backup tools can read files normally; decoy alerts exclude known readers before escalating review.
   - **IP / country lookups:** *A network owner or country lookup never identifies a specific person.*
3. **Network-Label Boundaries**
   On `School/Work` and `Public` networks, LAN device scanning and network bait remain disabled. Only on a network explicitly labeled `Home` are those optional features available.
4. **Click-Confirmed Defensive Escalation**
   When two related weak signals combine into a `High` alert (such as on `Public` Wi-Fi) or a non-real local decoy file is touched on a `Home` PC, Training Mode reinforces offering reversible, user-confirmed actions (such as a cancelable 30-second Airplane Mode countdown, Forget Network, and saving a local evidence report) — never silent actions or "hack back".

## Usage (Python CLI)

List available fabricated scenarios:

```bash
python3 Engine/training_mode.py --list
```

View a scenario as plain-language Markdown:

```bash
python3 Engine/training_mode.py --case mesh-wifi-false-positive
```

Export a watermarked report (`.md` or `.json`) with optional learner notes:

```bash
python3 Engine/training_mode.py --case public-wifi-dual-warning --notes "Asked venue staff about captive portal maintenance." --export /tmp/public-wifi-lab.md
```

Safety guards:
- Every exported report carries the watermark `TRAINING LAB EXERCISE -- FABRICATED SCAN DATA (NO HOST SCAN PERFORMED)` and explicit `false` flags for `host_scan_performed`, `network_calls_made`, and `recovery_enabled`.
- Exports refuse to overwrite existing files (`FileExistsError`).
- Exports refuse to write anywhere inside `Engine/` (`ValueError`).

## Included Scenarios

| Scenario ID | Network Label | Severity Shown | Expected Classification | Expected Action |
|---|---|---|---|---|
| `mesh-wifi-false-positive` | `Home` | `Info` | `likely_benign` | `mark_this_was_me` |
| `vpn-dns-context` | `School/Work` | `Info` | `likely_benign` | `document_and_monitor` |
| `public-wifi-dual-warning` | `Public` | `High` | `needs_caution` | `confirm_defend_option` |
| `home-file-bait-alert` | `Home` | `High` | `escalate_review` | `save_evidence_and_review` |

## Limitations

- All scenario data is synthetic and uses RFC 5737 documentation IP addresses (`198.51.100.53`, `203.0.113.42`).
- This lab does not replace live Windows testing, professional incident response, or legal/regulatory guidance.
- PowerShell 5.1 tests (`Tests/Training Mode Tests.ps1`) run on GitHub Actions `windows-latest` runners; they have not yet been executed on a physical Windows PC.
