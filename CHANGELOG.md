# Changelog

Scan-only safety preview (based on v3.1 source); not a published v3.2 release.

This record summarizes verified repository development milestones, not necessarily published software releases. Dates follow GitHub commit records. Future entries should distinguish released versions from unreleased work and describe features, fixes, security and known limitations as applicable.

## 2026-12-15 (unreleased prototype)
- Owner Mode Browser Privacy & Tools tab: optional local browser companion, Windows privacy/security settings links, Malwarebytes launcher with vendor fallback, empty isolated Sandbox profile, and official security-tool and secure-disposal guidance.
- Guest Mode browser presence inventory on Windows/macOS/Linux; no cookie database content or new Guest permissions. Missing registry observations remain unknown.
- Windows Owner Security Review: selected Defender cache scan, visible opt-in limited Task Scheduler review/optional Defender QuickScan, Defender history, Hyper-V audit, persistent local hash-only cases and secure file disposal preflight (erase disabled).
- Companion: limited tracker matching, exact-cookie allowlist, explicit selective deletion, optional periodic review. No automatic deletion or whole-PC antivirus. See [scope, limitations and next steps](Docs/Browser%20Privacy%20and%20Security%20Expansion.md). Windows and installed-browser validation pending.

## 2026-12-04 (unreleased)

- Added Owner Mode for Windows: `START HERE Owner Mode Windows.bat` starts the full v3.1 toolkit (`-Mode Owner`) after the user confirms the PC is theirs. Guest Mode remains the default and the curated preview stays Guest-only.
- Owner Mode: admin changes run only through Verified Run (SHA-256 fingerprint, full script shown, type RUN); same token/Host/Origin/JSON checks as Guest Mode, with an 8 MB request limit.
- Owner Mode features: AI advisor (offline, local or cloud API with DPAPI-encrypted keys and redaction), user script modules and presets, "Was I hacked?" read-only check, Apple/Android/Chromebook checklists, iPhone/Android spyware checks (Amnesty MVT/AndroidQF in WSL), parent PIN upgraded to PBKDF2-SHA256 600k with lockout, cache cleanup keeps `.cache` and Playwright.
- Fixed Windows-only test flakiness: the Mac/Linux server now drains small request bodies before refusing, so Windows no longer resets the connection before the client reads the refusal.
- Added `Tests/test_owner_mode.py` (Windows): Guest stays default, Owner Mode keeps the request checks, and refuses to start without the full dashboard.

## 2026-11-28

- Hardened CI workflow permissions and pinned actions; improved log path handling and guest-boundary tests (PRs #5 and #6).

## 2026-11-20 to 2026-11-21

- Integrated read-only scan preview, safer evidence handling and packaging; added Windows test checklist and authentic preview captures (PRs #2 and #4).

## 2026-11-17 to 2026-11-19

- Documented v3.1 source and clarified recovery, USB safety and project limitations.

[Full commit history](https://github.com/test3457890/PC-Security-Toolkit/commits/main) | [Published releases](https://github.com/test3457890/PC-Security-Toolkit/releases)
