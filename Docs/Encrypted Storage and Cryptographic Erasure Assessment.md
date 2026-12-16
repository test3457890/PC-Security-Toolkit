# Encrypted Storage and Cryptographic Erasure: Security Architecture Assessment

Status: **design only, for independent review.** Revision 1, 2026-12-16, branch `design/encrypted-storage-assessment`.

This document contains no code and enables nothing. No destructive or irreversible function (deletion, shredding, cryptographic erasure of real data) may be implemented or switched on until an independent reviewer has accepted this design. Real-file shredding stays disabled.

## 1. Scope and current state

The toolkit writes sensitive output: phone and watch scan reports (PR #19), Owner security reviews, disposal-lab results (PR #18) and, in future, preserved evidence. The question here is how that output should be encrypted at rest and how, if ever, it may be made unrecoverable.

What already exists or is proposed elsewhere:

| Where | What it does today | Gap this design closes |
|---|---|---|
| PR #19 phone scanner (`storage.py`) | Writes only to verified encrypted storage: a BitLocker-protected volume, otherwise each file is encrypted to the user's Windows account with DPAPI (`.protected` files), otherwise FileVault on a Mac. Refuses anything else. ACL read back and verified. | DPAPI with the user's default key is not a per-scan key, cannot be destroyed per case, and gives no algorithm choice. No modes. |
| PR #18 disposal lab | Synthetic files only. Production erasure is disabled. | No design for when (if ever) erasure could be offered. |
| Owner security review reports | Written in plain text to the Reports folder. | Not encrypted. |

The PR #19 approach (BitLocker or DPAPI) is a sound interim measure and stays. This design is the next layer: per-case keys, AES-256-GCM, explicit modes and an honest erasure story. Section 12 explains how they fit together.

## 2. Requirements (from the owner's instructions) and where each is answered

| # | Requirement | Section |
|---|---|---|
| 1 | AES-256-GCM through established libraries or OS APIs; no custom algorithms | 3 |
| 2 | Independent random key per scan or case | 4 |
| 3 | Encrypt before writing to persistent storage | 5 |
| 4 | TPM, Windows crypto APIs, DPAPI, verified encrypted volumes: limits of each | 6 |
| 5 | Private Scan, Secure Vault, Forensic Evidence modes | 7 |
| 6 | Cryptographic erasure against NIST SP 800-88 Rev. 2 | 8 |
| 7 | Never claim erasure succeeded if key copies may exist | 8.3 |
| 8 | Minimise plaintext in memory, temp files, logs, paging files, crash dumps | 9 |
| 9 | No automatic cloud sync or AI access | 10 |
| 10 | Cryptographic agility | 11 |
| 11 | No automatic deletion of backups, exports, evidence or user files | 7, 8.4 |
| 12 | Real-file shredding disabled pending review | 8.4 |
| 13 | Synthetic-only tests incl. interruption, wrong keys, tampering, recovery, unauthorised access | 13 |
| 14 | What is protected and what cannot be guaranteed | 14 |

## 3. Algorithm and implementation

**Algorithm: AES-256 in GCM mode** (authenticated encryption, 96-bit nonce, 128-bit tag). Nothing is invented; only platform or well-established library implementations are used.

| Platform | Implementation | Notes |
|---|---|---|
| Windows (primary) | **CNG** (`bcrypt.dll`): `BCryptOpenAlgorithmProvider(BCRYPT_AES_ALGORITHM)`, `BCRYPT_CHAINING_MODE = BCRYPT_CHAIN_MODE_GCM`, `BCryptEncrypt`/`BCryptDecrypt` with `BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO`. Random numbers from `BCryptGenRandom` (system-preferred RNG). | Part of Windows; nothing to install or redistribute. Reachable from Python through `ctypes` and from Windows PowerShell 5.1 through P/Invoke. CNG's AES is FIPS 140 validated on supported Windows versions (to be confirmed for the exact versions in scope). |
| Windows, PowerShell 7 | .NET `System.Security.Cryptography.AesGcm` (which calls CNG). | **Not available in Windows PowerShell 5.1** (.NET Framework 4.8 has no `AesGcm`). The toolkit's server runs on 5.1, so CNG via P/Invoke is the common path. |
| macOS | Apple CryptoKit `AES.GCM` (Swift) or the Python `cryptography` package if the user installed it. | CommonCrypto's GCM interface is not public API. Python has no built-in path on macOS. Lower priority. |
| Python, any OS | Optional: the `cryptography` package (OpenSSL), if the user installed it. | Not bundled and never installed automatically (owner rule). Licence: Apache 2.0 / BSD; redistribution would need its own review. |

Python's standard library has **no AES**, so the scanner cannot use AES-GCM on its own. On Windows it would call CNG through `ctypes`; elsewhere it would need FileVault (as now) or a user-installed library.

**Hard rules:**

- Never reuse a (key, nonce) pair. Nonces are 96-bit values from the system RNG, one per encrypted record; with a fresh key per case and at most a few thousand records per key, the collision probability is negligible (well under the 2^-32 bound NIST SP 800-38D sets for random nonces).
- The whole header (section 11) is authenticated as additional data, so the algorithm and key identifiers cannot be swapped.
- Decryption that fails authentication releases **no plaintext**: the output is discarded and the file reported as damaged or tampered.
- No compression before encryption of mixed attacker-controlled and secret data (length side channels).

## 4. Keys

- **Per case, never shared.** Each scan (Private Scan) or case (Secure Vault, Forensic Evidence) gets its own 256-bit data-encryption key (DEK) from `BCryptGenRandom` (or `os.urandom`, which uses the same source on Windows).
- **Key hierarchy.** The DEK encrypts the data. The DEK itself is stored only wrapped by a key-protection mechanism (section 6). This is what makes per-case erasure possible: destroy every wrapped copy of one DEK, and only that case becomes unreadable.
- **No passwords captured.** The design never asks for, stores or logs a device passcode or a backup password (existing owner rule). If a future Secure Vault offers a user passphrase protector, the passphrase would go through a memory-hard KDF from an established library, would never be logged, and would be a separate review item.
- **No key in logs, reports, file names, crash reports or the clipboard.** Only a non-secret key identifier (random 128-bit value) appears in headers.
- **Key lifetime** is tied to the mode (section 7).

## 5. Encrypt before writing

- Report content is built in memory and encrypted before the first byte reaches disk. No plaintext temporary file is ever created (the PR #19 staging step would stage ciphertext).
- Files are written under temporary names, flushed, then renamed (as PR #19 does now), so an interruption leaves either nothing or a complete authenticated file.
- Each file is one authenticated record (or a sequence of records with a per-record nonce and an authenticated record counter, so records cannot be reordered, dropped from the end or duplicated without detection). The last record carries an "end of file" flag inside the authenticated data, so truncation is detected.

## 6. Key-protection mechanisms and their limits

| Mechanism | Protects against | Does not protect against | Fit |
|---|---|---|---|
| **DPAPI, current user** (`CryptProtectData`) | Other user accounts; someone who copies the files or the disk without the user's Windows credentials; offline attacks on a stolen disk (if the account password is strong). | Malware or a person running as the same user (they can call `CryptUnprotectData`); anyone who knows the user's password; a domain administrator with the DPAPI domain backup key (domain-joined PCs); password resets that lose access (local accounts: data becomes unreadable). Keys can be recovered from a running session's memory. | Good default wrapper for a DEK (Secure Vault). It is what PR #19 uses directly today. |
| **DPAPI-NG** (`NCryptProtectSecret`) | Like DPAPI, with protection descriptors (e.g. "LOCAL=user", Windows Hello, a certificate). | Same-user malware for most descriptors; descriptor availability varies by Windows edition and join state. | Possible upgrade path; needs testing on Home editions. |
| **TPM-backed key** (CNG `Microsoft Platform Crypto Provider`, a non-exportable RSA or ECC key that wraps the DEK) | Copying the wrapped DEK to another machine (it only unwraps on this TPM); offline disk attacks; key extraction from disk. | Same-user malware on the same machine (it can ask the TPM to unwrap); a TPM reset or motherboard change (the data is lost unless another protector exists); physical TPM attacks (discrete TPMs, bus sniffing). TPM availability and firmware quality vary; some PCs have no usable TPM 2.0. | Optional second protector in Secure Vault ("only on this PC"). Must always be paired with a recovery protector or the user must accept loss. |
| **Windows Hello / PIN gated keys** | Unattended use: a key operation needs user presence. | Malware that waits for the user to authenticate; availability depends on setup. | Research item; not in the first design. |
| **Verified encrypted volume** (BitLocker; FileVault) | A powered-off, stolen or discarded disk. | Anything while the volume is unlocked (every program running as any user sees plaintext); files copied off the volume; cloud sync; backups. Volume encryption is not per-file and cannot erase one case. BitLocker status "on" can include suspended protection with a clear key; only "protection on" counts (PR #19 accepts only that value). | Baseline requirement for all modes where available; never sufficient alone for per-case erasure. |
| **BitLocker To Go** (removable drive) | A lost USB drive (when locked). | Same as above when unlocked; FAT/exFAT drives on old systems. | Recommended for Forensic Evidence exports. |

Common limit: **no mechanism protects data from software running as the same user while the user is signed in.** This is stated in every mode's on-screen description and in section 14.

## 7. The three modes

| | Private Scan | Secure Vault | Forensic Evidence Mode |
|---|---|---|---|
| Purpose | Look at a result once, keep nothing readable. | Keep reports to read later, on this PC. | Preserve material for police, a lawyer or a support organisation without loss. |
| DEK | Generated in memory for this scan only. **Never written to disk** in any form. | Per case; stored only wrapped (DPAPI user; optional TPM; optional recovery protector). | Per case; wrapped like Secure Vault **plus** a mandatory recovery protector the user controls (printed or exported recovery key), so the evidence survives a lost account or a dead PC. |
| What is written | Either nothing, or ciphertext that becomes unreadable when the process ends. | Encrypted report files and a case manifest. | Encrypted evidence, plus a manifest with SHA-256 hashes of every item (originals and outputs), times, tool version and the method used; the manifest is authenticated and append-only. |
| Authorisation | Normal consent for the scan. | **Explicit**: the user chooses to keep the report, sees where and how it is protected, and types a confirmation. | **Explicit** and separate: the user confirms they want evidence preservation, sees that nothing will ever be deleted automatically, and records the recovery key. |
| Reading later | Not possible after exit. | Only by the same Windows account (and TPM, if chosen) or the recovery protector. | Same, or by the recovery key on another machine. Export bundles keep the original encryption and hashes. |
| Deletion | Nothing to delete beyond process memory. | **Only when the user asks**, per case. Delete means: destroy wrapped DEK copies the toolkit controls, then delete ciphertext; reported honestly (section 8.3). | **Never automatic. Never offered by default.** Removing a case requires a separate, deliberate action outside the evidence workflow, with warnings. |
| Original sources (backups, bug reports, user files) | Never modified or deleted. | Never modified or deleted. | Never modified or deleted; only hashed and, if the user chooses, copied into the encrypted case. |

Private Scan caveat: even a key that is never written can reach disk through the paging file, hibernation file or a crash dump (section 9). "Unreadable after exit" is therefore a strong expectation on a correctly configured PC, not a guarantee, and the mode's text says so.

## 8. Cryptographic erasure and NIST SP 800-88 Rev. 2

### 8.1 What the standard covers

NIST SP 800-88 (Guidelines for Media Sanitization) Revision 2 was published in September 2025 and replaces Revision 1 (2014). It is about sanitising **media** (whole drives, devices), with Clear, Purge and Destroy outcomes, and it relies on device-level techniques and on IEEE 2883 for technique detail. Cryptographic Erase (CE) appears there as a technique in which the media encryption key is sanitised so that the encrypted data on the media cannot be recovered, with conditions on how the key was generated, where every copy of it was stored, and how its destruction is verified.

> **Verification note for the reviewer:** the build environment cannot reach nist.gov, so the statements above about Revision 2 come from the author's knowledge and have **not been checked against the published text in this revision**. Before any erasure feature is designed in detail, the exact Rev. 2 wording on Cryptographic Erase (applicability, key-management conditions, verification, and the Clear/Purge mapping) must be read from the official publication and quoted here.

### 8.2 How file-level crypto-erasure in this toolkit compares

The toolkit would erase **data sets** (one case's files) on a general-purpose file system, not whole media through a drive's own sanitise command. That is outside SP 800-88's core media model. Its principles still apply:

| SP 800-88 principle (CE) | Toolkit design | Gap |
|---|---|---|
| Data was encrypted from the start with a strong key | Yes: AES-256-GCM, per-case DEK, encrypt-before-write | None if the rules in sections 3–5 hold |
| Every copy of the key is known and destroyed | Toolkit-held wrapped copies can be enumerated and overwritten/deleted | **Not provable** on SSDs and flash (wear levelling, retained blocks), file-system journals, shadow copies, backups, cloud sync, or memory images. DPAPI/TPM master keys outlive one case by design. |
| Destruction is verified | The toolkit can verify the wrapped key file is gone and that decryption now fails | Cannot verify the absence of copies it does not control |
| Outcome is classified (Clear/Purge) | — | File-level CE in this toolkit **must not be presented as an SP 800-88 Clear or Purge of the media**. |

### 8.3 Honest reporting rule (requirement 7)

After a user-requested case deletion the toolkit may say only what it can verify, for example:

- "The case key copies kept by the toolkit were destroyed and the case files were deleted. The toolkit can no longer decrypt them."
- Always followed by: "Copies of the encrypted files or of the wrapped key may still exist in places the toolkit cannot reach: SSD or flash memory blocks, Windows shadow copies or File History, backups, cloud folders, or memory dumps. While the Windows account (or TPM) that protected the key still exists, the toolkit cannot prove that no recoverable key copy exists. This is not media sanitisation."

It must never say "securely erased", "permanently destroyed", "unrecoverable" or "NIST compliant" for file-level deletion. A wording test (like the scanner's forbidden-phrase test) will enforce this.

Private Scan may say "The key for this scan was kept in memory only and has been discarded", with the paging/crash-dump caveat.

### 8.4 What stays disabled

- Real-file shredding / overwriting: **disabled** (unchanged from PR #18). Overwriting does not reliably remove data from SSDs and flash; encryption plus key destruction is the only approach worth designing, and it is not enabled either.
- Any deletion of original device backups, diagnostic exports, evidence or arbitrary user files: **not provided**, now or in this design. The toolkit only ever deletes files it created itself, inside its own case folders, on explicit request (Secure Vault), after independent review.
- Media-level sanitisation (drive sanitise/crypto-erase commands, BitLocker key destruction): **out of scope**; the toolkit points to the manufacturer's tools and Windows' own reset options instead.

## 9. Minimising plaintext exposure

| Where plaintext can leak | Mitigation in this design | Residual risk |
|---|---|---|
| Process memory | Hold keys and sensitive buffers in mutable byte buffers (`bytearray` / pinned arrays), wipe them after use, keep plaintext lifetimes short; on Windows optionally `VirtualLock` small key buffers. | Python strings and immutable bytes cannot be wiped; the interpreter may copy data. Same-user processes can read memory. Treated as best effort and stated as such. |
| Temporary files | None: encrypt in memory, stage ciphertext only. | None by design; tests check no plaintext temp files appear. |
| Logs | Structured, allowlisted logs only (PR #19 `runlog.py`): no free text, no exception messages, no keys. | Logic errors; covered by tests with planted values. |
| Paging file | Small locked key buffers; recommend (never change) "clear page file at shutdown" policy in guidance. | Windows may page other memory. The toolkit does not change system settings automatically (owner rule). |
| Hibernation file | Guidance only: hibernation on an unencrypted volume holds RAM contents; BitLocker covers it. | As above. |
| Crash dumps / Windows Error Reporting | Catch errors in-process and write only structured logs; document that a hard crash can produce a dump containing memory; recommend BitLocker. A per-process WER exclusion changes a system setting, so it is **not** applied automatically. | A crash dump can contain keys or plaintext. |
| Screen / console | Show reports only on request; on Windows, consider `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` for a dedicated viewer window. | Screen capture tools, Windows Recall snapshots (section 10), shoulder surfing. |
| Clipboard | Never copy keys or report text to the clipboard automatically. | User actions. |

## 10. No automatic cloud sync or AI access

- **Cloud folders refused** for every mode's output (already enforced in PR #19: OneDrive environment roots, OneDrive/Dropbox/Google Drive/iCloud Drive names). Extend to detect Windows Cloud Files placeholders/attributes (`FILE_ATTRIBUTE_RECALL_ON_OPEN`, `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`) on the output path.
- **Indexing:** set `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` on case folders so Windows Search does not index them (ciphertext is unhelpful to an indexer anyway, but manifests and names should not be indexed). This changes an attribute on the toolkit's own folder only, not a system setting.
- **AI features:** no toolkit feature sends case data to any AI service, local or remote. Windows Recall (where present) can capture what is shown on screen; the viewer should use capture exclusion where supported, and the guidance tells users how to pause Recall. The toolkit does not change Recall settings automatically.
- **Backups:** File History, OneDrive "Back up folders" and third-party backup tools may copy case folders. Ciphertext copies remain protected by the DEK; guidance explains that such copies also defeat later erasure (section 8.3).
- **No network code** in the storage component; a test blocks sockets (as the phone scanner tests do).

## 11. Cryptographic agility

Every encrypted file starts with a small authenticated header:

| Field | Purpose |
|---|---|
| Magic and format version | Recognise toolkit files; reject unknown versions instead of guessing |
| Algorithm identifier | e.g. `AES-256-GCM`; future identifiers are added, never reinterpreted |
| Key identifier | Random, non-secret; links to the wrapped DEK in the case manifest |
| Key-protector identifiers | e.g. `DPAPI-USER-v1`, `TPM-PCP-RSA2048-v1`, `RECOVERY-KEY-v1` |
| Nonce, record counter, end flag | Per record |

- The header is the GCM additional data, so downgrading or swapping identifiers breaks authentication.
- Readers accept only algorithm and protector identifiers on an **approved list** compiled into the release. Retiring an algorithm means removing it from the write list first, then (after migration) from the read list.
- **Re-wrapping** a DEK under a new protector does not touch the data. **Re-encrypting** data under a new algorithm writes a new file and then, only on explicit request, removes the old one (with the section 8.3 caveats).
- Post-quantum note: AES-256 is considered adequate against known quantum attacks; RSA/ECC key wrapping (TPM) is the part that would need replacing, which the protector identifiers allow.

## 12. How this relates to PR #19

PR #19 (independent review fixes, commit f492fb9) already refuses unencrypted output and uses **BitLocker-on** or **DPAPI per-file** encryption. Under this design:

- BitLocker-on stays a **baseline** check (section 6), not the whole answer.
- PR #19's direct DPAPI encryption of report bytes would be replaced by: per-scan DEK + AES-256-GCM via CNG for the data, DPAPI wrapping the DEK (Secure Vault) or no stored key at all (Private Scan).
- File staging, path checks (network, links, reparse points, cloud folders), ACL read-back and structured logging carry over unchanged.
- The `.protected` files PR #19 writes would need a one-time reader for compatibility; they are DPAPI blobs (Windows' own format), not a toolkit format.

Nothing in PR #19 depends on this document, and this document changes nothing in PR #19.

## 13. Test plan (synthetic data only)

No real reports, devices or user files. All tests use generated content with planted marker strings.

| Area | Tests |
|---|---|
| Algorithm conformance | NIST CAVP AES-GCM known-answer vectors against the CNG wrapper; decrypt(encrypt(x)) = x for sizes 0 B to 64 MiB. |
| Nonce and key uniqueness | 1,000,000 generated nonces per key have no duplicates; every scan gets a distinct DEK; keys never repeat across runs. |
| Interrupted encryption | Kill or raise at every write step (before, during, after staging; during rename): afterwards there is either no file or a complete, authenticating file, and no plaintext anywhere on disk (scan the folder and temp folders for marker strings). |
| Incorrect keys | Wrong DEK, wrong wrapped DEK, wrong user, missing TPM, wrong recovery key: decryption fails closed with no partial plaintext. |
| Tampering | Flip each byte of header, nonce, ciphertext and tag; truncate; append; reorder, duplicate and drop records; swap headers between files; swap algorithm IDs: every case is rejected. |
| Recovery attempts | After a user-requested case deletion in a test VM: the toolkit cannot decrypt; scanning the folder, Recycle Bin and temp folders finds no marker plaintext; the report wording follows section 8.3 exactly (forbidden-phrase test). Raw-disk carving on a disposable VM disk to show what remains (expected: ciphertext and possibly wrapped keys, never plaintext). |
| Unauthorised access | A second Windows account cannot read Secure Vault files (DPAPI), cannot open the folder (ACL), and gets "access denied" rather than partial data; a copy of the case moved to another PC fails without the recovery key. |
| Plaintext exposure | No marker strings in logs, temp folders, console transcripts (except where the user asked to view), or crash-report folders after a forced exception. |
| Cloud and indexing | Output under synthetic OneDrive/Dropbox/Cloud Files paths refused; case folders carry the not-content-indexed attribute. |
| Agility | Unknown format version, unknown algorithm, unapproved protector: refused. Re-wrap keeps data readable; old protector removed afterwards cannot decrypt. |
| Modes | Private Scan leaves no key file; Secure Vault requires the typed confirmation; Forensic mode never offers deletion and refuses to start without a recovery protector. |

Windows tests run on GitHub-hosted Windows runners and disposable VMs only, never on the owner's PC.

## 14. What this protects against, and what it cannot guarantee

**Designed to protect against:**

- A lost, stolen or discarded disk or USB drive (with BitLocker and/or the per-case key protection).
- Another user account on the same PC.
- Someone copying the case folder to another machine without the recovery key.
- Silent modification of stored reports or evidence (authenticated encryption, hash manifest).
- Accidental upload through cloud-synced folders (refused paths), and indexing of case folders.
- Reading a Private Scan result after the scan has ended (on a correctly configured PC).

**Cannot be guaranteed:**

- Protection from malware, remote-access tools or a person using the same Windows account while it is signed in.
- That no copy of a key or of plaintext exists in the paging file, hibernation file, crash dumps, memory, SSD/flash remnants, shadow copies, backups or cloud copies made outside the toolkit.
- That deleted case files are unrecoverable from the media; file-level cryptographic erasure is not SP 800-88 media sanitisation.
- Recovery of data after the protecting account, TPM or recovery key is lost (by design, there is no backdoor).
- Correctness of the platform crypto implementation itself (the toolkit relies on CNG / the OS).
- Safety of the device the data came from; this design concerns only the toolkit's own output.

## 15. Open questions for the independent reviewer

1. Confirm the NIST SP 800-88 Rev. 2 text on Cryptographic Erase and whether any file-level use may cite it at all (section 8.1 note).
2. Is DPAPI-user wrapping acceptable as the default Secure Vault protector given the same-user and domain-backup-key limits, or should TPM be required where available?
3. Forensic Evidence Mode recovery key: printed sheet only, or also an export to a separate removable drive? How should loss of the recovery key be handled?
4. Should Private Scan write anything at all (ephemeral ciphertext), or show results on screen only?
5. Is a CNG `ctypes` wrapper in the Python scanner acceptable, or should encryption live in one PowerShell/.NET component shared by all toolkit features?
6. Acceptable wording for deletion results (section 8.3).
7. Whether capture exclusion and Recall guidance are sufficient for requirement 9, or whether the viewer should refuse to open while Recall is active.

## 16. Decision record

| Item | State |
|---|---|
| Implementation | Not started. Requires independent review of this document. |
| Real-file shredding | Disabled. |
| Automatic deletion of any source, evidence or user file | Not provided, not planned. |
| Cryptographic erasure of real data | Not enabled. May be designed in detail only after review, and only for files the toolkit itself created. |
