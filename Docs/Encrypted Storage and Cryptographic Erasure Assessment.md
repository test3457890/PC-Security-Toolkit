# Encrypted storage and case retention assessment

**Revision 2 · Design only · PR #20**

Implementation requires separate approval. File shredding stays disabled. The design preserves original backups, diagnostic exports and evidence. PR #19 provides interim mobile-report storage. This assessment adds application-level protection for future releases.

## Operating modes

| Mode | Default behavior | Access and retention |
|---|---|---|
| **Private Scan** | Display the result after scan consent. Create no report files, persistent scan logs, case keys, temp files or background exports. | Keep results in process memory for the viewing session. Saving requires a separate, explicit choice of persistent mode. |
| **Secure Vault** | Persist an encrypted case only after the user chooses to save and confirms the destination and unlock policy. | Require an independent vault credential. Show the enabled recovery routes and lock on exit, inactivity or user request. Keep the original source untouched. |
| **Forensic Evidence** | Confirm preservation separately. Ingest selected evidence read-only and encrypt any copy before writing. Preserve original bytes and record hashes, acquisition and later verification events. | Confirm a user-controlled recovery route before committing the first evidence set. Use a separately held verification checkpoint. Case deletion is outside the evidence workflow. |

Any export is a separate user action. Forensic exports carry encrypted records, authenticated manifests and the checkpoints needed to validate their history against a separately trusted reference. Plaintext exports, if separately approved, require explicit confirmation and a disclosure that copies lose vault protection. No mode sends case data to a service.

## Keys, records and completion

Generate an independent 256-bit data-encryption key (DEK) with an OS CSPRNG for each persisted case. Private Scan's display-only path needs no case key. Generate opaque, random case, key and object identifiers with at least 128 bits. Keep names, evidence hashes, provenance and descriptive metadata inside encrypted records. Outer headers reveal only the information needed to parse and unlock the case. Length, update timing and file count can still be visible.

Use **AES-256-GCM** through a maintained platform provider, with 96-bit nonces and 128-bit tags. On Windows, evaluate the CNG AES and RNG APIs on supported versions. Select and verify the provider for each supported platform before implementation. An encrypted destination volume is defense in depth and cannot stand in for the vault format. Any claim about a validated cryptographic module requires confirmation for the exact provider, version and configuration. [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)

Derive a distinct AES key for each immutable object or manifest with HKDF-SHA-256 using the case DEK and an unambiguous domain label, case ID, key generation, object ID and object type. Use a monotonically increasing 96-bit record counter as the nonce within that object key. Fix a documented record-size and per-key block budget before release. Give a failed, retried, edited, migrated or resumed write a new object ID and key. Writers must reserve IDs exclusively and refuse duplicates. Migration to a new cipher suite generates a new independent case DEK for that generation.

Authenticate the canonical, length-delimited header as GCM additional data. Include format version, suite, mode, case ID, key ID and generation, file or manifest ID, record type, record ordinal, plaintext length and terminal flag. Authenticate the terminal record even for empty files. The reader takes the expected case ID, object ID, type and sequence from the validated manifest or trusted case selection. Treat headers supplied by files as claims and compare them with that expected context. Reject missing or duplicate records, unknown types, trailing bytes and any mismatch. Buffer or stage only authenticated content and release application plaintext only after the full object and its committed membership validate.

The authenticated completion manifest identifies the case, mode, generation, batch ID, completion state and exact ordered membership of the batch. It binds each logical role and file ID to its record count, size and SHA-256 digest of the encoded encrypted object. Stage encrypted objects in a newly created private case directory, flush them and verify their membership before atomically publishing the encrypted manifest last. The reader verifies the entire set before displaying a complete case. A missing object, incomplete batch, orphaned staging file or invalid manifest is shown as unfinished or damaged. Serialize manifest publication or compare the expected predecessor and reject competing writers. Use filesystem-specific durability guarantees and verify the outcome after an interrupted or power-loss restart.

## Evidence provenance and rollback

A valid GCM tag proves integrity under the case key. A reader with the case key could still create a different valid manifest or replace the entire case with an older authentic copy. Use an append-only sequence of authenticated history events that bind case ID, event ID and sequence, previous event digest, affected object IDs and hashes, acquisition method and tool version. Record actor and timestamp as reported values. Record a correction as a new event retaining the original claim. Distinguish an intentionally recorded incomplete acquisition from an interrupted write.

For Forensic Evidence mode, require checkpoints signed by a separate custody key or confirmed by a separately retained trusted receipt. A checkpoint covers the case ID, generation, sequence, latest event digest and manifest digest. Keep the trusted verification key or receipt and the latest expected checkpoint outside the mutable case store, under custody independent of the account that can edit the case. An offline verifier accepts the case selected by that reference, verifies the chain to the checkpoint and reports later uncheckpointed events separately. If the reference is unavailable, show **history verified only for internal consistency, latest state unknown**. Local clocks, manifests and hash chains alone cannot establish identity, original acquisition time, completeness or legal chain of custody. Restoring a backup creates a visible recovery event after reconciliation with the trusted checkpoint.

## Unlocking and recovery

| Control | What it establishes | Limits |
|---|---|---|
| **Current-user DPAPI** | The ordinary Windows account and machine context can unwrap the protected value. Useful for protecting a local cache or a separately locked envelope. | A process running as that user can normally call the same API. Domain backup keys can provide a separate OS recovery route. Treat DPAPI-only storage as account-bound protection and disclose any domain recovery exposure. [Microsoft DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata), [Microsoft domain backup keys](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-dpapi-backup-keys-on-ad-domain-controllers) |
| **Hardware-backed key** | A verified non-exportable TPM or other hardware key can bind an unwrap operation to the device. A verified user-presence policy can gate use of the key. | Device binding, user presence and independent authentication are separate properties. An authorized process may be able to invoke an unattended key on the device. Reset or hardware loss can require recovery. Show which provider and policy were actually verified. |
| **Independent vault authentication** | A separately supplied vault secret, or approved external authenticator with verified user interaction and cryptographic key release, is required to unwrap the case key. | A login dialog, UI PIN or DPAPI-only wrapper cannot enforce this separation. Malware in the session can capture input or plaintext during a legitimate unlock. |

Proposed first unlock policy uses a separate vault passphrase with Argon2id from a reviewed library and a random per-wrapper salt. Version and bound the KDF parameters. Wrap the DEK with an authenticated, reviewed provider and bind the wrapper to case ID, DEK ID, purpose, protector ID and generation. A local DPAPI or hardware layer may be added around that wrapper. A parallel route that can unwrap the raw DEK without the required vault factor defeats that policy and must be absent. Persist no unlocked credential or raw DEK. Document whether the current configuration can recover on a different machine.

Recovery is an explicit alternate unlock route. Generate a high-entropy, case-specific recovery secret with a CSPRNG. Use a reviewed key-wrapping construction with context binding for the recovery envelope. Offer a deliberate export or written record under the user's control. Verify re-entry and a synthetic or non-destructive unlock round trip before marking recovery confirmed. Display the list of active protectors, the loss consequences and the recovery method the user chose. The toolkit holds no vendor, service, support, universal or default recovery key, performs no silent escrow and sends no recovery material off-device. Account or device recovery supplied by the OS is disclosed and cannot independently bypass the vault factor. A user who chooses to rely on one protector accepts the risk of permanent loss. Evidence workflows require a confirmed user-held recovery route.

Replacing a passphrase or protector can rewrap the same DEK for future access. Assume earlier wrappers and backups may survive. A compromised recovery secret requires a fresh case key generation and re-encryption for future protection. Previously exported or backed-up generations can remain readable with the old secret. Verify the new case and recovery before considering migration complete, and keep previous evidence generations under the same retention and provenance policy.

## Cryptographic agility

Version the record and manifest formats, cipher suite, key derivation, wrapping, KDF parameters and custody signatures. Authentication covers these identifiers and the key and case bindings. Maintain a reader allowlist with bounds on input sizes and KDF parameters before invoking cryptography. Unknown or retired identifiers fail closed. Version changes require an explicit policy, never a silent fallback. Allow separate read and write policies during a migration. Rewrapping changes the envelope. A cipher or compromised-key migration writes a new case generation and verifies it before switching the active manifest. Record the migration in the history and preserve verifiability of earlier evidence. Review current NIST guidance, provider support and applicable implementation validation at each suite change.

## Media sanitization and case removal

The official final [NIST SP 800-88 Rev. 2 publication](https://csrc.nist.gov/pubs/sp/800/88/r2/final) and [full text](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-88r2.pdf) were reviewed. Section 3.1 treats Clear, Purge and Destroy as media sanitization methods. Section 3.2 describes Cryptographic Erase as a Purge technique under conditions covering encryption, plaintext history, key management, key sanitization and backup or escrow. Sections 4.5.1 and 4.5.2 distinguish checking the result of a procedure from accepting its effectiveness for the target data and media. Toolkit case handling cannot establish those outcomes and issues no media sanitization certificate.

This assessment authorizes no case-removal implementation. If separately approved for a future Secure Vault workflow, report only the application action that was observed, such as:

> The case was removed from this toolkit's current vault. Copies may still exist and may be recoverable. No media sanitization was performed.

Deleting a wrapped-key file or failing to open a case from its current path does not establish that key material, backups or earlier plaintext are unrecoverable. File shredding and device sanitization commands remain disabled or outside scope. Original backups, diagnostic exports and evidence remain preserved.

## Residual exposure

- Plaintext and keys exist in RAM during processing and viewing. Short lifetimes and best-effort clearing reduce exposure. High-level runtimes, OS caches and libraries can retain copies. Locked buffers cannot cover all process memory.
- Paging, hibernation, crash dumps, OS diagnostics, terminal logging, screenshots and screen recall can persist sensitive information. Show those limits in the viewer. Use no plaintext files or sensitive logs, and change no system settings automatically.
- Backups, snapshots, cloud sync, exports and disk copies can preserve ciphertext, wrappers, recovery secrets or plaintext. Refuse known synced folders and disclose that arbitrary backup agents cannot be detected reliably.
- SSD wear leveling, spare blocks and filesystem journals can preserve past bytes beyond file-level reach. Physical recovery claims require media-specific evaluation outside the toolkit.
- A compromised account, administrator, malicious viewer or live endpoint can capture results and unlock material during use. Application encryption protects locked cases only within its credential and platform threat model.

## Implementation review gates

PR #19's completion marker detects interrupted report writes. It does not supply cryptographic case identity, independent vault unlock or evidence custody. A future import must ask permission and validate legacy reports using their existing policy. Do not silently classify them as vault-authenticated evidence.

Review the format and provider choices before coding. Use generated inputs and disposable runners or VMs only. Require tests for published AES-GCM vectors, key and nonce lifecycle on retry and migration, unknown and downgraded suites, missing terminal records, same-case and cross-case file substitution, reordered or missing history, complete-case rollback against an independent checkpoint, corrupt or missing completion manifest, crash recovery at every publication stage, wrong unlock and recovery factors, recovery portability, and preservation of originals. Verify Private Scan after success, cancellation and forced failure for absence of application-created persistent output. Verify mode-specific messaging and the limits of a compromised account. Keep real-file erasure and whole-media operations outside these tests.
