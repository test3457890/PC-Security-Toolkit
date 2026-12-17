# Honeypots

Decoys that nothing legitimate should touch. If something does touch one, the toolkit asks
"Was this you?". If you say no, it blocks that program or device from the network. One click
undoes the block.

Find them in **Privacy & Network > Honeypots**.

## What gets placed

| Decoy | Where | Trips when |
|---|---|---|
| 7 fake files: "passwords", "crypto wallet seed", "tax return SSN", "bank statements", "passport and driver's license scan", "Chrome passwords export", "old server key (id_rsa)" | `Documents\Old Backups (do not delete)` | any program opens one |
| 1 ransomware early-warning file, "!0000 Read me first", which sorts first | the top of `Documents` | any program opens it (ransomware usually reads in name order) |
| 1 fake "wallet recovery words" file | Desktop | any program opens it |
| A fake saved PuTTY server login with a fake password | `HKCU\Software\SimonTatham\PuTTY\Sessions\prod-db-server` | any program reads it |
| A disabled account `admin_backup` with a long random password nobody knows | Windows accounts | anyone tries to sign in with it, on this PC or over the network |

Every decoy file says inside that it is a decoy. None of them hold real data. Fake values (account names, ids) are random letters made at setup, so they differ on every PC and work nowhere. All file names end in `.txt`, so Explorer thumbnails and previews never open them.

**Never in a synced folder.** If Documents or the Desktop is synced by OneDrive, Dropbox, Google Drive or iCloud, the decoys go to `%USERPROFILE%\Old Backups (do not delete)` instead. A cloud copy would leave the PC, and the sync app would read every decoy. **Remove honeypots** also cleans up the places earlier versions used.

## Why it costs nothing while you work

There is no monitoring program. Setup turns on three Windows audit settings and adds audit
entries to the decoys only:

- File System success (only objects with an audit entry are logged)
- Registry success
- Logon failure

A scheduled task (`\PC Security Toolkit\PCST Honeypot Alert`) is linked to an event filter that
matches only our decoys: event 4663 on the decoy paths, and event 4625 for `admin_backup`.
Windows starts the task only when one of those events is written. The task's command line gets
nothing but the event's record number. The handler reads the event itself, so a file name or
user name chosen by an attacker never reaches a command line.

## What happens when one trips

1. `Engine/Honeypot Alert.ps1` reads the event. Some readers are ignored, but only when they run
   from their real Windows folders: Windows Defender, Windows Search, svchost and OneDrive.
   A file with the same name somewhere else is not ignored.
2. The same program touching the same decoy within 10 minutes is logged, not asked about again.
3. **Local AI review:** if Ollama is already running, a local model explains in three
   sentences how worrying the alert is and the likely innocent cause. The toolkit never starts
   Ollama, never downloads a model, and never picks a Chinese-made model family (Qwen, DeepSeek,
   Yi, GLM, InternLM, MiniCPM, Kimi and others). Nothing leaves the PC.
4. A small window asks **Was this you?**:
   - **Yes, it was me**
   - **No, block it now**
   - **Not sure, decide later**

   A countdown runs while it waits.
   The window also has **Go offline now**: Wi-Fi and Bluetooth turn off, the same as airplane mode. Turn them back on in Quick Settings.
5. The alert history records the program's **SHA-256 fingerprint**, taken at once. Bait alerts appear in Watch Mode's **Save an evidence report** ([Defend buttons](Defend%20Buttons.md)).
6. **Block** adds a Windows Firewall rule named `Toolkit Quarantine App <name>` (the program
   loses the network, both directions) or `Toolkit Quarantine IP <address>` (a device that
   tried the decoy account over the network). Nothing is deleted. No process is killed.
   Windows programs, Explorer, PowerShell and cmd are never blocked. A block is only ever one
   exact address, never a range, never this PC.

### Auto-block (off by default)

With **Auto-block if I don't answer** turned on, an unanswered alert blocks when the countdown
ends. You can set it from 15 s to 10 min; the default is 60 s. This is the only place the
toolkit acts without a click, so you have to turn it on yourself. A wrong block costs nothing
but a click on **Undo**, for example when it turns out to be your Fitbit app.

## Undo and removal

- **Undo** (next to each block) starts `\PC Security Toolkit\PCST Honeypot Undo`, which removes
  only that one `Toolkit Quarantine ...` rule. A Windows Yes/No box confirms first, so a
  blocked program can't quietly unblock itself by starting the task. Recovery Mode also removes every `Toolkit ...` rule.
- **Remove honeypots** goes through Verified Run. It removes the tasks, the decoy account,
  the registry key and the decoy files, and puts the three audit settings back to what they were
  before setup. It reads those old settings from `honeypots.json`, and only accepts
  well-formed audit GUIDs from that file. Alert history and the block list are kept.
- Setup and removal both go through Verified Run: a recovery snapshot, the full script shown,
  and you type RUN.

## Test it

After setup, **Test: trip a decoy** opens one decoy file from the toolkit. The alert window
should appear within a few seconds. PowerShell is never blocked, so this test cannot quarantine
anything.

## Files

| File | Purpose |
|---|---|
| `Engine/Honeypot Policy.ps1` | Pure logic: catalog, event filter, task XML, setup/remove scripts, verdicts, quarantine safety, model choice. No side effects. |
| `Engine/Honeypot Alert.ps1` | The handler Windows starts. Also does Undo. |
| `Tests/Honeypot Policy Tests.ps1` | Fake-data tests, run in CI. |
| `C:\ProgramData\PC Security Toolkit\Honeypots\Engine\` | The copies of `Honeypot Alert.ps1`, `Honeypot Policy.ps1` and `Phone Home Policy.ps1` the tasks actually run. |
| `C:\ProgramData\PC Security Toolkit\Honeypots\State\` | `honeypots.json` (setup record), `honeypot alerts.jsonl` (alert history), `honeypot quarantine.json` (blocks and their Undo state). |
| `Logs\<PC>\honeypot undo request.json` | The dashboard's request for one Undo (an id only). |
| `Config\honeypot settings.json` | Auto-block on/off and countdown. |

### Why the alert runs from ProgramData

The alert and undo tasks run with your admin rights. If they ran the script in the toolkit's own
folder, any program running as you could edit that script and then touch a decoy to get admin
rights without a prompt. So setup copies the three scripts into
`C:\ProgramData\PC Security Toolkit`, which it locks:

- A fresh, protected permission list: Administrators and SYSTEM can change it, Users can only read.
- Administrators own it, so a folder another program created in advance can't keep control.
- Anything inside is reset to those permissions before the copies go in.

Each copy is checked against the fingerprint (SHA-256) taken when you clicked **Set up**. If a
file changed in between, nothing is armed. The Family Plan schedule runner sits in the same
locked folder.

Honeypots set up before this change still run from the toolkit folder. The card then shows
**Security update: Re-arm honeypots**, which redoes setup (Verified Run, type RUN). It also shows
when the toolkit's copy of those scripts changes after an update. Nothing from
`Logs\<PC>` or `Config` is trusted by the admin task: it only reads an Undo id, your auto-block
setting and your preferred AI model from there.

## Known limits

- The alert window appears only while someone is signed in, because the task runs in your session.
- Windows writes the audit event when the file is opened, so a program that copies a decoy
  has already read the (fake) content before the alert shows.
- Event 4625 from another device only carries its IP address when the sign-in came over the
  network (SMB/RDP). Local attempts alert without a block.
