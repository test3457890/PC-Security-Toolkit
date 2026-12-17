# Honeypots

Decoys that nothing legitimate should touch. If something does touch one, the toolkit asks
"Was this you?". If you say no, it blocks that program or device from the network. One click
undoes the block.

Find them in **Privacy & Network > Honeypots**.

## What gets placed

| Decoy | Where | Trips when |
|---|---|---|
| 3 fake files: "passwords", "crypto wallet seed", "tax return SSN" | `Documents\Old Backups (do not delete)` | any program opens one |
| 1 fake "wallet recovery words" file | Desktop | any program opens it |
| A fake saved PuTTY server login with a fake password | `HKCU\Software\SimonTatham\PuTTY\Sessions\prod-db-server` | any program reads it |
| A disabled account `admin_backup` with a long random password nobody knows | Windows accounts | anyone tries to sign in with it, on this PC or over the network |

Every decoy file says inside that it is a decoy. None of them hold real data.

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
5. **Block** adds a Windows Firewall rule named `Toolkit Quarantine App <name>` (the program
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
  before setup. It reads those old settings from `Logs\<PC>\honeypots.json`, and only accepts
  well-formed audit GUIDs from that file.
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
| `Logs\<PC>\honeypot alerts.jsonl` | Alert history (Owner Mode only). |
| `Logs\<PC>\honeypot quarantine.json` | Blocks and their Undo state. |
| `Config\honeypot settings.json` | Auto-block on/off and countdown. |

## Known limits

- The alert window appears only while someone is signed in, because the task runs in your session.
- Windows writes the audit event when the file is opened, so a program that copies a decoy
  has already read the (fake) content before the alert shows.
- Event 4625 from another device only carries its IP address when the sign-in came over the
  network (SMB/RDP). Local attempts alert without a block.
