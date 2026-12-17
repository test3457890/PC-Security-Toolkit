# Bug reports and logs

## Reporting a bug

Open **⚙️ Settings > Report a Bug**, pick the type, write a short summary and what happened,
then click **📧 Make file & email**. The toolkit:

1. Makes a diagnostic file, `PCST Diagnostics <date and time>.zip`, in the toolkit's
   `Reports\Diagnostics` folder.
2. Opens File Explorer with that file selected.
3. Opens an email draft to the support address that tells you to attach the file.

Drag the file into the email and press Send. **The toolkit never sends anything itself.**
Use **📦 Just make the file** if you want to look first, or send it another way.

### What is in the file

| File | What it holds |
|---|---|
| `READ ME - report.txt` | Your summary and description, Windows and PowerShell versions, toolkit build |
| `dashboard activity log.txt` | Plain-words list of what you did (tabs opened, buttons, results) |
| `dashboard debug log.txt` | The technical detail: server replies, timings, script errors |
| `server log - toolkit <date>.txt` | The last 3 days of the server's own log |
| `server log - run <date>.txt` | The last 5 admin runs (what each Verified Run printed) |
| `last scan summary.json` | Score, which settings are protected, findings |

Before the file is made, these are replaced: your Windows user name, PC name, profile
folder, Wi-Fi name, email addresses (except the support address), anything that looks like
a password, API keys and bearer tokens, and the server's session token. File hashes, error
messages and timings are kept because they are what make a bug fixable. Open the ZIP to
check before you send it.

## Logs

**⚙️ Settings > Diagnostic Logs** shows three views:

- **What I did**: the activity log in plain words.
- **Debug detail**: the same events with technical detail.
- **Server log (today)**: the server's file in the `Logs` folder.

Tick **Warnings & errors only** to see just the problems. The dashboard keeps its logs
between visits (the last 300 activity lines and 800 debug lines), and every warning or error
is also written to the server log, so a problem from yesterday is still there when you
report it. **Clear dashboard log** empties the dashboard's copy; the files in `Logs` stay.

Passwords are never logged. The iPhone backup password in particular is only ever passed to
the reader in memory.
