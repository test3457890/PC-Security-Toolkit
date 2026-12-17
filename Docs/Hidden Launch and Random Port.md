# Hidden launch and random port

## No console window

The **PC Security Toolkit (Owner Mode)** shortcut, made by `Install-PC-Security-Toolkit.cmd`,
starts the server with no console window:

```
conhost.exe --headless powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "...\Engine\Toolkit Server.ps1" -Mode Owner -Hidden
```

`conhost --headless` (Windows 10 1809 and later, Windows 11) runs PowerShell with no window at
all. With `-Hidden`:

- **"Is this your own computer?"** appears as a Yes/No dialog instead of "Type YES". The answer
  is remembered for this PC and Windows user only, as a SHA-256 key in
  `Logs\<PC>\owner confirmed.json` (the names themselves aren't stored). A USB stick moved to
  another PC asks again.
- **Startup errors** (missing files, restricted mode, no free port) show as dialogs.
- **The server stops by itself.** The dashboard pings it every 2 minutes, even while minimised.
  The server stops 20 seconds after the dashboard says it's closing (unless it's reopened or
  reloaded in that time), or after 15 minutes with no requests at all. Sleep or hibernate
  doesn't count as idle time. **⏹️ Stop Server** still works.
- Server messages are in **Settings > Diagnostic Logs > Server log** and in `Logs\<PC>\`.

The `START HERE ... .bat` files still open a visible window, for USB use and troubleshooting.
Guest Mode keeps its visible window because it doesn't ping.

## No fixed port

Without `-Port`, each launch picks a **random port from 49152-65535**, the range Windows keeps
for temporary ports:

1. The number comes from Windows' cryptographic random generator, not `Get-Random`.
2. The last 8 ports used are skipped (`Logs\<PC>\recent ports.json`, Owner Mode only).
3. The server checks that 127.0.0.1 can actually bind the port. After 25 failed tries it lets
   Windows choose any free port.
4. The server refuses to start unless it's listening on exactly `http://127.0.0.1:<port>/`:
   never `+`, `*`, `0.0.0.0` or a network address.

Owner Mode saves `{port, pid, mode}` (never the token) in `Logs\<PC>\server session.json`. If
you click the shortcut again while it's running, the existing dashboard opens instead of a
second server. The file is removed when the server stops.

### What this protects, honestly

`127.0.0.1` is the address every computer uses for itself. It isn't your IP address, and other
devices can't reach a server listening there whatever the port. The checks above confirm
this, and a test shows the PC's network address is refused. The random port and the
per-launch 64-character token make it harder for **other programs on this PC** to find and talk
to the server. Every request also has to come from the dashboard's own page (Host and Origin
checks).

`-Port N` still works (tests use it). If that port is busy, the server picks a free one.

Code: `Engine/Launch Policy.ps1` (pure decisions) and the startup section of
`Engine/Toolkit Server.ps1`. Tests: `Tests/Launch Policy Tests.ps1`.
