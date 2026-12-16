# Network Rescue and Rescue Link

Use these tools when a Windows PC has no Wi-Fi or no internet, so it cannot download anything to fix itself.

Start with **`NETWORK RESCUE Windows.bat`**. It works offline, from the toolkit folder or a USB stick.

| Tool | Where it runs | Changes anything? |
|---|---|---|
| **Diagnose** | broken PC | No. It walks the real Windows service dependency chain behind Wi-Fi, DHCP and DNS. It also checks adapters, radio, proxy, firewall, the System log and traces of tweak tools. |
| **Check** | broken PC | No. Pass or fail for the services, Wi-Fi, gateway, DNS and HTTPS. |
| **Fix** | broken PC (admin) | Yes, after you type `FIX`. It puts **Disabled** network-critical services back to their Windows defaults and re-enables a disabled Wi-Fi adapter. Every service key is backed up first, with a timestamped file that is never overwritten. It never restarts the PC and never resets the network stack. |
| **Tweak audit** | any PC | No. It finds traces of Win11Debloat, WinUtil and O&O ShutUp10, and which services were switched to Disabled (event 7040). |
| **Collect** | broken PC | No. It saves all reports to the USB stick, for a helper PC or an AI assistant. |
| **Rescue Link** | both PCs (admin) | Yes, temporarily. It is a direct cable link that lets a working PC diagnose and repair the broken one. Every change is recorded first and undone automatically. |

## Why this exists: what happened

A Windows 11 laptop lost Wi-Fi after a restart. The Wi-Fi button disappeared, and WLAN AutoConfig failed with **error 1068** ("The dependency service or group failed to start").

The cause was a chain of dependencies:

```
WlanSvc (WLAN AutoConfig)
  -> Wcmsvc (Windows Connection Manager)
       -> WinHttpAutoProxySvc (WinHTTP Web Proxy Auto-Discovery)   <- set to Disabled
```

A hardening session three weeks earlier had disabled `WinHttpAutoProxySvc`, probably to "turn off WPAD". Nothing broke until the next restart.

The fix also had pitfalls:

- `sc config` and `Set-Service` return **Access denied** for this service, even for administrators. Its security descriptor allows Administrators to start it but not to reconfigure it. This is normal, not a sign of malware.
- Writing the registry `Start` value directly works, but Windows reads start types **only at boot**. Until the restart, `sc start` fails with **error 1058** ("disabled") even though the registry already says Manual.
- With no Wi-Fi, the laptop could not download anything. A second laptop connected by one Ethernet cable did the diagnosis and repair.

Network Rescue automates the diagnosis and the fix. The Verified Run guard now refuses any toolkit script that would disable one of these services. Rescue Link makes the two-laptop method safe and repeatable.

## Lessons learned

1. **Never disable a service to turn off a feature it merely supports.** To turn off WPAD, use `WpadOverride=1` / `AutoDetect=0`. Never disable `WinHttpAutoProxySvc`. The toolkit's own profiles already do it this way.
2. **A service change is only tested after a restart.** After any hardening or debloat, restart once and run **Check**.
3. **Error 1068 means look down the chain.** The service that fails is rarely the broken one. Diagnose walks `DependOnService` recursively and names the deepest disabled service.
4. **Access denied from `sc config` can be by design.** Check the security descriptor (`sc sdshow`) before suspecting malware. Change only that one service's `Start` value, after exporting the key. Never take ownership of or re-permission registry keys.
5. **Back up with timestamped names and never overwrite.** In the real recovery, a second export overwrote the first backup. Every backup made by these tools has a timestamp in its name.
6. **Undo by pattern, then verify.** `Enable-PSRemoting` creates more than one firewall rule (`WINRM-HTTP-In-TCP`, `WINRM-HTTP-In-TCP-NoScope`, `...-PUBLIC`). Cleanup that names rules exactly will miss some. Rescue Link records every rule first, restores them by wildcard, and prints PASS or FAIL for each item.
7. **Scope remote access to the cable.** Listen only on the cable address. Let only the helper's address in. Trust one IP, never `*`. Remove everything afterwards.
8. **Event 7040 is not the whole story.** Direct registry edits leave no 7040 event, so "no event" is not proof that nothing changed.

## Rescue Link: using a second PC

You need:

- one Ethernet cable, or a USB-Ethernet adapter on a PC without a port
- an administrator account on each PC
- the toolkit on both PCs, copied on the same USB stick

1. **Broken PC:** run `NETWORK RESCUE Windows.bat`, choose **6 Open link**, and type `LINK`.
   - It picks a private network that overlaps nothing on that PC (for example `192.168.250.0/24`). The broken PC gets `.2` and the helper gets `.1`.
   - Answer **Y** if the helper should be allowed to make fixes. This sets `LocalAccountTokenFilterPolicy` until the link closes. Without it, the helper can only read.
   - The link **closes itself** after 4 hours (a scheduled task runs Undo as SYSTEM).
2. **Helper PC:** choose **8 Helper**. Use the same network if the broken PC printed a different one (`-Network 10.250.250.0`). Then log in with the broken PC's account: `COMPUTER\user` for a local account, or `MicrosoftAccount\you@example.com` with the account **password** (not the PIN).
3. The helper checks that it reached a *different* computer, then shows a menu:
   - Diagnose, Check, Collect (read-only)
   - Fix (type `FIX`)
   - Send file
   - Install driver (type `INSTALL`)
   - Run command (type `RUN`)
   - Close
4. **Close** puts both PCs back:
   - firewall rules
   - listener
   - WinRM start type and state
   - token policy
   - cable addresses
   - DHCP
   - TrustedHosts
   - the saved login

   Then it prints PASS or FAIL for each.

What Rescue Link never does:

- open anything to the internet or the home network
- use Basic auth or unencrypted WinRM
- set TrustedHosts to `*`
- restart either PC
- upload anything anywhere

### USB-only mode (no cable)

On the broken PC, choose **5 Collect**. Carry the USB stick to a working PC and open `Reports\Rescue Link\<PC name>\...`. Read the JSON there, or give it to an AI assistant with `Docs/AI Rescue Guide.md`. Then bring back whatever driver or step is needed. This is the "notepad files on a flash drive" method, made repeatable.

## Scenarios where a second PC is the way out

| # | Situation | Symptom | What to use |
|---|---|---|---|
| 1 | A Wi-Fi service chain is disabled (this incident) | No Wi-Fi button; error 1068 | Diagnose names the service, then Fix, then **restart once** |
| 2 | Wi-Fi driver missing after a Windows update or reset | No Wi-Fi adapter in Device Manager | Helper downloads the maker's driver, then **Send file**, then **Install driver** |
| 3 | Ethernet driver also missing | Neither network works | Use a USB-Ethernet adapter with a built-in class driver, or move the driver by **USB mode** |
| 4 | Wi-Fi adapter disabled in Windows | Adapter shows "Disabled" | Fix re-enables it |
| 5 | Wi-Fi off in BIOS or by a hardware switch | Adapter "Not Present" | Diagnose says so; toggle it in BIOS (no BIOS changes are automated) |
| 6 | Airplane mode stuck on | Radios off | Diagnose flags `SystemRadioState`; turn it off in Quick Settings |
| 7 | DHCP Client or DNS Client disabled | Connected but no IP (169.254.x), or no names resolve | Diagnose, then Fix |
| 8 | A proxy hijack (malware or a leftover VPN or proxy tool) | Every site fails; the proxy is set | Diagnose shows the WinHTTP or user proxy; reset it after review |
| 9 | Firewall blocking all outbound traffic | Connected but nothing works | Diagnose flags the outbound default; review the rules from the helper |
| 10 | Hosts file redirects | Some sites go to the wrong place | Diagnose counts the entries; Recovery Mode > HostsReset |
| 11 | Broken VPN, DNS policy (NRPT) or filter driver | DNS fails only on some names | Collect, then review from the helper; uninstall the VPN cleanly |
| 12 | Winsock or TCP/IP stack damaged | Strange errors everywhere | Collect first; Recovery Mode > NetReset (needs your OK, and resets adapters) |
| 13 | Dead Ethernet port on the broken PC | No link light | USB-Ethernet adapter, then Rescue Link |
| 14 | No second Ethernet port on the helper | Helper's only port is in use | USB-Ethernet adapter on the helper |
| 15 | Captive portal or school/hotel network | Wi-Fi joins but no internet | Check shows gateway OK / HTTPS fail; open the portal page |
| 16 | Malware lockout (security sites blocked, Defender off) | Cannot download scanners | Helper downloads official scanners, then Send file; scan offline |
| 17 | Broken screen or keyboard on the broken PC | PC runs, but you cannot use it | Open the link once (an external monitor or keyboard helps), then work from the helper |
| 18 | A tweak or debloat tool went too far | Several things broke after a "cleanup" | Tweak audit, Diagnose, Fix; then Recovery Mode Restore from the snapshot |
| 19 | Pending update or restart loop | Services half-started | Diagnose shows pending-reboot flags; restart once (your choice) |
| 20 | Kid or family filter misconfigured | Only some sites work | Diagnose shows proxy, DNS and hosts; Recovery Mode > RemoveFamily |

## Safe use of Win11Debloat, WinUtil and O&O ShutUp10

The toolkit **does not bundle or download** these tools. ShutUp10's license does not allow redistribution, and the others change quickly. Instead:

```powershell
# Snapshot + restore point, then opens the official page. Run as administrator.
powershell -ExecutionPolicy Bypass -File "Engine\Tweak Tool Audit.ps1" -Mode Launch -Tool WinUtil
```

- Win11Debloat: https://github.com/Raphire/Win11Debloat
- WinUtil: https://github.com/ChrisTitusTech/winutil (its *Services* tweak disables several services; review the list)
- O&O ShutUp10++: https://www.oo-software.com/en/shutup10

After running any of them, choose **Check**, **restart once**, and choose **Check** again. If something broke, use Tweak audit, then Diagnose, then Fix. Recovery Mode can also restore the snapshot taken before.

## Limits

- Fix only puts **Disabled** services back. It does not change Manual or Automatic choices, install drivers by itself, or reset the network stack.
- A start type written to the registry takes effect after a restart. The tools tell you when a restart is needed, but never restart for you.
- Rescue Link was built from a real two-laptop recovery. Test it on your own two PCs before you rely on it.
- Reports contain the PC name, adapter names and addresses. They are saved under `Reports/`, which is git-ignored. Do not post them publicly.
