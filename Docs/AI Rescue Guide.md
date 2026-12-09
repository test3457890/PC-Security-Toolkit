# AI Rescue Guide

Use this guide when an AI assistant (Claude Code, ChatGPT, Copilot and others) helps fix a PC that has no internet. The AI runs on the **helper** PC, the working one, or it reads reports that were carried over on a USB stick. It never runs on the broken PC itself.

## Paste this to the AI first

```
You are helping repair a Windows PC that has no working network (the TARGET), using
PC Security Toolkit's Network Rescue and Rescue Link from a working PC (the HELPER).

Rules:
- Read-only first. Use only these unattended commands on the helper:
    Engine\Rescue Link.ps1 -Role Helper -Action Diagnose -Json [-ExpectComputer NAME]
    Engine\Rescue Link.ps1 -Role Helper -Action Check    -Json
    Engine\Rescue Link.ps1 -Role Helper -Action Collect  -Json
    Engine\Rescue Link.ps1 -Role Status -Json
  or read the JSON files under Reports\Rescue Link\<PC>\ (USB mode).
- Anything that changes the target (Fix, Install driver, Run command) must be done by the
  person, from the Rescue Link menu, where they type FIX / INSTALL / RUN. Tell them which
  menu item to pick and why. Never try to bypass a confirmation.
- Never disable WinHttpAutoProxySvc, Wcmsvc, WlanSvc, Dhcp, Dnscache, NSI, RpcSs, BFE,
  mpssvc, nativewifip or Ndisuio. Never turn off Defender or the whole firewall.
- No factory reset, reinstall, disk format, BIOS change, registry ownership change,
  credential extraction, or restart without the person's explicit OK.
- Back up before any change (the tools do this), and say how to undo each step.
- Do not upload the reports anywhere. They contain the PC name and network details.
- Error 1068 means a dependency failed: read Findings and Chains from Diagnose and name the
  deepest Disabled service. Error 1058 right after a fix means a restart is needed.
- When finished, tell the person to choose Close in the menu (it restores both PCs), then
  restart the target once without the cable and run Check.
```

## Before the AI can connect

A person does these steps once. The AI cannot and should not do them:

1. Broken PC: `NETWORK RESCUE Windows.bat`, then **6 Open link**, then type `LINK`.
2. Helper PC, in an administrator PowerShell, from the toolkit folder:
   ```powershell
   powershell -ExecutionPolicy Bypass -File "Engine\Rescue Link.ps1" -Role SaveCredential
   ```
   The broken PC's login is stored encrypted for this Windows user only, using DPAPI. The AI never sees the password. **HelperUndo** deletes it.
3. The first `-Role Helper` call needs administrator rights, because it sets the cable address and TrustedHosts. Run it once from the menu (**8 Helper**). After that, the AI's `-Action` calls reuse that setup.

## What the JSON contains

`Diagnose` returns:

- `Findings`: severity, title, detail and what to do, with the most serious first
- `Chains`: the dependency tree for WlanSvc, Dhcp, Dnscache and NlaSvc, with each service's start type and state
- `DisabledCritical`
- `ScmErrorsSinceBoot`
- `Adapters`, `WifiDevices` and `WifiDriver`
- `IPv4`, `DefaultRoutes` and `Profiles`
- `Firewall`
- `PendingReboot`
- `Defender`
- `TweakAudit`: tool traces and services switched to Disabled, with time and account SID

`Check` returns `Pass` and a list of `Tests`.

## Typical flow

1. Diagnose. Explain the top finding in plain words.
2. If Fix applies, tell the person: "Choose **3 Fix** in the Rescue Link menu and type FIX."
3. If the fix says a restart is needed, the person restarts the target when ready. The link survives a restart until it auto-closes.
4. Check. When everything passes, the person chooses **Close**, unplugs the cable, restarts once, and runs Check again on the target.
