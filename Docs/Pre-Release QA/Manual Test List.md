# Manual and hardware tests still needed

No automated test covers these. Use a spare PC or a virtual machine with a snapshot, never your everyday computer. Write down the system version, the commit and the result.

## Needed before a release

1. Windows 10 and Windows 11, each with a normal user: double-click `START HERE Windows.bat`, scan, export, end the session.
2. The same on a PC with Smart App Control on. Write down what Windows says.
3. Owner Mode with the Windows administrator prompt: apply one module, check the change, undo it in Recovery Mode.
4. Every Recovery action, including Safe Mode, Back to normal and System Restore.
5. Setup wizard on Windows 10 and 11: click through its pages and write down the Windows warnings, update over an older version, and uninstall once with "Remove my settings and logs". Silent installation and removal are already tested on a hosted machine.
6. One-file installer with the real download.
7. macOS on Intel and Apple Silicon: download the ZIP in Safari and open `START HERE Mac.command`. Write down the Gatekeeper message.
8. A Linux desktop: open `START HERE Linux.sh` from the file manager.

## Needed for the features named

9. Family Plan with a child account: blocked sites, sign-in hours, bedtime, timed blocks, then Turn Family Plan off.
10. Rescue Link with two PCs and one Ethernet cable: fix, close, and Undo after pulling the cable halfway.
11. Network Rescue on a PC with a disabled Wi-Fi service.
12. Watch Mode for a full day: memory use, camera and microphone alerts, sleep and wake.
13. Honeypots: set up, trip a decoy, remove.
14. iPhone, Android phone and Chromebook with a cable.
15. VPN install buttons, HitmanPro and Malwarebytes start buttons, Windows Sandbox.
16. Voice with a microphone. Local AI with Ollama. One cloud AI provider with a test key, while a network monitor records what is sent.
17. Companion extension in Edge and Brave.
18. A screen reader (Narrator, VoiceOver) through each page.
19. USB Peripheral Defense: see issue #65.
