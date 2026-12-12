# Spy Check: "Is someone watching my traffic?"

Spy Check is part of Watch Mode. About once a minute it looks for signs that someone has put
themselves **between your PC and the internet**. It only reads. It never sends anything to other
devices, never attacks anyone, and never uploads anything.

See it any time with **`WATCH MODE Windows.bat` > 2**. While Watch Mode runs, the same checks
show in the tray summary and as alerts.

## What it looks for

| Sign | What it means | How worried to be |
|---|---|---|
| **Open copy of your Wi-Fi** (same name, no password) | An "evil twin": a device like a WiFi Pineapple pretending to be your network so your PC joins it | **High** |
| **This PC joined an open copy** of a network that normally has a password | Someone may be in the middle right now | **High** |
| **Another device claims your router's address** | "ARP spoofing": a device on the same network is pretending to be the router | **High** |
| **Dangerous certificate** (Superfish, eDellRoot and similar) | Lets others read and fake secure websites | **High** |
| **Two medium signs at once** | One alone is often harmless; together they are a real warning | **High** |
| Copy of your Wi-Fi with weaker security | Possible evil twin | Medium |
| Open network using the name of a secured network you saved | A common trap | Medium |
| Router's hardware address changed | New router, or spoofing | Medium |
| New trusted root certificate | Whoever owns it can read secure (HTTPS) traffic | Medium |
| Traffic-inspection tool certificate (Fiddler, mitmproxy, Burp…) | Fine if you installed the tool | Medium |
| DNS servers changed (no VPN on) | Whoever runs DNS sees and can redirect the sites you visit | Medium |
| New unknown virtual network adapter | Traffic could be routed elsewhere | Medium |
| Saved open network that joins automatically | Anyone can copy that name and your PC joins by itself | Low (advice) |
| New access point for your Wi-Fi, new VPN adapter, antivirus certificate | Usually normal (mesh Wi-Fi, a VPN, your antivirus) | Low |

Each alert says what happened, how worried to be and what to do.

## Label your networks

Choose **`WATCH MODE Windows.bat` > 7**, or right-click the shield icon > **This network is...**

- **Home**: your own home network. Later features (device list, bait, router checks) only run here.
- **School / Work**: Watch Mode protects this PC only. Certificates or proxies added by IT are
  explained as normal for those networks.
- **Public**: cafes, hotels, airports. Every network you have not labelled counts as Public.

A network is recognised by its name **and** its router's hardware address. A fake copy of your
home Wi-Fi therefore does not count as Home.

## Fewer false alarms

- **Learning week:** for the first 7 days on a network, Spy Check learns what is normal (your
  mesh access points, your router, your DNS). Medium signs are only logged. Strong signs
  (open evil twin, ARP spoofing, dangerous certificates) alert from day one.
- **Each change is reported once** and then accepted as the new normal, except strong signs, which
  keep alerting (at most once an hour) while they are present.
- Things that are normal on their own: mesh Wi-Fi (one name, several access points), WPA2/WPA3
  mixed networks, Windows adding root certificates, a VPN changing DNS, Hyper-V/WSL/VirtualBox
  adapters.
- Right-click the shield > **Test the alarm** shows what a High alert looks like.

What it has learned is kept in `%LOCALAPPDATA%\PC Security Toolkit\spy-baseline.json`. Delete
that file to start learning again.

## The fake Wi-Fi check needs location permission

Windows only lets apps see nearby Wi-Fi networks if they may use location. To turn on the evil-twin
check: **Settings > Privacy & security > Location > "Let desktop apps access your location"**.
Nothing is sent anywhere; Windows just requires it for Wi-Fi scanning. Without it, every other
check still works.

## Limits

- It looks about once a minute, so a very short attack can be missed.
- The Wi-Fi checks read `netsh` output and currently understand English Windows only. On other
  languages they say "Unsupported" instead of guessing.
- It cannot see attacks further away than your own network (your internet provider, or the
  website itself).
- It runs with your rights. Malware with administrator rights could hide from it.
- If you get a High alert you do not understand: turn on airplane mode, run **"Was I hacked?"**,
  and ask someone you trust. Never pay or call anyone because of a pop-up.
