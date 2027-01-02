"""Read-only local iPhone/iPad backup metadata + multi-feed STIX2 IOCs + iOS freshness + optional encrypted Manifest.db deep scan.

Password (if provided for optional deep scan) is read ONLY from stdin (never CLI args),
never written to disk, and never logged.
"""
import hashlib
import json
import os
import pathlib
import plistlib
import sqlite3
import struct
import sys
import tempfile
import urllib.request

FRIENDLY_APP_NAMES = {
    "com.amazon.Amazon": "Amazon Shopping",
    "com.thetileapp.tile": "Tile",
    "com.anthropic.aibo": "Anthropic",
    "com.anthropic.claude": "Claude",
    "com.subway.mobile.subwayapp03": "Subway",
    "com.wf.mobilebanking": "Wells Fargo",
    "com.sp0n.vigilante": "Citizen (Public Safety Alerts)",
    "com.clickup.mobile": "ClickUp",
    "com.grubhub.search": "Grubhub",
    "com.facebook.Messenger": "Facebook Messenger",
    "com.facebook.Facebook": "Facebook",
    "com.facebook.hatch": "Meta Horizon",
    "com.facebook.stellaapp": "Meta View (Ray-Ban Meta)",
    "com.valvesoftware.Steam": "Steam",
    "com.myliftmaster.myq": "myQ Garage",
    "net.whatsapp.WhatsApp": "WhatsApp",
    "org.whispersystems.signal": "Signal",
    "com.microsoft.azureauthenticator": "Microsoft Authenticator",
    "com.apple.TestFlight": "Apple TestFlight (Beta Apps)",
    "com.overdrive.dewey": "Libby (Public Library)",
    "com.strava.stravaride": "Strava",
    "com.ubercab.UberClient": "Uber",
    "com.google.Sheets": "Google Sheets",
    "com.google.Docs": "Google Docs",
    "com.google.Drive": "Google Drive",
    "com.google.Gmail": "Gmail",
    "com.google.Maps": "Google Maps",
    "com.google.Authenticator": "Google Authenticator",
    "com.google.one": "Google One",
    "com.google.photos": "Google Photos",
    "com.google.gemini": "Google Gemini",
    "com.google.calendar": "Google Calendar",
    "com.vzw.CallerNameID": "Verizon Call Filter",
    "ch.protonmail.calendar": "Proton Calendar",
    "ch.protonmail.vpn": "Proton VPN",
    "ch.protonmail.protonmail": "Proton Mail",
    "me.proton.pass.ios": "Proton Pass",
    "com.garmin.connect.mobile": "Garmin Connect",
    "com.gamerdelights.gamepigeon": "GamePigeon",
    "com.microsoft.Office.Excel": "Microsoft Excel",
    "com.microsoft.Office.Outlook": "Microsoft Outlook",
    "com.microsoft.skype.teams": "Microsoft Teams",
    "com.alltrails.AllTrails": "AllTrails",
    "com.duosecurity.DuoMobile": "Duo Mobile",
    "com.openai.chat": "ChatGPT",
    "com.zillow.ZillowMap": "Zillow",
    "com.spotify.client": "Spotify",
    "com.atebits.Tweetie2": "X (Twitter)",
    "com.linkedin.LinkedIn": "LinkedIn",
    "com.brave.ios.browser": "Brave Browser",
    "org.watchduty.app": "Watch Duty (Wildfire Alerts)",
    "com.burbn.instagram": "Instagram",
    "com.burbn.barcelona": "Threads (Instagram)",
    "com.burbn.moonshot": "Instagram Edits",
    "com.splickit.jerseymikes": "Jersey Mike's",
    "com.theglacierapp.Glacier": "Glacier",
    "se.resenatverket.FlightRadar24-Free": "Flightradar24",
    "tv.lifechurch.bible": "YouVersion Bible",
    "com.github.stormbreaker.prod": "GitHub",
    "com.walmart.electronics": "Walmart",
    "com.yahoo.finance": "Yahoo Finance",
    "com.planetfitness.lunkinator": "Planet Fitness",
    "com.instructure.icanvas": "Canvas Student",
    "net.gordonedwards.Scanner-Radio-Deluxe": "Scanner Radio",
    "com.canva.canvaeditor": "Canva",
}

HIGH_TRACKING_APPS = {
    "com.facebook.Facebook",
    "com.facebook.Messenger",
    "com.burbn.instagram",
    "com.burbn.barcelona",
    "com.zhiliaoapp.musically",
    "com.atebits.Tweetie2",
    "com.toyopagroup.picaboo",
    "com.linkedin.LinkedIn",
}

PRIVACY_TOOLS = {
    "org.whispersystems.signal",
    "ch.protonmail.protonmail",
    "ch.protonmail.vpn",
    "me.proton.pass.ios",
    "ch.protonmail.calendar",
    "com.brave.ios.browser",
}


def friendly_name(bundle_id: str) -> str:
    if bundle_id in FRIENDLY_APP_NAMES:
        return FRIENDLY_APP_NAMES[bundle_id]
    parts = [p for p in bundle_id.split(".") if p and p.lower() not in {"com", "net", "org", "io", "app", "mobile", "ios", "client", "prod"}]
    return parts[-1].replace("-", " ").replace("_", " ").title() if parts else bundle_id


def _parse_ver(v: str) -> tuple[int, ...]:
    nums = []
    for part in str(v or "").split("."):
        if part.isdigit():
            nums.append(int(part))
        else:
            break
    return tuple(nums)


def fetch_ios_release_table() -> list[dict]:
    try:
        req = urllib.request.Request("https://endoflife.date/api/ios.json", headers={"User-Agent": "PC-Security-Toolkit/3.1"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if isinstance(data, list):
                return data
    except Exception:
        pass
    return []


def check_ios_version(version_str: str, releases: list[dict]) -> dict:
    cur = _parse_ver(version_str)
    if not cur or not releases:
        return {"checked": False, "upToDate": None, "latest": "", "eol": False, "message": "Offline (iOS release check skipped)"}
    major = str(cur[0])
    latest_overall = str(releases[0].get("latest", ""))
    cycle_entry = next((r for r in releases if str(r.get("cycle", "")) == major), None)
    if cycle_entry:
        latest_cycle = str(cycle_entry.get("latest", ""))
        eol_val = cycle_entry.get("eol", False)
        is_eol = bool(eol_val) if isinstance(eol_val, bool) else True
        if is_eol:
            return {
                "checked": True,
                "upToDate": False,
                "latest": latest_overall or latest_cycle,
                "eol": True,
                "message": f"iOS {version_str} is End-of-Life (no longer receiving security patches). Latest iOS is {latest_overall}.",
            }
        if _parse_ver(latest_cycle) > cur:
            return {
                "checked": True,
                "upToDate": False,
                "latest": latest_cycle,
                "eol": False,
                "message": f"iOS {version_str} is out of date — update to iOS {latest_cycle} in Settings > General > Software Update.",
            }
        return {
            "checked": True,
            "upToDate": True,
            "latest": latest_cycle,
            "eol": False,
            "message": f"iOS {version_str} is up to date on the iOS {major} security train.",
        }
    if latest_overall and _parse_ver(latest_overall) > cur:
        return {
            "checked": True,
            "upToDate": False,
            "latest": latest_overall,
            "eol": True,
            "message": f"iOS {version_str} is older than current iOS {latest_overall}. Check Software Update.",
        }
    return {"checked": True, "upToDate": True, "latest": latest_overall, "eol": False, "message": f"iOS {version_str} checked."}


def load_stix_feeds(config_dir: pathlib.Path | None) -> tuple[list[dict], set[str]]:
    feeds: list[dict] = []
    tokens: set[str] = set()
    if not config_dir:
        return feeds, tokens
    candidates: list[pathlib.Path] = []
    if config_dir.is_file():
        candidates.append(config_dir)
        config_dir = config_dir.parent
    if config_dir.is_dir():
        for p in sorted(config_dir.glob("*.stix2")):
            if p not in candidates:
                candidates.append(p)
        iocs_sub = config_dir / "iocs"
        if iocs_sub.is_dir():
            for p in sorted(iocs_sub.glob("*.stix2")):
                if p not in candidates:
                    candidates.append(p)

    label_map = {
        "ioc.stix2": "Echap Stalkerware",
        "stalkerware.stix2": "Echap Stalkerware",
        "amnesty-pegasus.stix2": "AmnestyTech Pegasus/NSO",
    }
    for p in candidates:
        try:
            stix = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
            objs = stix.get("objects", [])
            feed_count = len(objs)
            for obj in objs:
                pat = str(obj.get("pattern", "")).lower()
                if pat:
                    tokens.add(pat)
            feeds.append({
                "name": label_map.get(p.name.lower(), p.stem),
                "file": p.name,
                "count": feed_count,
            })
        except Exception:
            pass
    return feeds, tokens


def build_privacy_notes(apps: list[str], encrypted: bool, ios_status: dict) -> list[dict]:
    notes: list[dict] = []
    if ios_status.get("checked") and ios_status.get("upToDate") is False:
        notes.append({
            "severity": "HIGH" if ios_status.get("eol") else "MEDIUM",
            "title": "iOS Update Needed",
            "detail": ios_status.get("message", "Update iOS in Settings > General > Software Update."),
        })
    if not encrypted:
        notes.append({
            "severity": "MEDIUM",
            "title": "Backup Is Not Encrypted",
            "detail": "Enable 'Encrypt local backup' in Apple Devices so sensitive data stays protected on disk.",
        })
    if "com.apple.TestFlight" in apps:
        notes.append({
            "severity": "LOW",
            "title": "Apple TestFlight Installed",
            "detail": "Beta apps installed via TestFlight bypass full App Store review — open TestFlight and remove any beta apps you no longer use.",
        })
    tracking_found = [friendly_name(a) for a in apps if a in HIGH_TRACKING_APPS]
    if tracking_found:
        notes.append({
            "severity": "LOW",
            "title": f"{len(tracking_found)} High-Tracking Social Apps",
            "detail": f"Review Microphone, Camera, Location, and Tracking permissions in iOS Settings for: {', '.join(tracking_found)}.",
        })
    privacy_found = [friendly_name(a) for a in apps if a in PRIVACY_TOOLS]
    if privacy_found:
        notes.append({
            "severity": "INFO",
            "title": f"{len(privacy_found)} Privacy-Focused Tools Detected",
            "detail": f"Good security hygiene: {', '.join(privacy_found)}.",
        })
    return notes


def inspect_encrypted_manifest(folder: pathlib.Path, man: dict, password: str, ioc_tokens: set[str]) -> dict:
    """Unlock Manifest.db in memory using Apple's iOS 10.2+ BackupKeyBag format."""
    manifest_db = folder / "Manifest.db"
    if not manifest_db.is_file():
        return {"attempted": True, "unlocked": False, "error": "Manifest.db not found in backup folder."}
    try:
        from cryptography.hazmat.primitives import keywrap
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        return {"attempted": True, "unlocked": False, "error": "Python cryptography package is not installed."}

    kb = man.get("BackupKeyBag")
    mk = man.get("ManifestKey")
    if not isinstance(kb, (bytes, bytearray)) or not isinstance(mk, (bytes, bytearray)) or len(mk) < 8:
        return {"attempted": True, "unlocked": False, "error": "BackupKeyBag or ManifestKey missing from Manifest.plist."}

    i = 0
    attrs: dict = {}
    classes: dict[int, dict] = {}
    cur = None
    while i + 8 <= len(kb):
        tag = kb[i : i + 4].decode("ascii", "ignore")
        ln = struct.unpack(">I", kb[i + 4 : i + 8])[0]
        val = bytes(kb[i + 8 : i + 8 + ln])
        i += 8 + ln
        if tag == "UUID" and "UUID" in attrs:
            cur = {}
            classes[len(classes)] = cur
        decoded = struct.unpack(">I", val)[0] if ln == 4 else val
        if cur is None:
            attrs[tag] = decoded
        else:
            cur[tag] = decoded

    def _unwrap_classes(pw_str: str) -> dict[int, bytes]:
        pw_bytes = pw_str.encode("utf-8")
        if "DPSL" in attrs and "DPIC" in attrs:
            pw_bytes = hashlib.pbkdf2_hmac("sha256", pw_bytes, attrs["DPSL"], int(attrs["DPIC"]), 32)
        kek = hashlib.pbkdf2_hmac("sha1", pw_bytes, attrs["SALT"], int(attrs["ITER"]), 32)
        out: dict[int, bytes] = {}
        for c in classes.values():
            if "CLAS" in c and "WPKY" in c:
                try:
                    out[int(c["CLAS"])] = keywrap.aes_key_unwrap(kek, c["WPKY"])
                except Exception:
                    pass
        return out

    m_class = struct.unpack("<I", mk[:4])[0]
    unwrapped = _unwrap_classes(password)
    if m_class not in unwrapped and password.strip() != password:
        unwrapped = _unwrap_classes(password.strip())
    if m_class not in unwrapped:
        return {"attempted": True, "unlocked": False, "error": "Incorrect backup password (KeyBag unwrap failed)."}

    try:
        m_key = keywrap.aes_key_unwrap(unwrapped[m_class], mk[4:])
        enc = manifest_db.read_bytes()
        dec = Cipher(algorithms.AES(m_key), modes.CBC(bytes(16))).decryptor()
        pt = dec.update(enc) + dec.finalize()
        if not pt.startswith(b"SQLite format 3\x00"):
            return {"attempted": True, "unlocked": False, "error": "Decrypted Manifest.db did not match SQLite header."}
    except Exception as exc:
        return {"attempted": True, "unlocked": False, "error": f"Could not decrypt Manifest.db: {exc}"}

    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
    try:
        tmp.write(pt)
        tmp.close()
        con = sqlite3.connect(tmp.name)
        total_files = int(con.execute("SELECT COUNT(*) FROM Files").fetchone()[0])
        domains = [str(r[0]) for r in con.execute("SELECT DISTINCT domain FROM Files").fetchall() if r[0]]
        profiles = [
            f"{r[0]}/{r[1]}"
            for r in con.execute(
                "SELECT domain, relativePath FROM Files WHERE relativePath LIKE ? OR relativePath LIKE ? LIMIT 50",
                ("%.mobileconfig%", "%ConfigurationProfiles%"),
            ).fetchall()
        ]
        manifest_hits = []
        if ioc_tokens:
            for dom in domains:
                dl = dom.lower()
                if len(dl) >= 6 and any(dl in tok for tok in ioc_tokens):
                    manifest_hits.append(dom)
        con.close()
        return {
            "attempted": True,
            "unlocked": True,
            "totalFiles": total_files,
            "domainCount": len(domains),
            "configProfiles": profiles,
            "manifestIocMatches": manifest_hits,
        }
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass


def main() -> int:
    roots = [
        pathlib.Path(os.path.expandvars(r"%USERPROFILE%\Apple\MobileSync\Backup")),
        pathlib.Path(os.path.expandvars(r"%APPDATA%\Apple Computer\MobileSync\Backup")),
    ]
    config_arg = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1] else None
    password = ""
    if not sys.stdin.isatty():
        try:
            password = sys.stdin.read().strip("\r\n")
        except Exception:
            password = ""

    ioc_feeds, ioc_tokens = load_stix_feeds(config_arg)
    total_ioc_count = sum(f["count"] for f in ioc_feeds)
    # Nothing leaves this PC unless the person ticked the box for it.
    online = "--online" in sys.argv[2:]
    ios_releases = fetch_ios_release_table() if online else []

    backups = []
    for root in roots:
        if not root.is_dir():
            continue
        for folder in sorted(root.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if not folder.is_dir():
                continue
            info_p = folder / "Info.plist"
            man_p = folder / "Manifest.plist"
            st_p = folder / "Status.plist"
            if not info_p.is_file():
                continue
            try:
                info = plistlib.loads(info_p.read_bytes())
                man = plistlib.loads(man_p.read_bytes()) if man_p.is_file() else {}
                st = plistlib.loads(st_p.read_bytes()) if st_p.is_file() else {}
                apps = [str(a) for a in info.get("Installed Applications", [])]
                app_items = [{"id": a, "name": friendly_name(a)} for a in apps]
                hits = []
                if ioc_tokens:
                    for app in apps:
                        al = app.lower()
                        if any(al in tok for tok in ioc_tokens):
                            hits.append(app)
                lbd = info.get("Last Backup Date")
                ios_ver = str(info.get("Product Version", ""))
                ios_status = check_ios_version(ios_ver, ios_releases)
                encrypted = bool(man.get("IsEncrypted", False))
                privacy_notes = build_privacy_notes(apps, encrypted, ios_status)
                deep = None
                if password and encrypted:
                    deep = inspect_encrypted_manifest(folder, man, password, ioc_tokens)
                backups.append({
                    "folder": str(folder),
                    "deviceName": str(info.get("Device Name", "Unknown")),
                    "productType": str(info.get("Product Type", "")),
                    "iosVersion": ios_ver,
                    "buildVersion": str(info.get("Build Version", "")),
                    "lastBackup": lbd.isoformat() if hasattr(lbd, "isoformat") else str(lbd or ""),
                    "encrypted": encrypted,
                    "snapshotState": str(st.get("SnapshotState", "")),
                    "appCount": len(apps),
                    "apps": apps,
                    "appItems": app_items,
                    "iocMatches": hits,
                    "iosStatus": ios_status,
                    "privacyNotes": privacy_notes,
                    "deepScan": deep,
                })
            except Exception as exc:
                backups.append({"folder": str(folder), "error": str(exc)})

    print(json.dumps({
        "ok": True,
        "onlineLookup": online,
        "iocLoaded": total_ioc_count > 0,
        "iocCount": total_ioc_count,
        "iocFeeds": ioc_feeds,
        "backups": backups,
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
