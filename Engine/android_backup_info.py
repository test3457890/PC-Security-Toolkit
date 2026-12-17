"""Read-only local Android / Wear OS bug report (.zip) inspector with multi-feed STIX2 IOCs."""
import datetime
import json
import os
import pathlib
import re
import sys
import zipfile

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
            for obj in objs:
                pat = str(obj.get("pattern", "")).lower()
                if pat:
                    tokens.add(pat)
            feeds.append({"name": label_map.get(p.name.lower(), p.stem), "file": p.name, "count": len(objs)})
        except Exception:
            pass
    return feeds, tokens

HIGH_RISK_PERMISSIONS = (
    "BIND_ACCESSIBILITY_SERVICE",
    "BIND_DEVICE_ADMIN",
    "BIND_NOTIFICATION_LISTENER_SERVICE",
    "REQUEST_INSTALL_PACKAGES",
)


def _discover_bugreports(extra_path: str = "") -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    seen: set[str] = set()
    if extra_path:
        p = pathlib.Path(extra_path)
        if p.is_file() and p.suffix.lower() == ".zip":
            found.append(p)
            seen.add(str(p.resolve()).lower())
        elif p.is_dir():
            for z in sorted(p.glob("*.zip"), key=lambda x: x.stat().st_mtime, reverse=True)[:10]:
                k = str(z.resolve()).lower()
                if k not in seen:
                    found.append(z)
                    seen.add(k)
    search_dirs = [
        pathlib.Path(os.path.expandvars(r"%LOCALAPPDATA%\PCSecurityToolkit\AndroidReports")),
        pathlib.Path(os.path.expandvars(r"%USERPROFILE%\Downloads")),
        pathlib.Path(os.path.expandvars(r"%USERPROFILE%\Desktop")),
    ]
    for d in search_dirs:
        if not d.is_dir():
            continue
        for z in sorted(d.glob("*.zip"), key=lambda x: x.stat().st_mtime, reverse=True):
            name_l = z.name.lower()
            if "bugreport" in name_l or "android" in name_l or "wearos" in name_l:
                k = str(z.resolve()).lower()
                if k not in seen:
                    found.append(z)
                    seen.add(k)
                    if len(found) >= 12:
                        return found
    return found


def _inspect_bugreport_zip(zpath: pathlib.Path, ioc_tokens: set[str]) -> dict:
    model = "Android Device"
    android_ver = ""
    patch_date = ""
    packages: list[str] = []
    sideloaded: list[str] = []
    accessibility_apps: list[str] = []
    admin_apps: list[str] = []
    usb_debug = False
    ioc_matches: list[str] = []

    try:
        with zipfile.ZipFile(zpath, "r") as zf:
            names = zf.namelist()
            text_chunks: list[str] = []
            for n in names:
                nl = n.lower()
                if nl.endswith((".txt", ".prop", ".log")) and zf.getinfo(n).file_size <= 8 * 1024 * 1024:
                    if "bugreport" in nl or "dumpstate" in nl or "build.prop" in nl or "packages" in nl or len(names) <= 8:
                        text_chunks.append(zf.read(n).decode("utf-8", errors="ignore"))
            blob = "\n".join(text_chunks)
    except Exception as exc:
        return {"file": str(zpath), "error": f"Could not read ZIP: {exc}"}

    m = re.search(r"ro\.product\.model\]?\s*[=:]\s*\[?([^\r\n\]]+)", blob)
    if m:
        model = m.group(1).strip()
    m = re.search(r"ro\.build\.version\.release\]?\s*[=:]\s*\[?([^\r\n\]]+)", blob)
    if m:
        android_ver = m.group(1).strip()
    m = re.search(r"ro\.build\.version\.security_patch\]?\s*[=:]\s*\[?(\d{4}-\d{2}-\d{2})", blob)
    if m:
        patch_date = m.group(1).strip()

    pkg_set: set[str] = set()
    for pm in re.finditer(r"(?:Package\s+\[|package:)([A-Za-z0-9_]+\.[A-Za-z0-9_.]+)", blob):
        pkg_set.add(pm.group(1))
    packages = sorted(pkg_set)

    for sm in re.finditer(r"installerPackageName=(null|unknown|com\.android\.packageinstaller|com\.google\.android\.packageinstaller)\b", blob):
        ctx = blob[max(0, sm.start() - 200) : sm.start()]
        pm = list(re.finditer(r"Package\s+\[([A-Za-z0-9_.]+)\]", ctx))
        if pm:
            sideloaded.append(pm[-1].group(1))
    sideloaded = sorted(set(sideloaded))

    for am in re.finditer(r"enabled_accessibility_services\s*=\s*([^\r\n]+)", blob, re.IGNORECASE):
        for tok in re.findall(r"([A-Za-z0-9_]+\.[A-Za-z0-9_.]+)/", am.group(1)):
            accessibility_apps.append(tok)
    accessibility_apps = sorted(set(accessibility_apps))

    for dm in re.finditer(r"DeviceAdminInfo\{([A-Za-z0-9_]+\.[A-Za-z0-9_.]+)/", blob):
        admin_apps.append(dm.group(1))
    admin_apps = sorted(set(admin_apps))

    if re.search(r"adb_enabled\s*=\s*1|persist\.sys\.usb\.config.*adb", blob, re.IGNORECASE):
        usb_debug = True

    if ioc_tokens:
        for pkg in packages:
            pl = pkg.lower()
            if len(pl) >= 6 and any(pl in tok for tok in ioc_tokens):
                ioc_matches.append(pkg)

    patch_outdated = False
    patch_msg = "Security patch date not found in bug report."
    if patch_date:
        try:
            dt = datetime.date.fromisoformat(patch_date)
            age_days = (datetime.date.today() - dt).days
            if age_days > 90:
                patch_outdated = True
                patch_msg = f"Security patch {patch_date} is {age_days} days old — check Settings > System > Software update."
            else:
                patch_msg = f"Security patch {patch_date} is recent ({age_days} days old)."
        except Exception:
            patch_msg = f"Security patch: {patch_date}"

    advisories: list[dict] = []
    if patch_outdated:
        advisories.append({"severity": "HIGH", "title": "Android Security Patch Out of Date", "detail": patch_msg})
    if sideloaded:
        advisories.append({"severity": "MEDIUM", "title": f"{len(sideloaded)} Sideloaded App(s)", "detail": f"Installed outside Play Store: {', '.join(sideloaded)}"})
    if accessibility_apps:
        advisories.append({"severity": "MEDIUM", "title": f"{len(accessibility_apps)} Accessibility Service(s) Active", "detail": f"Review Settings > Accessibility for: {', '.join(accessibility_apps)}"})
    if admin_apps:
        advisories.append({"severity": "MEDIUM", "title": f"{len(admin_apps)} Device Admin App(s)", "detail": f"Review Settings > Security > Device admin apps: {', '.join(admin_apps)}"})
    if usb_debug:
        advisories.append({"severity": "LOW", "title": "USB Debugging Enabled", "detail": "Turn off USB debugging in Developer options when finished scanning."})

    return {
        "file": str(zpath),
        "name": zpath.name,
        "model": model,
        "androidVersion": android_ver or "Unknown",
        "securityPatch": patch_date or "Unknown",
        "patchOutdated": patch_outdated,
        "patchMessage": patch_msg,
        "packageCount": len(packages),
        "packages": packages[:200],
        "sideloaded": sideloaded,
        "accessibilityApps": accessibility_apps,
        "adminApps": admin_apps,
        "usbDebugging": usb_debug,
        "iocMatches": ioc_matches,
        "advisories": advisories,
    }


def main() -> int:
    config_arg = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1] else None
    extra_path = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else ""
    ioc_feeds, ioc_tokens = load_stix_feeds(config_arg)
    total_ioc_count = sum(f["count"] for f in ioc_feeds)
    zips = _discover_bugreports(extra_path)
    reports = [_inspect_bugreport_zip(z, ioc_tokens) for z in zips]
    print(json.dumps({
        "ok": True,
        "iocLoaded": total_ioc_count > 0,
        "iocCount": total_ioc_count,
        "iocFeeds": ioc_feeds,
        "reports": reports,
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
