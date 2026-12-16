"""Read-only local iPhone/iPad backup metadata + Echap STIX2 IOC cross-check."""
import json
import os
import pathlib
import plistlib
import sys


def main() -> int:
    roots = [
        pathlib.Path(os.path.expandvars(r"%USERPROFILE%\Apple\MobileSync\Backup")),
        pathlib.Path(os.path.expandvars(r"%APPDATA%\Apple Computer\MobileSync\Backup")),
    ]
    ioc_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1] else None
    ioc_tokens: set[str] = set()
    ioc_count = 0
    if ioc_path and ioc_path.is_file():
        try:
            stix = json.loads(ioc_path.read_text(encoding="utf-8", errors="ignore"))
            objs = stix.get("objects", [])
            ioc_count = len(objs)
            for obj in objs:
                pat = str(obj.get("pattern", "")).lower()
                if pat:
                    ioc_tokens.add(pat)
        except Exception:
            pass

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
                hits = []
                if ioc_tokens:
                    for app in apps:
                        al = app.lower()
                        if any(al in tok for tok in ioc_tokens):
                            hits.append(app)
                lbd = info.get("Last Backup Date")
                backups.append({
                    "folder": str(folder),
                    "deviceName": str(info.get("Device Name", "Unknown")),
                    "productType": str(info.get("Product Type", "")),
                    "iosVersion": str(info.get("Product Version", "")),
                    "buildVersion": str(info.get("Build Version", "")),
                    "lastBackup": lbd.isoformat() if hasattr(lbd, "isoformat") else str(lbd or ""),
                    "encrypted": bool(man.get("IsEncrypted", False)),
                    "snapshotState": str(st.get("SnapshotState", "")),
                    "appCount": len(apps),
                    "apps": apps,
                    "iocMatches": hits,
                })
            except Exception as exc:
                backups.append({"folder": str(folder), "error": str(exc)})

    print(json.dumps({
        "ok": True,
        "iocLoaded": ioc_count > 0,
        "iocCount": ioc_count,
        "backups": backups,
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
