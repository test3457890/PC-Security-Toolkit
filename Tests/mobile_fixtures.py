"""Synthetic Android bug report fixtures for the mobile scanner tests.

Everything here is invented: package names use the reserved example/test namespaces,
personal details are fake, and no real device data or malware is involved. The layout
follows the documented bug report structure (main_entry.txt naming the main text file,
getprop and dumpsys sections).
"""
import io
import json
import zipfile

# Fake personal details seeded into the report. None of them may appear in any output.
PII = {
    "serial": "PCSTSERIAL9X7Q",
    "email": "jane.fixture@example.org",
    "phone": "+44 20 7946 0958",
    "imei": "356938035643809",
    "ssid": "FixtureHomeWifi",
    "gps": "51.50735, -0.12776",
    "account": "jane.fixture.account@example.net",
    "url_path": "secret-token-abc123",
    "ip": "192.168.77.42",
}

SPY_APP = "com.example.fakespy"
SPY_DOMAIN = "c2.fakespy-test.com"


def report_text(*, patch="2026-11-05", boot="green", adb="0", watch=False, sideload=True, spy=True,
                accessibility=True, admin=True, drop_sections=()):
    chars = "nosdcard,watch" if watch else "nosdcard"
    lines = [
        "========================================================",
        "== dumpstate: 2026-12-10 09:15:00",
        "========================================================",
        "------ SYSTEM PROPERTIES (getprop) ------",
    ]
    if "getprop" not in drop_sections:
        lines += [
            "[ro.build.version.release]: [15]",
            f"[ro.build.version.security_patch]: [{patch}]",
            f"[ro.build.characteristics]: [{chars}]",
            "[ro.product.manufacturer]: [FixtureCo]",
            "[ro.product.model]: [Fixture Phone 1]",
            f"[ro.serialno]: [{PII['serial']}]",
            f"[ro.boot.verifiedbootstate]: [{boot}]",
            "[ro.debuggable]: [0]",
        ]
    lines += ["------ 0.010s was the duration of 'SYSTEM PROPERTIES' ------",
              "------ LOGCAT (logcat -v threadtime -v printable -v uid -d *:v) ------",
              f"12-10 09:00:01.000  1000  1234  1234 I AccountManager: Account {{name={PII['account']}, type=com.google}}",
              f"12-10 09:00:02.000 10111  2222  2222 D Fixture: contact {PII['email']} phone {PII['phone']}",
              f"12-10 09:00:03.000 10111  2222  2222 D Fixture: imei: {PII['imei']} SSID: \"{PII['ssid']}\" at {PII['gps']}",
              f"12-10 09:00:04.000 10111  2222  2222 D Fixture: GET https://example.com/{PII['url_path']} from {PII['ip']}",
              ]
    if spy:
        lines.append(f"12-10 09:00:05.000 10222  3333  3333 D Net: resolving {SPY_DOMAIN}")
    lines += ["------ DUMPSYS (/system/bin/dumpsys) ------"]
    if "package" not in drop_sections:
        lines += ["-------------------------------------------------------------------------------",
                  "DUMP OF SERVICE package:", "Packages:",
                  "  Package [com.android.systemui] (aaa111):", "    userId=10010",
                  "    codePath=/system_ext/priv-app/SystemUI", "    pkgFlags=[ SYSTEM HAS_CODE ALLOW_CLEAR_USER_DATA ]",
                  "  Package [com.example.notes] (bbb222):", "    userId=10100", "    codePath=/data/app/~~x==/com.example.notes-1",
                  "    pkgFlags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ]", "    installerPackageName=com.android.vending",
                  "    install permissions:", "      android.permission.INTERNET: granted=true"]
        if sideload:
            lines += ["  Package [com.example.sideloaded] (ccc333):", "    userId=10111", "    codePath=/data/app/~~y==/com.example.sideloaded-1",
                      "    pkgFlags=[ HAS_CODE ]", "    installerPackageName=null", "    User 0: ceDataInode=1 installed=true",
                      "      runtime permissions:", "        android.permission.ACCESS_FINE_LOCATION: granted=true, flags=[ USER_SET ]",
                      "        android.permission.RECORD_AUDIO: granted=true, flags=[ USER_SET ]",
                      "        android.permission.READ_SMS: granted=true, flags=[ USER_SET ]"]
        if spy:
            lines += [f"  Package [{SPY_APP}] (ddd444):", "    userId=10222", f"    codePath=/data/app/~~z==/{SPY_APP}-1",
                      "    pkgFlags=[ HAS_CODE ]", "    installerPackageName=com.google.android.packageinstaller"]
        lines += ["", "Shared users:", "  SharedUser [android.uid.system] (eee555):"]
    if "device_policy" not in drop_sections:
        lines += ["-------------------------------------------------------------------------------", "DUMP OF SERVICE device_policy:",
                  "Current Device Policy Manager state:", "  Enabled Device Admins (User 0, provisioningState: 0):"]
        if admin:
            lines += ["    com.example.sideloaded/com.example.sideloaded.AdminReceiver:", "      uid=10111"]
        lines += ["  Device Owner: none"]
    if "accessibility" not in drop_sections:
        lines += ["-------------------------------------------------------------------------------", "DUMP OF SERVICE accessibility:",
                  "ACCESSIBILITY MANAGER (dumpsys accessibility)", "User state[", "     attributes:{id=0, touchExplorationEnabled=false}"]
        lines += ["     Enabled services:{{com.example.sideloaded/com.example.sideloaded.WatchService}}" if accessibility else "     Enabled services:{}"]
        lines += ["]"]
    lines += ["-------------------------------------------------------------------------------", "DUMP OF SERVICE settings:",
              "Global Settings:", f"  _id:12 name:adb_enabled pkg:android default:0 defaultSystemSet:true value:{adb}",
              "  _id:13 name:package_verifier_enable pkg:android value:1",
              "------ 1.234s was the duration of 'DUMPSYS' ------"]
    return "\n".join(lines) + "\n"


def bugreport_zip(text=None, *, main_name="bugreport-fixture-AP1A-2026-12-10-09-15-00.txt", extra=None, pointer=True):
    text = report_text() if text is None else text
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        if pointer:
            z.writestr("main_entry.txt", main_name)
        z.writestr(main_name, text)
        z.writestr("version.txt", "2.0")
        for name, data in (extra or {}).items():
            z.writestr(name, data)
    return buf.getvalue()


def stix_bundle(apps=(SPY_APP,), domains=(SPY_DOMAIN,), name="FakeSpy (synthetic test)"):
    objects = [{"type": "malware", "id": "malware--00000000-0000-4000-8000-000000000001", "name": name, "is_family": False}]
    n = 2
    for value, kind in [(a, "app:id") for a in apps] + [(d, "domain-name:value") for d in domains]:
        ind = f"indicator--00000000-0000-4000-8000-{n:012d}"
        objects.append({"type": "indicator", "id": ind, "pattern_type": "stix", "pattern": f"[{kind} = '{value}']",
                        "created": "2026-11-01T00:00:00Z", "modified": "2026-11-20T00:00:00Z"})
        objects.append({"type": "relationship", "id": f"relationship--00000000-0000-4000-8000-{n + 500:012d}",
                        "relationship_type": "indicates", "source_ref": ind, "target_ref": objects[0]["id"]})
        n += 1
    objects.append({"type": "indicator", "id": "indicator--00000000-0000-4000-8000-000000000999", "pattern_type": "stix",
                    "pattern": "[file:hashes.sha256 = 'aa']"})
    return json.dumps({"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000000", "objects": objects})


# ---- Synthetic iPhone / iPad backup description files ------------------------------------
import datetime as _dt
import plistlib as _plistlib

IOS_PII = {
    "device_name": "Janes Fixture iPhone",
    "serial": "FXSERIAL6S01",
    "imei": "359999000012345",
    "phone": "+44 7700 900123",
    "iccid": "8944000000000000001",
    "udid": "00008000-0123456789ABCDEF",
    "guid": "AB12CD34EF56AB12CD34EF56AB12CD34",
}
IOS_SPY_APP = "com.example.fakespy.ios"


def write_ios_backup(root, *, product="iPhone8,1", version="15.8.3", apps=("com.apple.mobilesafari", "com.example.notes"),
                     encrypted=True, passcode=True, state="finished", spy=False, jailbreak=False,
                     skip=(), manifest_apps=True, info_apps=True, build="19H384"):
    import os
    folder = os.path.join(root, IOS_PII["udid"])
    os.makedirs(folder)
    apps = list(apps) + ([IOS_SPY_APP] if spy else []) + (["com.saurik.Cydia"] if jailbreak else [])
    info = {"Device Name": IOS_PII["device_name"], "Display Name": IOS_PII["device_name"], "Serial Number": IOS_PII["serial"],
            "IMEI": IOS_PII["imei"], "Phone Number": IOS_PII["phone"], "ICCID": IOS_PII["iccid"], "GUID": IOS_PII["guid"],
            "Target Identifier": IOS_PII["udid"], "Unique Identifier": IOS_PII["udid"], "Product Type": product,
            "Product Version": version, "Build Version": build, "iTunes Version": "12.13",
            "Last Backup Date": _dt.datetime(2026, 12, 15, 20, 0, 0)}
    if info_apps:
        info["Installed Applications"] = apps
    manifest = {"IsEncrypted": encrypted, "WasPasscodeSet": passcode, "Version": "10.0",
                "Lockdown": {"DeviceName": IOS_PII["device_name"], "SerialNumber": IOS_PII["serial"],
                             "UniqueDeviceID": IOS_PII["udid"], "ProductType": product, "ProductVersion": version, "BuildVersion": build}}
    if manifest_apps:
        manifest["Applications"] = {a: {"CFBundleIdentifier": a} for a in apps}
    status = {"SnapshotState": state, "IsFullBackup": False, "Version": "3.3", "BackupState": "new",
              "Date": _dt.datetime(2026, 12, 15, 20, 5, 0), "UUID": IOS_PII["guid"]}
    for name, value, fmt in (("Info.plist", info, _plistlib.FMT_XML), ("Manifest.plist", manifest, _plistlib.FMT_BINARY),
                             ("Status.plist", status, _plistlib.FMT_BINARY)):
        if name not in skip:
            with open(os.path.join(folder, name), "wb") as h:
                h.write(_plistlib.dumps(value, fmt=fmt))
    # Contents the scanner must never open.
    with open(os.path.join(folder, "Manifest.db"), "wb") as h:
        h.write(b"SQLite format 3\x00 synthetic, must not be read")
    os.makedirs(os.path.join(folder, "3d"))
    with open(os.path.join(folder, "3d", "3d0d7e5fb2ce288813306e4d4636395e047a3d28"), "wb") as h:
        h.write(b"synthetic encrypted blob")
    return folder


# ---------------------------------------------------------------------------- report storage helpers
# On Windows the real storage checks run (BitLocker or DPAPI, ACL read-back). Elsewhere encrypted
# storage cannot be verified, so the scanner refuses to write; tests replace only that one check
# and keep a reference to the real function so its refusal is tested too.
import os as _os
from pathlib import Path
import sys as _sys

_sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Engine"))
from mobile_scanner import storage as _storage  # noqa: E402

REAL_VERIFY_ENCRYPTED = getattr(_storage, "_real_verify_encrypted", _storage.verify_encrypted)
_storage._real_verify_encrypted = REAL_VERIFY_ENCRYPTED
if _os.name != "nt":
    _storage.verify_encrypted = lambda path: "test-unencrypted"


def _resolve(out, name):
    out = Path(out)
    for candidate in (out / name, out / (name + _storage.PROTECTED_SUFFIX)):
        if candidate.exists():
            return candidate
    return None


def has_out(out, name):
    return _resolve(out, name) is not None


def read_out(out, name):
    path = _resolve(out, name)
    if path is None:
        raise FileNotFoundError(name)
    return _storage.read_report_file(str(path))


def out_names(out):
    return sorted(p.name[:-len(_storage.PROTECTED_SUFFIX)] if p.name.endswith(_storage.PROTECTED_SUFFIX) else p.name
                  for p in Path(out).iterdir() if p.name != _storage.COMPLETION_FILE)
