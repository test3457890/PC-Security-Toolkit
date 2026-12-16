"""iPhone / iPad local backup *metadata* reader (no password, no MVT, no decryption).

Reads only the three small description files at the top of a backup folder that Finder,
the Apple Devices app or iTunes created:  Info.plist, Manifest.plist, Status.plist.
Those files are not encrypted, even in an encrypted backup, so no backup password is
needed, requested or accepted. Manifest.db and the backed-up files are never opened, and
nothing is written to the backup folder.

What this can see: device model, iOS/iPadOS version, the list of installed app identifiers,
whether the backup is encrypted, whether a passcode was set, and whether the backup finished.
What it cannot see: messages, browsing, configuration profiles, iCloud account access,
or anything inside the encrypted contents. Reports say so.

The method is disabled in methods.py until the owner resolves assessment section 5.4.
"""
from __future__ import annotations

import hashlib
import os
import plistlib
import re
from dataclasses import dataclass, field

from . import indicators as I
from . import report as R
from . import validate as V

FILES = ("Info.plist", "Manifest.plist", "Status.plist")
MAX_PLIST = 16 * 1024 * 1024
BUNDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)+$")
# Keys whose values are safe to show. Every other string in Info.plist and the Lockdown
# record (names, serials, IMEI, phone number, identifiers) is masked in all output.
SAFE_KEYS = {"Product Type", "Product Version", "Build Version", "Product Name", "iTunes Version",
             "ProductType", "ProductVersion", "BuildVersion", "Version", "SnapshotState", "BackupState"}

# Apps whose presence means the device is or was jailbroken. Jailbreaking removes iOS protections
# and is what most app-based iOS monitoring tools need.
JAILBREAK_APPS = {
    "com.saurik.cydia": "Cydia", "org.coolstar.sileostore": "Sileo", "org.coolstar.sileo": "Sileo",
    "xyz.willy.zebra": "Zebra", "science.xnu.undecimus": "unc0ver", "kjc.loader": "checkra1n loader",
    "com.tigisoftware.filza": "Filza", "com.opa334.trollstore": "TrollStore", "com.opa334.dopamine": "Dopamine",
    "com.electrateam.chimera": "Chimera", "org.coolstar.electra1131": "Electra",
}

# Backup folders the Apple software uses. Listed, never written.
def default_backup_roots():
    roots = []
    if os.name == "nt":
        for base, rel in ((os.environ.get("APPDATA"), r"Apple Computer\MobileSync\Backup"),
                          (os.environ.get("USERPROFILE"), r"Apple\MobileSync\Backup")):
            if base:
                roots.append(os.path.join(base, rel))
    else:
        roots.append(os.path.expanduser("~/Library/Application Support/MobileSync/Backup"))
    return roots


class BackupRejected(ValueError):
    pass


@dataclass
class IOSBackup:
    folder: str
    product_type: str = ""
    version: str = ""
    build: str = ""
    encrypted: bool | None = None
    passcode_set: bool | None = None
    apps: set = field(default_factory=set)
    app_list_found: bool = False
    finished: bool | None = None
    full_backup: bool | None = None
    backup_date: str | None = None
    secrets: set = field(default_factory=set)
    hashes: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)

    @property
    def device_type(self) -> str:
        return "ipad" if self.product_type.startswith("iPad") else "iphone"


def _read_plist(folder: str, name: str):
    path = os.path.join(folder, name)
    if os.path.islink(path):
        raise BackupRejected(f"{name} is a link; it was not followed.")
    if not os.path.isfile(path):
        return None, None
    size = os.path.getsize(path)
    if size > MAX_PLIST:
        raise BackupRejected(f"{name} is larger than the 16 MiB safety limit.")
    with open(path, "rb") as handle:
        data = handle.read(MAX_PLIST + 1)
    try:
        value = plistlib.loads(data)
    except Exception as exc:  # plistlib raises several types for malformed input
        raise BackupRejected(f"{name} is damaged or not a property list ({type(exc).__name__}).")
    return value, hashlib.sha256(data).hexdigest()


def _collect_secrets(obj, out: set, key=None):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("Applications", "Installed Applications", "iTunes Files", "iTunes Settings", "iBooks Data 2"):
                continue
            _collect_secrets(v, out, k)
    elif isinstance(obj, list):
        for v in obj:
            _collect_secrets(v, out, key)
    elif isinstance(obj, str) and key not in SAFE_KEYS and len(obj.strip()) >= 4:
        out.add(obj.strip())
    elif isinstance(obj, bytes) and key not in SAFE_KEYS and 4 <= len(obj) <= 64:
        out.add(obj.hex())


def read(folder: str) -> IOSBackup:
    from .storage import has_reparse_point
    if os.path.islink(folder) or not os.path.isdir(folder) or has_reparse_point(folder):
        raise BackupRejected("The backup must be a folder (not a link or a file).")
    folder = os.path.abspath(folder)
    b = IOSBackup(folder=folder)
    b.secrets.add(os.path.basename(folder.rstrip("\\/")))
    plists = {}
    for name in FILES:
        value, digest = _read_plist(folder, name)
        if value is not None and not isinstance(value, dict):
            raise BackupRejected(f"{name} has an unexpected structure.")
        plists[name] = value or {}
        if digest:
            b.hashes[name] = digest
    if "Info.plist" not in b.hashes and "Manifest.plist" not in b.hashes:
        raise BackupRejected("This folder does not look like an iPhone or iPad backup (no Info.plist or Manifest.plist).")
    info, manifest, status = plists["Info.plist"], plists["Manifest.plist"], plists["Status.plist"]
    lockdown = manifest.get("Lockdown") if isinstance(manifest.get("Lockdown"), dict) else {}
    _collect_secrets(info, b.secrets)
    _collect_secrets(lockdown, b.secrets)
    withheld = []
    for attr, kind, keys in (("product_type", "ios_product_type", ("Product Type", "ProductType")),
                             ("version", "ios_version", ("Product Version", "ProductVersion")),
                             ("build", "ios_build", ("Build Version", "BuildVersion"))):
        raw = info.get(keys[0]) or lockdown.get(keys[1])
        good = V.value(kind, raw)
        setattr(b, attr, good or "")
        if raw and not good:
            withheld.append(attr.replace("_", " "))
            if isinstance(raw, str) and len(raw.strip()) >= 2:
                b.secrets.add(raw.strip())
    if withheld:
        b.notes.append("Device details in an unexpected format were not shown: " + ", ".join(withheld) + ".")
    if isinstance(manifest.get("IsEncrypted"), bool):
        b.encrypted = manifest["IsEncrypted"]
    if isinstance(manifest.get("WasPasscodeSet"), bool):
        b.passcode_set = manifest["WasPasscodeSet"]
    for source in (manifest.get("Applications"), info.get("Installed Applications")):
        if isinstance(source, (dict, list)):
            b.app_list_found = True
            for app in source:
                if isinstance(app, str) and BUNDLE_RE.match(app) and len(app) <= 255:
                    b.apps.add(app.lower())
    state = status.get("SnapshotState")
    if isinstance(state, str):
        b.finished = state.lower() == "finished"
    if isinstance(status.get("IsFullBackup"), bool):
        b.full_backup = status["IsFullBackup"]
    when = status.get("Date") or info.get("Last Backup Date")
    if hasattr(when, "strftime") and hasattr(when, "year") and 2007 <= when.year <= 2100:
        b.backup_date = when.strftime("%Y-%m-%d")
    if "Status.plist" not in b.hashes:
        b.notes.append("Status.plist is missing, so it is unknown whether the backup finished.")
    return b


def verify_unchanged(b: IOSBackup) -> bool:
    for name, digest in b.hashes.items():
        path = os.path.join(b.folder, name)
        try:
            with open(path, "rb") as handle:
                if hashlib.sha256(handle.read(MAX_PLIST + 1)).hexdigest() != digest:
                    return False
        except OSError:
            return False
    return True


def analyse(b: IOSBackup, indicator_sets, redact):
    findings = []
    for iset in indicator_sets:
        for app in sorted(b.apps & set(iset.apps)):
            findings.append(R.Finding(R.KNOWN, f"Installed app matches a known indicator ({iset.apps[app]})",
                                      [redact(f"App {app} is listed as installed (indicator list: {iset.path_label})")],
                                      "Installed app list in the backup description files", "high",
                                      "An exact app-identifier match. The backup lists app identifiers only; it does not show what the app does.",
                                      ["Do not delete anything yet: get specialist help to confirm and to plan removal safely."],
                                      iset.attribution))
    jailbreak = sorted(JAILBREAK_APPS[a] for a in b.apps if a in JAILBREAK_APPS)
    if jailbreak:
        findings.append(R.Finding(R.SUSPICIOUS, "Jailbreak tools are listed as installed",
                                  [f"Found: {', '.join(sorted(set(jailbreak)))}"], "Installed app list", "medium",
                                  "A jailbreak removes iOS protections. Some owners do this on purpose; most iPhone monitoring apps need it.",
                                  ["If you did not jailbreak this device yourself, get specialist help before changing anything.",
                                   "Updating iOS through Settings normally removes a jailbreak, but can also destroy evidence: get advice first if that matters."]))
    if b.encrypted is False:
        findings.append(R.Finding(R.CONFIG, "This backup is not encrypted",
                                  ["Manifest.plist: IsEncrypted = false"], "Backup description files", "high",
                                  "An unencrypted backup stores messages, photos and other personal data readable on this computer, and leaves out saved passwords and Health data.",
                                  ["In iTunes, the Apple Devices app or Finder, turn on 'Encrypt local backup', choose a password you will remember, and make a new backup."]))
    if b.passcode_set is False:
        findings.append(R.Finding(R.CONFIG, "No passcode was set on the device when this backup was made",
                                  ["Manifest.plist: WasPasscodeSet = false"], "Backup description files", "high",
                                  "Without a passcode anyone holding the device can open it and install or remove things.",
                                  ["Set a passcode in Settings > Face ID/Touch ID & Passcode."]))
    missing = []
    if not b.app_list_found:
        missing.append("installed app list")
    if b.encrypted is None:
        missing.append("encryption status")
    if missing:
        findings.append(R.Finding(R.INCOMPLETE, "Parts of the backup description needed for this scan were missing",
                                  ["Missing: " + ", ".join(missing)], "Backup description files", "n/a",
                                  "Newer or older iOS versions may store these differently; the scan cannot assess what it cannot read.",
                                  ["Make a new backup with current Apple software and scan it again."]))
    if b.finished is False:
        findings.append(R.Finding(R.INCOMPLETE, "The backup did not finish", ["Status.plist: SnapshotState is not 'finished'"],
                                  "Backup description files", "n/a", "An unfinished backup may describe the device incompletely.",
                                  ["Make a new backup, wait for it to finish, and scan it again."]))
    usable = I.applicable(indicator_sets, kinds=("apps",))
    if not indicator_sets:
        findings.append(R.Finding(R.INCOMPLETE, "No indicator list was supplied", ["Known-indicator matching was skipped"],
                                  "Scanner configuration", "n/a", "Without indicator lists only configuration rules ran.",
                                  ["Scan again with a current indicator list."]))
    elif not usable:
        findings.append(R.Finding(R.INCOMPLETE, "The indicator lists contained no app indicators this scan can use",
                                  [f"{len(indicator_sets)} list(s) supplied; 0 app indicators in a supported form "
                                   "(domain indicators cannot be checked from backup description files)"], "Scanner configuration", "n/a",
                                  "Known-indicator matching did not run, so no statement about known indicators can be made.",
                                  ["Scan again with an indicator list that contains app indicators."]))
    elif b.app_list_found and not any(f.classification == R.KNOWN for f in findings):
        findings.append(R.Finding(R.NONE_KNOWN, "No known indicators detected in the installed app list",
                                  [f"{len(b.apps)} app identifiers checked against {sum(len(s.apps) for s in usable)} app indicators"],
                                  "Installed app list and indicator lists", "n/a",
                                  "Covers only app identifiers in the listed indicators. Most iPhone monitoring uses iCloud account access or management profiles, which this scan cannot see.",
                                  ["Follow the iPhone checks in the general next steps."]))
    return findings


IOS_NEXT_STEPS = [
    "Settings > General > VPN & Device Management: remove any profile or management you do not recognise (unless it is your employer's or school's).",
    "Settings > [your name]: check the device list for devices you do not own, change your Apple Account password, and make sure two-factor authentication is on.",
    "On iOS 16 or later, Settings > Privacy & Security > Safety Check reviews who you share with. (An iPhone 6s or 7 cannot run iOS 16; check sharing in Find My, Photos and Calendar by hand.)",
    "Keep the device on the newest iOS version it supports (Settings > General > Software Update).",
]

COVERAGE = {
    "checked": ["Installed app identifiers against app indicators", "Jailbreak tools in the installed app list",
                "Backup encryption, passcode set, backup finished"],
    "not_checked": ["Messages, browsing, calls and other backed-up contents (encrypted; never opened)",
                    "Configuration profiles and device management", "iCloud / Apple Account access and sharing",
                    "Domains contacted by the device", "Anything not in the backup", "The device itself"],
}
