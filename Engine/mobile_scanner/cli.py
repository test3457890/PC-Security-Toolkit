"""Command line for the phase 1 scanner. Owner-only; not packaged in Guest builds.

  python -m mobile_scanner methods
  python -m mobile_scanner bugreport --file <bugreport.zip> --output <new folder> [indicator options]
  python -m mobile_scanner unsupported --device <garmin|fitbit|apple-watch|...> --output <new folder>

Run from the toolkit's Engine folder. Exit codes: 0 report written, 2 consent refused,
3 method disabled, 4 input or output refused, 5 internal error (scan.log explains).
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone

from . import __version__, analysis, validate, bugreport, consent, indicators, ios_backup, methods, runlog, safeinput, storage
from . import report as R
from .redact import Redactor

SECRET_PROPS = ("ro.serialno", "ro.boot.serialno", "ril.serialnumber", "persist.radio.imei", "ro.gsm.imei",
                "ro.ril.oem.imei", "gsm.sim.operator.iso-country", "persist.sys.timezone")

GUIDANCE = {
    "apple-watch": ["Apple Watch software cannot be inspected by this scanner. Its data appears only inside the paired iPhone's encrypted backup, and the iPhone backup method is not enabled yet.",
                    "Check the paired iPhone: Settings > General > VPN & Device Management for unknown profiles, and Settings > Privacy & Security for app access.",
                    "In the Watch app on the iPhone, review installed watch apps and remove any you do not recognise."],
    "garmin": ["Garmin devices offer no supported way to inspect their software for malware.",
               "In Garmin Connect, review connected apps and services, paired phones and sharing (LiveTrack, location sharing) settings, and remove anything you do not recognise.",
               "Change your Garmin account password and review active sessions if you suspect account access."],
    "fitbit": ["Fitbit devices offer no supported way to inspect their software for malware.",
               "In the Fitbit app and your Google account, review third-party app access, sharing and paired devices, and remove anything you do not recognise.",
               "Review your Google account's security checkup and signed-in devices."],
    "galaxy-watch-tizen": ["Tizen-based Galaxy Watches (before 2021) are not supported.",
                           "In the Galaxy Wearable app, review installed watch apps and permissions."],
    "iphone": ["Use the 'ios-backup' command (or option 1 of 'guided') on a backup you made yourself; deeper MVT analysis is not enabled.",
               "Check Settings > General > VPN & Device Management for unknown profiles, and keep iOS updated."],
    "ipad": ["Use the 'ios-backup' command (or option 1 of 'guided') on a backup you made yourself; deeper MVT analysis is not enabled.",
             "Check Settings > General > VPN & Device Management for unknown profiles, and keep iPadOS updated."],
}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _Run:
    """State of the current scan, so an unexpected error can still leave a log and a report."""
    log = None
    folder = None
    written = False
    method = "unknown"


def _start(command, args, out):
    _Run.log = runlog.RunLog(command, verbose=bool(getattr(args, "verbose", False)), out=out)
    _Run.folder, _Run.written = None, False
    for attr in ("file", "backup", "output", "root"):
        _Run.log.scrub_path(getattr(args, attr, None))
    for attr in ("stalkerware_indicators", "mvt_indicators", "indicators"):
        for p in getattr(args, attr, None) or []:
            _Run.log.scrub_path(p)
    return _Run.log


CLASS_KEYS = {R.KNOWN: "known", R.SUSPICIOUS: "suspicious", R.CONFIG: "config", R.NONE_KNOWN: "none_known",
              R.UNSUPPORTED: "unsupported", R.INCOMPLETE: "incomplete"}


def _write(output: storage.Output, rep: R.Report, out):
    text, data = rep.to_text(), rep.to_json()
    R.assert_not_overstated(text)
    R.assert_not_overstated(data)
    counts = {}
    for f in rep.findings:
        counts[CLASS_KEYS[f.classification]] = counts.get(CLASS_KEYS[f.classification], 0) + 1
    try:
        output.stage("report.json", data)
        output.stage("report.txt", text)
        if _Run.log is not None:
            _Run.log.step("report_written", overall=CLASS_KEYS[rep.overall], findings=len(rep.findings),
                          encryption=output.encryption, **counts)
            output.stage("scan.log", _Run.log.text())
        output.commit()
    except BaseException:
        output.discard()
        raise
    _Run.written = True
    out(f"Overall result: {rep.overall}")
    how = {"bitlocker": "on a BitLocker-encrypted drive", "filevault": "on a FileVault-encrypted disk",
           "dpapi": "encrypted to your Windows account (files end in .protected; open them with the 'view' command)"}.get(output.encryption, "")
    out(f"Report written to {output.path}, {how}, readable only by your account. Nothing was uploaded.")
    if _Run.log is not None:
        out("A step-by-step log was saved as scan.log in the same folder. It is designed to hold no personal data; "
            "read it yourself before showing it to anyone.")


def _internal_error(exc, out):
    log = _Run.log
    if log is not None:
        log.error("unexpected", exc)
    if log is not None and _Run.folder and not _Run.written:
        try:
            rep = R.Report(device={"type": "unknown", "label": "unknown"}, method=_Run.method, consent={},
                           source_file={"unchanged": None}, created=_now())
            rep.findings.append(R.Finding(R.INCOMPLETE, "The scanner stopped because of an internal error",
                                          [f"Error type: {type(exc).__name__} (details in scan.log)"], "Scanner", "n/a",
                                          "Nothing after the error was analysed. This says nothing about the device.",
                                          ["Do not rely on this scan. Try again with a new export or backup.",
                                           "Keep scan.log for troubleshooting. Read it yourself before showing it to anyone."]))
            rep.limitations = ["The scan did not finish."]
            _write(_Run.folder, rep, out)
        except Exception as inner:  # last resort: at least keep the log
            log.error("writing_error_report", inner)
            try:
                _Run.folder.discard()
                _Run.folder.stage("scan.log", log.text())
                _Run.folder.commit()
            except Exception:
                _Run.folder.discard()
    out(f"The scanner hit an internal error ({type(exc).__name__}). Nothing on the device or the source file was changed."
        + (" Details are in scan.log." if _Run.folder else " Run again with --verbose to see the log."))
    return 5


def _interrupted(out):
    """Ctrl+C or a closed window during a scan: never leave a partial report."""
    log = _Run.log
    if log is not None:
        log.step("interrupted")
    if log is not None and _Run.folder and not _Run.written:
        try:
            _Run.folder.discard()
            rep = R.Report(device={"type": "unknown", "label": "unknown"}, method=_Run.method, consent={},
                           source_file={"unchanged": None}, created=_now())
            rep.findings.append(R.Finding(R.INCOMPLETE, "The scan was stopped before it finished", ["Stopped by the user"],
                                          "Scanner", "n/a", "Nothing was analysed to the end. This says nothing about the device.",
                                          ["Run the scan again and let it finish."]))
            rep.limitations = ["The scan did not finish."]
            _write(_Run.folder, rep, out)
        except Exception:
            pass
    out("Stopped. Nothing more was read; no partial report was left behind.")
    return 2


def cmd_methods(args, out):
    for m in methods.METHODS.values():
        out(f"{'ENABLED ' if m.enabled else 'DISABLED'}  {m.key}: {m.title}\n          {m.reason}")
    return 0


def cmd_unsupported(args, out):
    device = args.device
    if device not in methods.DEVICES:
        out(f"Unknown device type. Choose one of: {', '.join(sorted(methods.DEVICES))}")
        return 4
    if methods.enabled_methods_for(device):
        out("This device type has an enabled method. Use the 'bugreport' command instead.")
        return 4
    log = _start("unsupported", args, out)
    folder = storage.prepare_output(args.output)
    _Run.folder = folder
    log.step("guidance", device=device)
    disabled = [m for m in methods.METHODS.values() if device in m.devices]
    rep = R.Report(device={"type": device, "label": methods.DEVICES[device]}, method="none (no approved method)",
                   consent={"required": False, "reason": "Nothing was read from any device or file."},
                   source_file={"sha256": None, "unchanged": None}, created=_now())
    rep.findings.append(R.Finding(R.UNSUPPORTED, f"{methods.DEVICES[device]}: no approved analysis method",
                                  [f"{m.title}: {m.reason}" for m in disabled] or ["No method exists for this device type."],
                                  "Scanner method registry", "n/a", "Nothing on the device was examined.",
                                  GUIDANCE.get(device, ["Use the manufacturer's own security and privacy settings."])))
    rep.coverage = {"checked": [], "not_checked": ["Everything on the device"]}
    rep.limitations = ["No data was read. This is guidance only."]
    _write(folder, rep, out)
    return 0


def cmd_bugreport(args, ask, out):
    method_key = "android-bugreport-file"
    methods.require(method_key)
    log = _start("bugreport", args, out)
    _Run.method = methods.METHODS[method_key].title
    try:
        record = consent.obtain(ask, out)
    except consent.ConsentRefused as exc:
        out(f"Stopped: {exc} Nothing was read or written.")
        return 2
    log.step("consent", given=True, other_data_owners=record["other_data_owners"])
    try:
        storage.check_output_path(args.output, forbidden_parents=[])
        sets = _load_indicator_sets(args)
        _log_sets(log, sets)
        info = safeinput.describe_source(args.file)
    except (indicators.IndicatorError, safeinput.InputRejected, storage.OutputRefused) as exc:
        out(f"Stopped: {exc} Nothing was written.")
        return 4
    log.step("source", size=info.size, sha256_prefix=info.sha256[:12])
    try:
        folder = storage.prepare_output(args.output, forbidden_parents=[])
    except (storage.OutputRefused, OSError) as exc:
        out(f"Stopped: {exc}")
        return 4
    _Run.folder = folder
    log.step("output_ready", restricted=True, encryption=folder.encryption)
    redact = Redactor()
    log.redact = redact
    findings, br, problem = [], None, None
    try:
        with safeinput.open_report_lines(info) as lines:
            br = bugreport.parse(lines)
    except safeinput.InputRejected as exc:
        problem = str(exc)
        log.step("input_rejected", reason=exc.code if hasattr(exc, "code") else "rejected")
    if br is not None:
        log.step("parsed", kind=info.kind, lines=br.lines, sections=len(br.sections),
                 known_sections=",".join(sorted(x.replace("service:", "") for x in br.sections if x in KNOWN_SECTIONS)), domains_truncated=br.domains_truncated,
                 properties=len(br.props), packages=len(br.packages), system_packages=sum(p.system for p in br.packages.values()),
                 accessibility=len(br.accessibility), admins=len(br.device_admins), domains=len(br.domains),
                 device_class=br.device_class, skipped_entries=len(info.skipped), notes=len(info.notes))
        for key in SECRET_PROPS:
            redact.add_secret(br.props.get(key, ""))
        device_type = br.device_class
        if device_type == "wear-os":
            method_key = "wearos-bugreport-file"
            methods.require(method_key)
        findings = analysis.analyse(br, sets, redact)
        maker = validate.manufacturer(br.props.get("ro.product.manufacturer"))
        model = validate.model(br.props.get("ro.product.model"))
        release = validate.value("android_release", br.props.get("ro.build.version.release"))
        label = " ".join(x for x in (maker, model) if x) or "Android device"
        device = {"type": device_type, "label": redact(f"{label} (Android {release or '?'})"),
                  "security_patch": validate.value("android_patch", br.props.get("ro.build.version.security_patch")),
                  "report_lines": br.lines}
        if br.props.get("ro.product.model") and not model:
            redact.add_secret(br.props["ro.product.model"])
            extra_withheld = ["The device model name was not shown because it did not look like a model code."]
        else:
            extra_withheld = []
    else:
        device = {"type": "unknown", "label": "unknown (report could not be read)"}
        findings.append(R.Finding(R.INCOMPLETE, "The bug report could not be read safely", [problem], "Input checks", "n/a",
                                  "Nothing from the file was analysed.", ["Export a new bug report and try again."]))
    if info.notes:
        findings.append(R.Finding(R.INCOMPLETE, "Some archive entries were skipped for safety", sorted(set(info.notes)),
                                  "Input checks", "n/a", "Skipped entries were not analysed.", ["Export a new bug report if this is unexpected."]))
    if br is None:
        extra_withheld = []
    if info.skipped:
        extra_limits = [f"{len(info.skipped)} other archive entr{'y was' if len(info.skipped) == 1 else 'ies were'} ignored for safety "
                        f"({'; '.join(sorted(set(info.skipped)))}). Only the main report text is analysed."]
    else:
        extra_limits = []
    unchanged = safeinput.verify_unchanged(info)
    log.step("source_unchanged", value=unchanged)
    if not unchanged:
        findings.append(R.Finding(R.INCOMPLETE, "The bug report file changed while it was being scanned", ["SHA-256 or size differs after the scan"],
                                  "Source file check", "n/a", "Results may not match the file now on disk.", ["Scan again with a copy that is not being written to."]))
    rep = R.Report(device=device, method=methods.METHODS[method_key].title, consent=record,
                   source_file={"sha256": info.sha256, "size": info.size, "kind": info.kind, "unchanged": unchanged},
                   findings=findings, created=_now())
    rep.indicator_sets = [{"source": s.source, "file": s.path_label, "sha256": s.sha256, "newest_entry": s.modified,
                           "app_indicators": len(s.apps), "domain_indicators": len(s.domains), "not_applicable": s.unsupported} for s in sets]
    rep.attributions = sorted({s.attribution for s in sets})
    rep.coverage = {
        "checked": ["Installed packages against app indicators", "Domain names in the diagnostic text against domain indicators",
                    "Accessibility services, device administrators and owners", "Installer source and sensitive permissions",
                    "Security patch level, verified boot state, debuggable build, debugging and unknown-source settings"],
        "not_checked": ["App files (APKs) and their signatures", "Network traffic", "Files and messages on the device",
                        "Anything not included in this bug report", "iOS and non-Android wearables"],
    }
    rep.limitations = ["Bug report contents vary by manufacturer and Android version.",
                       "Indicator lists cover only known threats, up to the list date shown.",
                       "Behaviour-based items are prompts for review, not proof of infection.",
                       f"Scanner {__version__}; parser validated on synthetic reports only."] + extra_limits + extra_withheld
    rep.cleanup = CLEANUP_ANDROID
    if device.get("type") == "wear-os":
        rep.limitations.append("Wear OS: no indicator lists target watches specifically, and watch bug reports may omit sections.")
    _write(folder, rep, out)
    return 0


KNOWN_SECTIONS = {"getprop", "service:package", "service:device_policy", "service:accessibility", "service:settings"}


def _log_sets(log, sets):
    for s_ in sets:
        log.step("indicators", source=s_.source, usable=bool(s_.apps or s_.domains), apps=len(s_.apps), domains=len(s_.domains),
                 not_applicable=s_.unsupported, newest=s_.modified or "unknown", sha256_prefix=s_.sha256[:12])


def _load_indicator_sets(args):
    sets = []
    for path, source in ((args.stalkerware_indicators, "echap-stalkerware"), (args.mvt_indicators, "mvt-indicators"), (args.indicators, "owner-supplied")):
        for p in path or []:
            sets.append(indicators.load(p, source))
    return sets


def _discover_backups(roots):
    """Read the description files of each backup under the roots. Call only after consent."""
    found = []
    for root in roots:
        if not os.path.isdir(root) or os.path.islink(root) or storage.has_reparse_point(root):
            continue
        for name in sorted(os.listdir(root))[:200]:
            try:
                found.append(ios_backup.read(os.path.join(root, name)))
            except (ios_backup.BackupRejected, OSError):
                continue
    return found


def cmd_ios_list(args, ask, out):
    methods.require("ios-backup-metadata")
    try:
        consent.obtain(ask, out, kind="ios-list")
    except consent.ConsentRefused as exc:
        out(f"Stopped: {exc} No backup was opened.")
        return 2
    roots = [args.root] if args.root else ios_backup.default_backup_roots()
    found = 0
    for b in _discover_backups(roots):
        found += 1
        out(f"{found}. {b.product_type or 'unknown model'}, iOS {b.version or '?'}, backup {b.backup_date or 'date unknown'}, "
            f"encrypted: {'yes' if b.encrypted else 'no' if b.encrypted is False else 'unknown'}\n   {b.folder}")
    if not found:
        out("No iPhone or iPad backups were found in: " + "; ".join(roots) +
            "\nMake an encrypted backup with iTunes, the Apple Devices app or Finder first, or pass --root.")
    return 0


def cmd_ios_backup(args, ask, out):
    method_key = "ios-backup-metadata"
    methods.require(method_key)
    log = _start("ios-backup", args, out)
    _Run.method = methods.METHODS[method_key].title
    record = getattr(args, "consent_record", None)
    if record is None:
        try:
            record = consent.obtain(ask, out, kind="ios-backup")
        except consent.ConsentRefused as exc:
            out(f"Stopped: {exc} Nothing was read or written.")
            return 2
    log.step("consent", given=True, other_data_owners=record["other_data_owners"])
    try:
        # The output location is checked before the backup is read and before anything is created.
        storage.check_output_path(args.output, forbidden_parents=[args.backup] + ios_backup.default_backup_roots())
        sets = _load_indicator_sets(args)
        _log_sets(log, sets)
        b = ios_backup.read(args.backup)
    except (indicators.IndicatorError, ios_backup.BackupRejected, storage.OutputRefused) as exc:
        out(f"Stopped: {exc} Nothing was written.")
        return 4
    try:
        folder = storage.prepare_output(args.output, forbidden_parents=[b.folder] + ios_backup.default_backup_roots())
    except (storage.OutputRefused, OSError) as exc:
        out(f"Stopped: {exc}")
        return 4
    _Run.folder = folder
    redact = Redactor()
    for value in b.secrets:
        redact.add_secret(value)
    log.redact = redact
    log.step("backup_read", files=",".join(sorted(b.hashes)), product_type=b.product_type[:20], ios_version=b.version,
             encrypted=b.encrypted, finished=b.finished, app_list=b.app_list_found,
             apps=len(b.apps), notes=len(b.notes))
    findings = ios_backup.analyse(b, sets, redact)
    if b.notes:
        findings.append(R.Finding(R.INCOMPLETE, "Some backup description files were missing", b.notes,
                                  "Backup description files", "n/a", "Results may be incomplete.", ["Make a new backup and scan it again."]))
    unchanged = ios_backup.verify_unchanged(b)
    log.step("backup_unchanged", value=unchanged)
    if not unchanged:
        findings.append(R.Finding(R.INCOMPLETE, "The backup changed while it was being scanned", ["A description file differs after the scan"],
                                  "Backup check", "n/a", "Results may not match the backup now on disk.", ["Wait for any backup to finish, then scan again."]))
    label = {"iphone": "iPhone", "ipad": "iPad"}[b.device_type]
    rep = R.Report(device={"type": b.device_type, "label": f"{label} ({b.product_type or 'model unknown'}, iOS {b.version or '?'})",
                           "ios_version": b.version, "build": b.build, "backup_date": b.backup_date},
                   method=methods.METHODS[method_key].title, consent=record,
                   source_file={"sha256": b.hashes, "kind": "ios-backup-description-files", "unchanged": unchanged,
                                "files_read": sorted(b.hashes)}, findings=findings, created=_now())
    rep.indicator_sets = [{"source": s.source, "file": s.path_label, "sha256": s.sha256, "newest_entry": s.modified,
                           "app_indicators": len(s.apps), "domain_indicators": len(s.domains), "not_applicable": s.unsupported} for s in sets]
    rep.attributions = sorted({s.attribution for s in sets})
    rep.coverage = ios_backup.COVERAGE
    rep.limitations = ["Only the backup's description files were read; the backed-up contents were not opened.",
                       "Most iPhone monitoring works through iCloud account access or management profiles, which this scan cannot see.",
                       "Indicator lists cover only known apps, up to the list date shown; few lists include iPhone apps.",
                       f"Scanner {__version__}; validated on synthetic backups only."]
    rep.device_checks = ios_backup.IOS_NEXT_STEPS
    rep.cleanup = CLEANUP_IOS
    _write(folder, rep, out)
    return 0


LINKS = {
    "ios-backup-windows": "https://support.apple.com/en-us/108967",
    "ios-backup-mac": "https://support.apple.com/en-us/108796",
    "ios-encrypted": "https://support.apple.com/en-us/108353",
    "ios-locate": "https://support.apple.com/en-us/108809",
    "android-bugreport": "https://developer.android.com/studio/debug/bug-report",
    "echap": "https://github.com/AssoEchap/stalkerware-indicators",
}


CLEANUP_COMMON = [
    "If you may need this as evidence (for example for the police or a support organisation), keep the file and report on an encrypted USB drive (BitLocker To Go) and unplug it, instead of deleting them.",
    "Otherwise delete this report folder when you no longer need it, and empty the Recycle Bin. The toolkit keeps no other copy.",
    "Turn on BitLocker or Device encryption for this PC (Settings > Privacy & security > Device encryption, or Control Panel > BitLocker). On SSDs and USB flash drives, deleting or overwriting does not guarantee removal; encryption with a strong password is what keeps leftovers unreadable.",
]
CLEANUP_IOS = ["Delete the iPhone/iPad backup in Apple's app when you are finished: General > Manage Backups > right-click the backup > Delete "
               "(https://support.apple.com/en-us/108809). Or choose Archive if you are keeping it as evidence. A deleted backup cannot be recovered."] + CLEANUP_COMMON
CLEANUP_ANDROID = ["Delete the bug report .zip from this PC and from the device's Downloads/bug report list when you are finished: it contains a detailed snapshot of the device."] + CLEANUP_COMMON


def cmd_view(args, out):
    """Show report.txt from a report folder, decrypting a .protected file for the current Windows user."""
    folder = os.path.abspath(args.folder)
    for name in ("report.txt", "report.txt" + storage.PROTECTED_SUFFIX):
        path = os.path.join(folder, name)
        if os.path.isfile(path) and not os.path.islink(path):
            try:
                out(storage.read_report_file(path))
            except (storage.OutputRefused, OSError, UnicodeDecodeError):
                out("The report could not be opened. Encrypted reports open only for the Windows account that created them.")
                return 4
            return 0
    out("No report.txt was found in that folder.")
    return 4


def default_output():
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(root, "Reports", "Phone check " + datetime.now().strftime("%Y-%m-%d %H-%M-%S"))


def _clean_path(text):
    return text.strip().strip('"').strip("'").strip()


def _ask_indicators(ask, out):
    echap, other = [], []
    out("\nIndicator lists are files of known stalkerware and spyware. The toolkit never downloads them.")
    out(f"You can download the Echap stalkerware list (ioc.stix2) yourself from {LINKS['echap']}")
    for _ in range(3):
        path = _clean_path(ask("Path to an indicator file, or press Enter to continue without (more) lists: "))
        if not path:
            break
        if not os.path.isfile(path):
            out("That file was not found.")
            continue
        kind = ask("Is this the Echap stalkerware-indicators file? Type Y or N: ").strip().upper()
        (echap if kind == "Y" else other).append(path)
    return echap, other


_GUIDED_VERBOSE = [False]


def cmd_guided(args, ask, out):
    _GUIDED_VERBOSE[0] = bool(getattr(args, "verbose", False))
    out("PC Security Toolkit - phone and watch check (offline, read-only)\n"
        "Nothing is installed, nothing on the device is changed, and no password is ever asked for.\n")
    choice = ask("What do you want to check?\n"
                 "  1  iPhone or iPad (a backup you made with iTunes, the Apple Devices app or Finder)\n"
                 "  2  Android phone or tablet, or Wear OS watch (a bug report file you exported)\n"
                 "  3  Another device (Apple Watch, Garmin, Fitbit, older Galaxy Watch)\n"
                 "  Q  Quit\nType 1, 2, 3 or Q: ").strip().upper()
    output = default_output()
    result = _guided_choice(choice, output, ask, out)
    if result == 0 and os.path.isdir(output):
        try:
            show = ask("\nPress V and Enter to show the report here, or just Enter to skip: ").strip().upper() == "V"
        except (EOFError, KeyboardInterrupt):
            show = False
        if show:
            cmd_view(argparse.Namespace(folder=output), out)
        out("\nWhen you are done, remove or protect the files (also listed at the end of report.txt):")
        for step in (CLEANUP_IOS if choice == "1" else CLEANUP_ANDROID if choice == "2" else CLEANUP_COMMON[1:]):
            out("  - " + step)
    return result


def _guided_choice(choice, output, ask, out):
    if choice == "1":
        methods.require("ios-backup-metadata")
        try:
            record = consent.obtain(ask, out, kind="ios-list")
        except consent.ConsentRefused as exc:
            out(f"Stopped: {exc} No backup was opened and nothing was written.")
            return 2
        backups = _discover_backups(ios_backup.default_backup_roots())
        if backups:
            for n, b in enumerate(backups, 1):
                out(f"  {n}  {b.product_type or 'unknown model'}, iOS {b.version or '?'}, backup {b.backup_date or 'date unknown'}, "
                    f"encrypted: {'yes' if b.encrypted else 'no' if b.encrypted is False else 'unknown'}")
            pick = ask("Type the number of the backup to check, or paste a backup folder path: ").strip()
            folder = backups[int(pick) - 1].folder if pick.isdigit() and 1 <= int(pick) <= len(backups) else _clean_path(pick)
        else:
            out("No backups were found in the usual places.\n"
                f"  Make one on Windows: {LINKS['ios-backup-windows']}\n  On a Mac: {LINKS['ios-backup-mac']}\n"
                f"  Turn on 'Encrypt local backup' first: {LINKS['ios-encrypted']}\n  Where backups are kept: {LINKS['ios-locate']}")
            folder = _clean_path(ask("Paste a backup folder path, or press Enter to quit: "))
            if not folder:
                return 0
        echap, other = _ask_indicators(ask, out)
        ns = argparse.Namespace(backup=folder, output=output, stalkerware_indicators=echap, mvt_indicators=[], indicators=other,
                                verbose=_GUIDED_VERBOSE[0], consent_record=record)
        return cmd_ios_backup(ns, ask, out)
    if choice == "2":
        out(f"Export a bug report on the device first (Developer options > Take bug report). How: {LINKS['android-bugreport']}")
        path = _clean_path(ask("Paste the path of the bug report .zip file, or press Enter to quit: "))
        if not path:
            return 0
        echap, other = _ask_indicators(ask, out)
        ns = argparse.Namespace(file=path, output=output, stalkerware_indicators=echap, mvt_indicators=[], indicators=other, verbose=_GUIDED_VERBOSE[0])
        return cmd_bugreport(ns, ask, out)
    if choice == "3":
        options = ["apple-watch", "garmin", "fitbit", "galaxy-watch-tizen"]
        for n, key in enumerate(options, 1):
            out(f"  {n}  {methods.DEVICES[key]}")
        pick = ask("Type the number: ").strip()
        if not (pick.isdigit() and 1 <= int(pick) <= len(options)):
            out("No device chosen.")
            return 0
        return cmd_unsupported(argparse.Namespace(device=options[int(pick) - 1], output=output), out)
    out("Nothing was checked.")
    return 0


def main(argv=None, ask=input, out=print) -> int:
    parser = argparse.ArgumentParser(prog="mobile_scanner", description="PC Security Toolkit mobile and wearable scanner (phase 1, Owner-only).")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("methods", help="List methods and whether they are enabled.")
    b = sub.add_parser("bugreport", help="Analyse a bug report file you exported from your Android or Wear OS device.")
    b.add_argument("--file", required=True)
    b.add_argument("--output", required=True, help="A new or empty folder for the redacted report.")
    b.add_argument("--stalkerware-indicators", action="append", help="Echap stalkerware-indicators STIX2 file (CC BY 4.0).")
    b.add_argument("--mvt-indicators", action="append", help="mvt-indicators STIX2 file.")
    b.add_argument("--indicators", action="append", help="Another STIX2 indicator file you supply.")
    b.add_argument("--verbose", action="store_true", help="Also print the scan log to the console.")
    u = sub.add_parser("unsupported", help="Guidance report for a device type with no approved method.")
    u.add_argument("--device", required=True)
    u.add_argument("--output", required=True)
    i = sub.add_parser("ios-backup", help="Read an iPhone/iPad backup's description files (disabled until approved).")
    i.add_argument("--backup", required=True, help="The backup folder (see ios-list).")
    i.add_argument("--output", required=True)
    i.add_argument("--stalkerware-indicators", action="append")
    i.add_argument("--mvt-indicators", action="append")
    i.add_argument("--indicators", action="append")
    i.add_argument("--verbose", action="store_true", help="Also print the scan log to the console.")
    il = sub.add_parser("ios-list", help="List iPhone/iPad backups on this computer (disabled until approved).")
    il.add_argument("--root", help="Look in this folder instead of the standard backup locations.")
    g = sub.add_parser("guided", help="Step-by-step menu (used by the dashboard's phone check button).")
    g.add_argument("--pause", action="store_true", help="Wait for Enter before closing.")
    g.add_argument("--verbose", action="store_true", help="Also print the scan log to the console.")
    v = sub.add_parser("view", help="Show a report (decrypts .protected reports for your Windows account).")
    v.add_argument("--folder", required=True)
    for name in ("ios-mvt", "adb", "androidqf", "wearos-adb"):
        sub.add_parser(name, help="Disabled in this release.")
    args = parser.parse_args(argv)
    disabled = {"ios-mvt": "ios-encrypted-backup-mvt", "adb": "android-adb-live", "androidqf": "androidqf-collection", "wearos-adb": "wearos-adb"}
    try:
        if args.command in disabled:
            methods.require(disabled[args.command])
        if args.command == "methods":
            return cmd_methods(args, out)
        if args.command == "view":
            return cmd_view(args, out)
        if args.command == "unsupported":
            return cmd_unsupported(args, out)
        if args.command == "ios-list":
            return cmd_ios_list(args, ask, out)
        if args.command == "ios-backup":
            return cmd_ios_backup(args, ask, out)
        if args.command == "guided":
            try:
                return cmd_guided(args, ask, out)
            except (EOFError, KeyboardInterrupt):
                return _interrupted(out)
            except methods.MethodDisabled:
                raise
            except Exception as exc:
                return _internal_error(exc, out)
            finally:
                if args.pause:
                    try:
                        ask("\nPress Enter to close this window.")
                    except (EOFError, KeyboardInterrupt):
                        pass
        return cmd_bugreport(args, ask, out)
    except (KeyboardInterrupt, EOFError):
        return _interrupted(out)
    except methods.MethodDisabled as exc:
        out(str(exc))
        return 3
    except (storage.OutputRefused, OSError) as exc:
        if _Run.folder and not _Run.written:
            return _internal_error(exc, out)
        out(f"Stopped: {exc}")
        return 4
    except Exception as exc:  # never crash without leaving a log
        return _internal_error(exc, out)


if __name__ == "__main__":
    sys.exit(main())
