"""Command line for the phase 1 scanner. Owner-only; not packaged in Guest builds.

  python -m mobile_scanner methods
  python -m mobile_scanner bugreport --file <bugreport.zip> --output <new folder> [indicator options]
  python -m mobile_scanner unsupported --device <garmin|fitbit|apple-watch|...> --output <new folder>

Run from the toolkit's Engine folder. Exit codes: 0 report written, 2 consent refused,
3 method disabled, 4 input or output refused.
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone

from . import __version__, analysis, bugreport, consent, indicators, methods, safeinput, storage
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
    "iphone": ["iPhone analysis (encrypted local backup with MVT) is not enabled yet: licensing questions are under review.",
               "Check Settings > General > VPN & Device Management for unknown profiles, and keep iOS updated."],
    "ipad": ["iPad analysis (encrypted local backup with MVT) is not enabled yet: licensing questions are under review.",
             "Check Settings > General > VPN & Device Management for unknown profiles, and keep iPadOS updated."],
}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write(folder, rep: R.Report, out):
    text, data = rep.to_text(), rep.to_json()
    R.assert_not_overstated(text)
    R.assert_not_overstated(data)
    storage.write_new(folder, "report.json", data)
    storage.write_new(folder, "report.txt", text)
    out(f"Overall result: {rep.overall}")
    out(f"Report written to {folder} (readable only by your account). Nothing was uploaded.")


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
    folder = storage.prepare_output(args.output)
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
    try:
        record = consent.obtain(ask, out)
    except consent.ConsentRefused as exc:
        out(f"Stopped: {exc} Nothing was read or written.")
        return 2
    sets = []
    try:
        for path, source in ((args.stalkerware_indicators, "echap-stalkerware"), (args.mvt_indicators, "mvt-indicators"), (args.indicators, "owner-supplied")):
            for p in path or []:
                sets.append(indicators.load(p, source))
        info = safeinput.describe_source(args.file)
    except (indicators.IndicatorError, safeinput.InputRejected) as exc:
        out(f"Stopped: {exc} Nothing was written.")
        return 4
    try:
        folder = storage.prepare_output(args.output)
    except (storage.OutputRefused, OSError) as exc:
        out(f"Stopped: {exc}")
        return 4
    redact = Redactor()
    findings, br, problem = [], None, None
    try:
        with safeinput.open_report_lines(info) as lines:
            br = bugreport.parse(lines)
    except safeinput.InputRejected as exc:
        problem = str(exc)
    if br is not None:
        for key in SECRET_PROPS:
            redact.add_secret(br.props.get(key, ""))
        device_type = br.device_class
        if device_type == "wear-os":
            method_key = "wearos-bugreport-file"
            methods.require(method_key)
        findings = analysis.analyse(br, sets, redact)
        label = " ".join(x for x in (br.props.get("ro.product.manufacturer"), br.props.get("ro.product.model")) if x) or "Android device"
        device = {"type": device_type, "label": redact(f"{label} (Android {br.props.get('ro.build.version.release', '?')})"),
                  "security_patch": br.props.get("ro.build.version.security_patch"), "report_lines": br.lines}
    else:
        device = {"type": "unknown", "label": "unknown (report could not be read)"}
        findings.append(R.Finding(R.INCOMPLETE, "The bug report could not be read safely", [problem], "Input checks", "n/a",
                                  "Nothing from the file was analysed.", ["Export a new bug report and try again."]))
    if info.notes:
        findings.append(R.Finding(R.INCOMPLETE, "Some archive entries were skipped for safety", sorted(set(info.notes)),
                                  "Input checks", "n/a", "Skipped entries were not analysed.", ["Export a new bug report if this is unexpected."]))
    if info.skipped:
        extra_limits = [f"{len(info.skipped)} other archive entr{'y was' if len(info.skipped) == 1 else 'ies were'} ignored for safety "
                        f"({'; '.join(sorted(set(info.skipped)))}). Only the main report text is analysed."]
    else:
        extra_limits = []
    unchanged = safeinput.verify_unchanged(info)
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
                       f"Scanner {__version__}; parser validated on synthetic reports only."] + extra_limits
    if device.get("type") == "wear-os":
        rep.limitations.append("Wear OS: no indicator lists target watches specifically, and watch bug reports may omit sections.")
    _write(folder, rep, out)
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
    u = sub.add_parser("unsupported", help="Guidance report for a device type with no approved method.")
    u.add_argument("--device", required=True)
    u.add_argument("--output", required=True)
    for name in ("ios-backup", "adb", "androidqf", "wearos-adb"):
        sub.add_parser(name, help="Disabled in this release.")
    args = parser.parse_args(argv)
    disabled = {"ios-backup": "ios-encrypted-backup-mvt", "adb": "android-adb-live", "androidqf": "androidqf-collection", "wearos-adb": "wearos-adb"}
    try:
        if args.command in disabled:
            methods.require(disabled[args.command])
        if args.command == "methods":
            return cmd_methods(args, out)
        if args.command == "unsupported":
            return cmd_unsupported(args, out)
        return cmd_bugreport(args, ask, out)
    except methods.MethodDisabled as exc:
        out(str(exc))
        return 3
    except (storage.OutputRefused, OSError) as exc:
        out(f"Stopped: {exc}")
        return 4


if __name__ == "__main__":
    sys.exit(main())
