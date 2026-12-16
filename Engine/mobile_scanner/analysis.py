"""Turns a parsed bug report and local indicators into classified findings.

Rules here are deliberately conservative: only an exact indicator match is a "Known
indicator detected". Everything behavioural (accessibility access, device admin,
sideloading, sensitive permissions) is at most a "Suspicious finding requiring review",
because legitimate apps do these things too.
"""
from __future__ import annotations

from datetime import date, datetime

from . import indicators as I
from . import report as R
from . import validate as V

KNOWN_STORES = {
    "com.android.vending": "Google Play Store", "com.amazon.venezia": "Amazon Appstore",
    "com.sec.android.app.samsungapps": "Samsung Galaxy Store", "com.huawei.appmarket": "Huawei AppGallery",
    "com.xiaomi.market": "Xiaomi GetApps", "com.heytap.market": "OPPO App Market", "com.google.android.packageinstaller": None,
    "com.android.packageinstaller": None,
}
SENSITIVE = {
    "android.permission.ACCESS_FINE_LOCATION": "precise location", "android.permission.ACCESS_BACKGROUND_LOCATION": "background location",
    "android.permission.RECORD_AUDIO": "microphone", "android.permission.CAMERA": "camera", "android.permission.READ_SMS": "SMS",
    "android.permission.RECEIVE_SMS": "incoming SMS", "android.permission.READ_CALL_LOG": "call log",
    "android.permission.READ_CONTACTS": "contacts", "android.permission.PROCESS_OUTGOING_CALLS": "outgoing calls",
    "android.permission.READ_PHONE_STATE": "phone state",
}
PATCH_AGE_DAYS = 180


def _store(pkg) -> bool:
    return bool(pkg.installer) and KNOWN_STORES.get(pkg.installer) is not None


def _parse_date(text):
    try:
        return datetime.strptime((text or "")[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def analyse(br, indicator_sets, redact, today: date | None = None):
    findings = []
    review = "Check in Settings whether you recognise and still want this app and its access. If you do not, get help before removing it (see general next steps)."
    third_party = {n: p for n, p in br.packages.items() if not p.system}

    # 1. Exact indicator matches (the only path to "Known indicator detected").
    for iset in indicator_sets:
        for name in sorted(set(br.packages) & set(iset.apps)):
            findings.append(R.Finding(R.KNOWN, f"Installed app matches a known indicator ({iset.apps[name]})",
                                      [redact(f"Package {name} is installed (indicator list: {iset.path_label})")],
                                      "Package list in the bug report", "high",
                                      "An exact package-name match. Apps can be renamed, and a few indicators may be outdated or shared with legitimate apps.",
                                      ["Do not delete anything yet: get specialist help to confirm and to plan removal safely.", review],
                                      iset.attribution))
        if iset.domains:
            exact, sub = {}, {}
            for dom in sorted(br.domains):
                for ind, is_exact in I.domain_matches(dom, iset.domains):
                    (exact if is_exact else sub).setdefault(ind, dom)
            for ind in sorted(exact):
                findings.append(R.Finding(R.KNOWN, f"A domain from a known indicator appears in the report ({iset.domains[ind]})",
                                          [redact(f"Domain {ind} appears in the diagnostic text (indicator list: {iset.path_label})")],
                                          "Text of the bug report", "high",
                                          "The whole domain name appears somewhere in the diagnostic text. This shows a reference to it, not necessarily a connection.",
                                          ["Get specialist help to review where the domain appears."], iset.attribution))
            for ind in sorted(set(sub) - set(exact)):
                findings.append(R.Finding(R.SUSPICIOUS, f"A subdomain of a known indicator domain appears in the report ({iset.domains[ind]})",
                                          [redact(f"A subdomain of {ind} appears in the diagnostic text (indicator list: {iset.path_label})")],
                                          "Text of the bug report", "medium",
                                          "The indicator names the parent domain; a subdomain is usually controlled by the same owner, but this is not an exact indicator match.",
                                          ["Get specialist help to review where the domain appears."], iset.attribution))

    # 2. Behaviour that needs a human review.
    for name in sorted(br.accessibility):
        p = br.packages.get(name)
        if p is None or not p.system:
            findings.append(R.Finding(R.SUSPICIOUS, "A non-system app has accessibility access",
                                      [redact(f"Accessibility service enabled for {name}")], "Accessibility service dump", "low",
                                      "Accessibility access lets an app read the screen and act for you. Many legitimate apps (password managers, assistive tools) use it.",
                                      [review]))
    for label, group in (("device owner", br.device_owner), ("profile owner", br.profile_owner), ("device administrator", br.device_admins)):
        for name in sorted(group):
            p = br.packages.get(name)
            if p is not None and p.system:
                continue
            findings.append(R.Finding(R.SUSPICIOUS, f"A non-system app is a {label}",
                                      [redact(f"{name} is registered as {label}")], "Device policy dump", "low",
                                      "Work and school device management uses this legitimately. It is unexpected on a personal device you manage yourself.",
                                      ["If this is not your employer's or school's management app, " + review[0].lower() + review[1:]]))
    for name, p in sorted(third_party.items()):
        if _store(p):
            continue
        sensitive = sorted(SENSITIVE[x] for x in p.granted if x in SENSITIVE)
        if len(sensitive) >= 2:
            findings.append(R.Finding(R.SUSPICIOUS, "An app installed from outside a known app store holds sensitive permissions",
                                      [redact(f"{name}: installer {p.installer or 'unknown'}; granted {', '.join(sensitive)}")],
                                      "Package dump", "low",
                                      "Sideloaded apps are not necessarily harmful, and installer records can be missing on some devices.",
                                      [review]))

    # 3. Configuration concerns.
    sideloaded = sorted(n for n, p in third_party.items() if not _store(p))
    if sideloaded:
        findings.append(R.Finding(R.CONFIG, f"{len(sideloaded)} app(s) were not installed from a known app store",
                                  [redact(", ".join(sideloaded[:50]) + (" ..." if len(sideloaded) > 50 else ""))],
                                  "Package dump (installer)", "medium",
                                  "Some manufacturers and pre-installed apps have no installer record.",
                                  ["Remove apps you do not recognise or need, after the safety check in the general next steps."]))
    patch = _parse_date(V.value("android_patch", br.props.get("ro.build.version.security_patch")))
    ref = _parse_date(br.dumpstate_time) or today or date.today()
    if patch and (ref - patch).days > PATCH_AGE_DAYS:
        findings.append(R.Finding(R.CONFIG, "Security updates are more than six months old",
                                  [f"Security patch level {patch.isoformat()}, report date {ref.isoformat()}"],
                                  "System properties", "high", "The device may no longer receive updates from its manufacturer.",
                                  ["Install available system updates. If none are offered, the device may be out of support."]))
    boot_raw = br.props.get("ro.boot.verifiedbootstate")
    boot = V.value("android_boot_state", boot_raw) or (V.WITHHELD if boot_raw else None)
    if boot and boot != "green":
        findings.append(R.Finding(R.CONFIG, "Verified boot is not in the locked (green) state",
                                  [f"ro.boot.verifiedbootstate = {boot}"], "System properties", "high",
                                  "An unlocked bootloader or modified system is sometimes intentional (custom ROMs) but removes protections.",
                                  ["If you did not unlock or modify the device yourself, get specialist help."]))
    if br.props.get("ro.debuggable") == "1":
        findings.append(R.Finding(R.CONFIG, "The system build is debuggable", ["ro.debuggable = 1"], "System properties", "high",
                                  "Normal for developer builds, unusual on a retail phone.", ["Get specialist help if you did not install a developer build."]))
    if br.settings.get("adb_enabled") == "1" or br.settings.get("adb_wifi_enabled") == "1":
        findings.append(R.Finding(R.CONFIG, "USB or wireless debugging is turned on",
                                  [f"adb_enabled = {br.settings.get('adb_enabled', '?')}, adb_wifi_enabled = {br.settings.get('adb_wifi_enabled', '?')}"],
                                  "Global settings", "high", "Debugging lets a trusted computer control the device. It is not needed for this scan.",
                                  ["Turn off USB debugging and wireless debugging in Developer options when you no longer need them, and revoke USB debugging authorisations."]))
    if br.settings.get("install_non_market_apps") == "1":
        findings.append(R.Finding(R.CONFIG, "Installing apps from unknown sources is allowed (legacy setting)",
                                  ["install_non_market_apps = 1"], "Global settings", "high", "Older Android versions use this global switch.",
                                  ["Turn off installation from unknown sources unless you need it."]))
    if br.settings.get("package_verifier_enable") == "0":
        findings.append(R.Finding(R.CONFIG, "App verification (Play Protect scanning) appears to be off",
                                  ["package_verifier_enable = 0"], "Global settings", "medium",
                                  "The setting name and meaning vary by version.", ["Check Google Play Protect settings."]))

    # 4. Coverage gaps make the scan incomplete instead of silently passing.
    missing = []
    if "getprop" not in br.sections or not br.props:
        missing.append("system properties")
    if "service:package" not in br.sections or not br.packages:
        missing.append("installed packages")
    if "service:device_policy" not in br.sections:
        missing.append("device policy (admins and owners)")
    if "service:accessibility" not in br.sections:
        missing.append("accessibility services")
    if missing:
        findings.append(R.Finding(R.INCOMPLETE, "Parts of the bug report needed for this scan were missing or unreadable",
                                  ["Missing: " + ", ".join(missing)], "Bug report structure", "n/a",
                                  "Bug report contents vary by Android version and manufacturer; the scan cannot assess what it cannot read.",
                                  ["Export a new bug report (Developer options > Take bug report > Full report) and scan it again."]))
    if br.domains_truncated:
        findings.append(R.Finding(R.INCOMPLETE, "The report names too many domains to check them all",
                                  ["The domain safety limit was reached; later domains were not collected"], "Scanner limits", "n/a",
                                  "Domain matching covers only the domains collected before the limit.", ["Get specialist help for a full analysis."]))
    usable = I.applicable(indicator_sets)
    if not indicator_sets:
        findings.append(R.Finding(R.INCOMPLETE, "No indicator list was supplied",
                                  ["Known-indicator matching was skipped"], "Scanner configuration", "n/a",
                                  "Without indicator lists only configuration and behaviour rules ran.",
                                  ["Scan again with a current indicator list (for example the Echap stalkerware indicators)."]))
    elif not usable:
        findings.append(R.Finding(R.INCOMPLETE, "The indicator lists contained no indicators this scan can use",
                                  [f"{len(indicator_sets)} list(s) supplied; 0 app or domain indicators in a supported form "
                                   f"({sum(s.unsupported for s in indicator_sets)} not applicable)"], "Scanner configuration", "n/a",
                                  "Known-indicator matching did not run, so no statement about known indicators can be made.",
                                  ["Scan again with an indicator list that contains app or domain indicators (for example the Echap stalkerware indicators)."]))
    # With nothing to match, the missing-sections finding above already marks the scan incomplete.
    if usable and (br.packages or br.domains) and not any(f.classification in (R.KNOWN, R.SUSPICIOUS) and f.indicator_source for f in findings):
        findings.append(R.Finding(R.NONE_KNOWN, "No known indicators detected in the checked parts of the report",
                                  [f"{len(br.packages)} packages checked against {sum(len(s.apps) for s in usable)} app indicators; "
                                   f"{len(br.domains)} domain names checked against {sum(len(s.domains) for s in usable)} domain indicators"],
                                  "Package list and indicator lists", "n/a",
                                  "This covers only the listed indicators and rules, in this one report.",
                                  ["Keep the device updated and scan again with newer indicators later."]))
    return findings
