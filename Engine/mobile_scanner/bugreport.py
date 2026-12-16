"""Streaming parser for the parts of an Android bug report that phase 1 uses.

Bug report layout varies by Android version and manufacturer. The parser reads only:
  * SYSTEM PROPERTIES (getprop)       build, patch level, device class, boot state
  * DUMP OF SERVICE package           installed packages, installer, system flag, granted permissions
  * DUMP OF SERVICE device_policy     device admins, device owner, profile owner
  * DUMP OF SERVICE accessibility     enabled accessibility services
  * DUMP OF SERVICE settings / global settings lines   adb_enabled, development settings
It records which sections it found, so missing coverage is reported instead of hidden.
Domain names seen anywhere in the text are collected for indicator matching only.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

SECTION_RE = re.compile(r"^------ (.+?) ------\s*$")
SERVICE_RE = re.compile(r"^DUMP OF SERVICE (?:CRITICAL |HIGH )?([\w.\-]+):\s*$")
PROP_RE = re.compile(r"^\[([^\]]+)\]: \[(.*)\]\s*$")
PACKAGE_RE = re.compile(r"^\s{2}Package \[([A-Za-z0-9_.]+)\] \(")
COMPONENT_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)/(\.?[A-Za-z0-9_.$]+)")
# Whole host names only: the match is greedy over dot-separated labels and may not be followed by
# another label, so "example.com.evil.test" yields that full name, never "example.com".
DOMAIN_RE = re.compile(r"(?<![A-Za-z0-9_@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62})(?![A-Za-z0-9_-]|\.[A-Za-z0-9])", re.I)
SETTING_RE = re.compile(r"\bname:([a-z_]+)\b.*?\bvalue:(\S*)")
SETTING_EQ_RE = re.compile(r"^\s*([a-z_]+)=(\S*)\s*$")
GRANTED_RE = re.compile(r"^\s+(android\.permission\.[A-Z_]+): granted=true")

MAX_DOMAINS = 200000   # bounds memory; reaching it is reported as incomplete


@dataclass
class Package:
    name: str
    system: bool = False
    installer: str | None = None
    code_path: str = ""
    granted: set = field(default_factory=set)


@dataclass
class BugReport:
    props: dict = field(default_factory=dict)
    packages: dict = field(default_factory=dict)
    sections: set = field(default_factory=set)
    device_admins: set = field(default_factory=set)
    device_owner: set = field(default_factory=set)
    profile_owner: set = field(default_factory=set)
    accessibility: set = field(default_factory=set)
    settings: dict = field(default_factory=dict)
    domains: set = field(default_factory=set)
    domains_truncated: bool = False
    dumpstate_time: str | None = None
    lines: int = 0

    @property
    def device_class(self) -> str:
        chars = self.props.get("ro.build.characteristics", "")
        if "watch" in chars.split(","):
            return "wear-os"
        if "tablet" in chars.split(","):
            return "android-tablet"
        return "android-phone" if self.props else "unknown"


def parse(lines) -> BugReport:
    report = BugReport()
    section = None      # "------ X ------" block
    service = None      # "DUMP OF SERVICE x:" block
    pkg = None
    in_packages = False
    policy_mode = "admin"
    for line in lines:
        report.lines += 1
        if report.dumpstate_time is None and line.startswith("== dumpstate: "):
            report.dumpstate_time = line[len("== dumpstate: "):].strip()[:19]
        m = SECTION_RE.match(line)
        if m:
            section, service, pkg, in_packages = m.group(1), None, None, False
            if section.startswith("SYSTEM PROPERTIES"):
                report.sections.add("getprop")
            continue
        m = SERVICE_RE.match(line)
        if m:
            service, pkg, in_packages, policy_mode = m.group(1), None, False, "admin"
            report.sections.add("service:" + service)
            continue
        if "." in line and not report.domains_truncated:
            for d in DOMAIN_RE.findall(line):
                if len(d) <= 253:
                    report.domains.add(d.lower())
            if len(report.domains) >= MAX_DOMAINS:
                report.domains_truncated = True
        if section and section.startswith("SYSTEM PROPERTIES") and service is None:
            pm = PROP_RE.match(line)
            if pm:
                report.props[pm.group(1)] = pm.group(2)
            continue
        if service == "package":
            if line.startswith("Packages:"):
                in_packages = True
                continue
            if in_packages and line and not line.startswith(" "):
                in_packages, pkg = False, None
            if not in_packages:
                continue
            pm = PACKAGE_RE.match(line)
            if pm:
                pkg = report.packages.setdefault(pm.group(1), Package(pm.group(1)))
                continue
            if pkg is None:
                continue
            stripped = line.strip()
            if stripped.startswith("pkgFlags=[") or stripped.startswith("flags=["):
                if re.search(r"\bSYSTEM\b", stripped):
                    pkg.system = True
            elif stripped.startswith("installerPackageName="):
                value = stripped.split("=", 1)[1].strip()
                pkg.installer = None if value in ("", "null") else value
            elif stripped.startswith("codePath="):
                pkg.code_path = stripped.split("=", 1)[1]
                if pkg.code_path.startswith(("/system/", "/product/", "/vendor/", "/system_ext/", "/apex/")):
                    pkg.system = True
            else:
                gm = GRANTED_RE.match(line)
                if gm:
                    pkg.granted.add(gm.group(1))
        elif service == "device_policy":
            low = line.lower().strip()
            # The owner and admin lists are headed by a line, then indented entries.
            if low.startswith("device owner") or low.startswith("deviceowner"):
                policy_mode = "owner"
            elif low.startswith("profile owner") or low.startswith("profileowner"):
                policy_mode = "profile"
            elif "admin" in low and (low.endswith(":") or "enabled device admins" in low):
                policy_mode = "admin"
            for comp in COMPONENT_RE.findall(line):
                target = {"owner": report.device_owner, "profile": report.profile_owner}.get(policy_mode, report.device_admins)
                target.add(comp[0])
        elif service == "accessibility":
            low = line.lower()
            if "enabled" in low and ("service" in low or "{" in low):
                for comp in COMPONENT_RE.findall(line):
                    report.accessibility.add(comp[0])
        elif service == "settings" or (section and "SETTINGS" in section.upper()):
            sm = SETTING_RE.search(line) or SETTING_EQ_RE.match(line)
            if sm and sm.group(1) in ("adb_enabled", "adb_wifi_enabled", "development_settings_enabled",
                                      "install_non_market_apps", "package_verifier_enable", "verifier_verify_adb_installs"):
                report.settings[sm.group(1)] = sm.group(2)
    return report
