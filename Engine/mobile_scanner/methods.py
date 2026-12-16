"""Registry of collection and analysis methods. Only approved methods can run.

A method is enabled only when the owner approved it AND its licensing questions are
resolved. Everything else raises MethodDisabled with the reason, so a disabled method
cannot be reached by accident from the command line or from code.
"""
from __future__ import annotations

from dataclasses import dataclass


class MethodDisabled(RuntimeError):
    pass


@dataclass(frozen=True)
class Method:
    key: str
    title: str
    enabled: bool
    reason: str
    devices: tuple


METHODS = {
    m.key: m for m in (
        Method("android-bugreport-file", "Android bug report file exported by the user (Option A)", True,
               "Approved for the initial release. Read-only local analysis of a file the user exported; no ADB.",
               ("android-phone", "android-tablet")),
        Method("wearos-bugreport-file", "Wear OS bug report file exported by the user", True,
               "Same approved method as Android (Option A). Coverage on watches is limited and reported as such.",
               ("wear-os",)),
        Method("android-adb-live", "Live Android inspection over ADB", False,
               "Roadmap (Option C). Not approved for the initial release; Android SDK licence purpose question open.",
               ("android-phone", "android-tablet")),
        Method("androidqf-collection", "AndroidQF collection", False,
               "Roadmap (Option C). Writes and runs a collector binary on the device; needs separate approval.",
               ("android-phone", "android-tablet")),
        Method("wearos-adb", "Wear OS inspection over wireless debugging", False,
               "Roadmap. Depends on an approved, licence-reviewed adb (AOSP alternative under research).",
               ("wear-os",)),
        Method("ios-backup-metadata", "iPhone/iPad backup description files read by the toolkit (no password, no MVT)", True,
               "Enabled by the owner on 2026-12-16 after the licence review in assessment 5.4: the iTunes for Windows and macOS "
               "licences restrict use of Apple's software, not third-party reading of backup files the user created. The Apple "
               "Devices app licence could not be located and is recorded as open for the independent review.",
               ("iphone", "ipad")),
        Method("ios-encrypted-backup-mvt", "iPhone/iPad encrypted local backup analysed with MVT", False,
               "Blocked until the Apple licensing questions in the assessment (section 5.4) are resolved.",
               ("iphone", "ipad")),
        Method("apple-watch-via-iphone-backup", "Apple Watch data in the paired iPhone backup", False,
               "Depends on the iOS backup method, which is blocked.", ("apple-watch",)),
        Method("vendor-account-export-review", "Garmin / Fitbit account export review", False,
               "Not researched. Only a manual checklist is offered.", ("garmin", "fitbit")),
    )
}

# Devices with no approved analysis method: the scanner can only produce an
# "Inaccessible or unsupported" report with manual guidance.
DEVICES = {
    "android-phone": "Android phone", "android-tablet": "Android tablet", "wear-os": "Wear OS watch",
    "galaxy-watch-tizen": "Samsung Galaxy Watch (Tizen, before 2021)", "iphone": "iPhone", "ipad": "iPad",
    "apple-watch": "Apple Watch", "garmin": "Garmin wearable", "fitbit": "Fitbit wearable",
}


def require(key: str) -> Method:
    method = METHODS.get(key)
    if method is None:
        raise MethodDisabled(f"Unknown method: {key}")
    if not method.enabled:
        raise MethodDisabled(f"{method.title} is disabled: {method.reason}")
    return method


def enabled_methods_for(device: str):
    return [m for m in METHODS.values() if device in m.devices and m.enabled]
