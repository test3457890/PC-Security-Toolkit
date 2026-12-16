"""Explicit, informed consent before anything is read. Refusal stops the scan with nothing written.

Required by the owner's rules and by the consent-first licences of the tools this module is
designed to work alongside (MVT License 1.1, section 3.0). The record keeps only yes/no
answers and a timestamp: no names.
"""
from __future__ import annotations

from datetime import datetime, timezone

DISCLOSURE = """\
Before you continue, please read this.

What this does
  - Reads ONE bug report file that you exported from your own Android phone, tablet or Wear OS watch.
  - Looks for known spyware/stalkerware indicators (only lists you supply) and risky settings.
  - Runs entirely on this computer. Nothing is uploaded. No account, password or device connection is used.
  - Does not change, copy, move or delete the bug report file or anything on the device.

What the bug report contains
  - A bug report is a detailed diagnostic snapshot: installed apps, settings, system logs, and it can
    include account names, Wi-Fi names, contact details and message or location fragments in the logs.

What is kept
  - Only a redacted report (personal details masked) in the output folder you choose, readable only by
    your user account, on encrypted storage (BitLocker, FileVault, or encrypted to your
    Windows account). The raw bug report is never copied or extracted. Delete the report folder when
    you no longer need it; the toolkit does not keep any other copy.

Limits
  - The scan cannot prove a device is free of malware. Suspicious items are not proof of infection.

Safety
  - If someone may be monitoring you, think about your safety first: removing a monitoring app can
    alert the person who installed it. Consider contacting a support organisation before acting.
"""


IOS_DISCLOSURE = """\
Before you continue, please read this.

What this does
  - Reads ONLY three small description files at the top of ONE iPhone or iPad backup folder that you
    made yourself with iTunes, the Apple Devices app or Finder: Info.plist, Manifest.plist, Status.plist.
  - From them it learns: device model, iOS version, the list of installed app identifiers, whether the
    backup is encrypted, whether a passcode was set, and whether the backup finished.
  - It does NOT open messages, photos, browsing, passwords, Health data or anything else in the backup,
    and it cannot decrypt anything. Nothing is written to the backup folder.
  - Runs entirely on this computer. Nothing is uploaded. No device connection is used.

Passwords
  - No password is needed. Never type your device passcode or your backup password into this toolkit.
    If anything here asks for one, stop.

What the description files contain
  - Your device name, serial number, phone number and similar identifiers. These are masked in the report.

What is kept
  - Only a redacted report in the output folder you choose, readable only by your user account and
    kept on encrypted storage (BitLocker, FileVault, or encrypted to your Windows account).

Limits
  - The scan cannot prove a device is free of malware. Most iPhone monitoring uses iCloud account access
    or management profiles, which this scan cannot see; the report lists manual checks for those.

Safety
  - If someone may be monitoring you, think about your safety first: changing settings or removing apps
    can alert the person responsible. Consider contacting a support organisation before acting.
"""


LIST_PREFACE = """\
Listing backups opens the same three description files in EVERY iPhone/iPad backup in the standard
backup folders on this computer (to show model, iOS version and date), before you pick one. Only
continue if every backup there is yours, or its owner agreed.
"""


class ConsentRefused(RuntimeError):
    pass


def obtain(ask, say, kind: str = "bugreport") -> dict:
    """ask(prompt) -> str, say(text) -> None. Raises ConsentRefused unless every answer is explicit."""
    raw_ask = ask

    def ask(prompt):
        try:
            return raw_ask(prompt)
        except (EOFError, KeyboardInterrupt):
            raise ConsentRefused("No answer was given.")
    if kind not in ("bugreport", "ios-backup", "ios-list"):
        raise ValueError("unknown consent kind")
    if kind == "ios-list":
        say(LIST_PREFACE)
    say(DISCLOSURE if kind == "bugreport" else IOS_DISCLOSURE)
    if ask("Are you the person who uses this device, and are you choosing to run this scan yourself? Type YES: ").strip() != "YES":
        raise ConsentRefused("The device user did not confirm.")
    origin = ("Did you make this backup yourself from your own device (no one else did it for you without your knowledge)? Type YES: "
              if kind != "bugreport" else
              "Did you export this bug report yourself from the device (no one else did it for you without your knowledge)? Type YES: ")
    if ask(origin).strip() != "YES":
        raise ConsentRefused("The origin of the file was not confirmed.")
    others = ask("Does anyone else use this device or have their data on it (shared device, family member, work profile)? Type YES or NO: ").strip().upper()
    if others not in ("YES", "NO"):
        raise ConsentRefused("No clear answer about other data owners.")
    if others == "YES" and ask("Has every one of them agreed to this scan, knowing what it reads? Type ALL AGREED: ").strip() != "ALL AGREED":
        raise ConsentRefused("Not every data owner agreed.")
    if ask("I understand what is read, that nothing is uploaded, and that a redacted report is kept. Type I CONSENT: ").strip() != "I CONSENT":
        raise ConsentRefused("Consent was not given.")
    return {"device_user_confirmed": True, "exported_by_user": True, "other_data_owners": others == "YES",
            "all_data_owners_agreed": True, "recorded_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
