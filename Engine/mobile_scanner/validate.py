"""Format checks for every device value that can reach a report, the console or the log.

Device metadata is attacker-controllable (a crafted backup or bug report can put any text,
including a person's name, in a "model" or "version" field). Only values that match the
expected format are shown; anything else is replaced by a fixed placeholder, and the
caller records that a value was withheld. Free text from the input is never shown.
"""
from __future__ import annotations

import re

WITHHELD = "withheld (unexpected format)"

_FORMATS = {
    # Apple
    "ios_product_type": re.compile(r"(?:iPhone|iPad|iPod)\d{1,2},\d{1,2}"),
    "ios_version": re.compile(r"\d{1,2}(?:\.\d{1,2}){0,2}"),
    "ios_build": re.compile(r"\d{1,2}[A-Z]\d{1,5}[a-z]?"),
    # Android
    "android_release": re.compile(r"\d{1,2}(?:\.\d{1,2}){0,2}"),
    "android_patch": re.compile(r"\d{4}-\d{2}-\d{2}"),
    "android_boot_state": re.compile(r"green|yellow|orange|red"),
    "package": re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+"),
    "date": re.compile(r"\d{4}-\d{2}-\d{2}"),
}
# Manufacturer and model are free text on Android. A model is shown only if it looks like a
# model code: letters, digits, space, dot, dash, plus or underscore, at most 32 characters, and at
# least one digit (model codes such as "Pixel 7" or "SM-G991B" have one; personal names do not).
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+-]{0,31}")
_MANUFACTURERS = {"google", "samsung", "xiaomi", "redmi", "poco", "oneplus", "oppo", "vivo", "realme", "motorola",
                  "lenovo", "huawei", "honor", "sony", "nokia", "hmd global", "asus", "lg", "lge", "zte", "nothing",
                  "fairphone", "tcl", "alcatel", "htc", "fossil", "mobvoi", "casio", "amazon"}


def value(kind: str, raw) -> str | None:
    """The value if it matches the expected format, otherwise None."""
    if not isinstance(raw, str):
        return None
    raw = raw.strip()
    fmt = _FORMATS[kind]
    return raw if fmt.fullmatch(raw) else None


def model(raw) -> str | None:
    if not isinstance(raw, str):
        return None
    raw = " ".join(raw.split())
    return raw if _MODEL.fullmatch(raw) and any(c.isdigit() for c in raw) else None


def manufacturer(raw) -> str | None:
    if not isinstance(raw, str):
        return None
    raw = " ".join(raw.split())
    return raw if raw.lower() in _MANUFACTURERS else None
