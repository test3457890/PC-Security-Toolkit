"""Redaction applied to every string that leaves the analyser (report and console).

Raw report text is never written anywhere. Evidence quoted in a report passes through
redact() first. Values that identify the device or person (serial, IMEI, account names,
Wi-Fi names, coordinates, contact details) are masked. Package names and indicator values
are kept because they are the evidence.
"""
from __future__ import annotations

import re

_PATTERNS = [
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[email redacted]"),
    (re.compile(r"(?i)\b(?:https?|ftp)://([A-Za-z0-9.-]+)(?::\d+)?[^\s\"'<>]*"), r"https://\1/[path redacted]"),
    (re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"), "[MAC redacted]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[IP redacted]"),
    (re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){4,7}[0-9A-Fa-f]{1,4}\b"), "[IP redacted]"),
    (re.compile(r"-?\b\d{1,3}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}\b"), "[location redacted]"),
    (re.compile(r"(?i)\b(imei|meid|iccid|imsi)\b\s*[:=]?\s*\[?\d{8,20}\]?"), r"\1=[redacted]"),
    (re.compile(r"\b\d{14,20}\b"), "[number redacted]"),
    (re.compile(r"(?<![\w.:/-])\+\d[\d ()-]{6,16}\d(?![\w-])"), "[phone redacted]"),
    (re.compile(r"(?<![\w.:/-])\(?\d{3}\)?[ .-]?\d{3}[ .-]\d{4}(?![\w-])"), "[phone redacted]"),
    (re.compile(r"(?i)(Account\s*\{\s*name=)[^,}]+"), r"\1[redacted]"),
    (re.compile(r"(?i)(\bSSID\b\s*[:=]\s*)(\"[^\"]*\"|\S+)"), r"\1[redacted]"),
]


class Redactor:
    def __init__(self):
        self._exact = set()

    def add_secret(self, value: str):
        """Mask this exact value everywhere (for example the device serial)."""
        value = (value or "").strip()
        if len(value) >= 4 and value.lower() not in ("unknown", "none", "null"):
            self._exact.add(value)

    def __call__(self, text: str) -> str:
        if text is None:
            return text
        out = str(text)
        for value in sorted(self._exact, key=len, reverse=True):
            out = out.replace(value, "[device identifier redacted]")
        for pattern, replacement in _PATTERNS:
            out = pattern.sub(replacement, out)
        return out
