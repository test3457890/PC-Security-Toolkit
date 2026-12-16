"""Findings and reports. Exactly six classifications; a device is never declared clean."""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field

KNOWN = "Known indicator detected"
SUSPICIOUS = "Suspicious finding requiring review"
CONFIG = "Security configuration concern"
NONE_KNOWN = "No known indicators detected"
UNSUPPORTED = "Inaccessible or unsupported"
INCOMPLETE = "Scan incomplete"
CLASSIFICATIONS = (KNOWN, SUSPICIOUS, CONFIG, NONE_KNOWN, UNSUPPORTED, INCOMPLETE)

# Overall result: the most serious finding wins. An incomplete scan outranks a configuration
# concern so that a partial scan is never read as a mostly-fine result.
PRECEDENCE = (KNOWN, SUSPICIOUS, INCOMPLETE, UNSUPPORTED, CONFIG, NONE_KNOWN)

BANNER = ("This scan cannot prove that a device is free of malware or spyware. It checks a single "
          "diagnostic report against known indicators and simple rules. A device can be compromised "
          "without leaving anything this scan can see.")

GENERAL_NEXT_STEPS = [
    "If you believe you are being monitored, consider your safety before changing anything on the device: removing a monitoring app can alert the person who installed it.",
    "For help, contact a digital-security helpline (for example Access Now's Digital Security Helpline) or a local support organisation.",
    "Do not share the source file or this report with anyone you do not trust: they describe your device. See 'When you are done' for keeping or removing them.",
]

# Phrases a report must never contain, because they would overstate what was checked.
FORBIDDEN = re.compile(r"(?i)\b(malware[- ]free|virus[- ]free|spyware[- ]free|is clean|device is safe|no malware|guaranteed|100% safe)\b")


@dataclass
class Finding:
    classification: str
    title: str
    evidence: list
    source: str
    confidence: str          # high | medium | low | n/a
    limitations: str
    next_steps: list
    indicator_source: str | None = None

    def __post_init__(self):
        if self.classification not in CLASSIFICATIONS:
            raise ValueError(f"Unknown classification: {self.classification}")
        if self.confidence not in ("high", "medium", "low", "n/a"):
            raise ValueError("confidence must be high, medium, low or n/a")
        if self.classification == KNOWN and self.confidence != "high":
            raise ValueError("Only an exact indicator match may be reported as a known indicator.")


@dataclass
class Report:
    device: dict
    method: str
    consent: dict
    source_file: dict
    findings: list = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    indicator_sets: list = field(default_factory=list)
    attributions: list = field(default_factory=list)
    limitations: list = field(default_factory=list)
    device_checks: list = field(default_factory=list)   # manual checks for what the scan cannot see
    cleanup: list = field(default_factory=list)         # what to do with the source file and report afterwards
    created: str = ""
    schema: int = 1
    banner: str = BANNER

    @property
    def overall(self) -> str:
        present = {f.classification for f in self.findings}
        for c in PRECEDENCE:
            if c in present:
                return c
        return NONE_KNOWN

    def to_dict(self) -> dict:
        d = asdict(self)
        d["overall"] = self.overall
        d["general_next_steps"] = GENERAL_NEXT_STEPS
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True, ensure_ascii=False)

    def to_text(self) -> str:
        out = ["PC Security Toolkit - mobile and wearable scan report", "=" * 54, "",
               f"Overall result: {self.overall}", "", self.banner, "",
               f"Device: {self.device.get('label', 'unknown')}   Method: {self.method}", f"Created: {self.created}", ""]
        order = {c: i for i, c in enumerate(PRECEDENCE)}
        for i, f in enumerate(sorted(self.findings, key=lambda f: order[f.classification]), 1):
            out += [f"{i}. [{f.classification}] {f.title}", f"   Confidence: {f.confidence}", "   Evidence:"]
            out += [f"     - {e}" for e in f.evidence] or ["     - (none)"]
            out += [f"   Source: {f.source}", f"   Limitations: {f.limitations}", "   Next steps:"]
            out += [f"     - {s}" for s in f.next_steps]
            if f.indicator_source:
                out.append(f"   Indicator source: {f.indicator_source}")
            out.append("")
        out += ["What was checked:"] + [f"  - {c}" for c in self.coverage.get("checked", [])]
        out += ["What was NOT checked:"] + [f"  - {c}" for c in self.coverage.get("not_checked", [])]
        out += ["", "Limitations:"] + [f"  - {l}" for l in self.limitations]
        if self.device_checks:
            out += ["", "Checks to do on the device yourself (this scan cannot see these):"] + [f"  - {c}" for c in self.device_checks]
        if self.cleanup:
            out += ["", "When you are done (remove or protect the files):"] + [f"  - {c}" for c in self.cleanup]
        out += ["", "General next steps:"] + [f"  - {s}" for s in GENERAL_NEXT_STEPS]
        if self.attributions:
            out += ["", "Attributions:"] + [f"  - {a}" for a in self.attributions]
        out += ["", f"Source file: SHA-256 {self.source_file.get('sha256')}, unchanged after the scan: {self.source_file.get('unchanged')}"]
        return "\n".join(out) + "\n"


def assert_not_overstated(text: str):
    m = FORBIDDEN.search(text)
    if m:
        raise AssertionError(f"Report wording overstates the result: {m.group(0)!r}")
