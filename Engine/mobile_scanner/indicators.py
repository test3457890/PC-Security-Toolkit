"""Local indicator files (STIX 2 bundles, the format MVT and the community lists use).

Phase 1 never downloads indicators. The owner points the scanner at files they already
have, and the report names each file's source, licence and date so a stale or unknown list
is visible. Only patterns of the form  [app:id = '...']  and  [domain-name:value = '...']
are used; other indicator types are counted as "not applicable to a bug report".
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field

MAX_INDICATOR_FILE = 64 * 1024 * 1024
TERM_RE = re.compile(r"\[\s*([a-z0-9:._-]+)\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]", re.I)

# Attribution the report must carry when a file from that source is used.
SOURCES = {
    "echap-stalkerware": {
        "name": "Echap stalkerware-indicators",
        "url": "https://github.com/AssoEchap/stalkerware-indicators",
        "licence": "CC BY 4.0",
        "licence_url": "https://creativecommons.org/licenses/by/4.0/",
        "attribution": ("Indicators: Echap stalkerware-indicators (https://github.com/AssoEchap/stalkerware-indicators), "
                        "licensed CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Not modified; read for matching only."),
    },
    "mvt-indicators": {
        "name": "MVT indicators",
        "url": "https://github.com/mvt-project/mvt-indicators",
        "licence": "MIT (index and community collections; each collection lists its own sources)",
        "licence_url": "https://github.com/mvt-project/mvt-indicators/blob/main/LICENSE",
        "attribution": "Indicators: mvt-project/mvt-indicators (MIT). Each collection credits its own published research.",
    },
    "owner-supplied": {
        "name": "Indicator file supplied by the owner",
        "url": None, "licence": "unknown (stated by the owner)", "licence_url": None,
        "attribution": "Indicators: a file supplied by the owner. Source and licence were not verified by the toolkit.",
    },
}


class IndicatorError(ValueError):
    pass


@dataclass
class IndicatorSet:
    source: str
    path_label: str
    sha256: str
    modified: str | None
    apps: dict = field(default_factory=dict)       # package name -> malware/campaign name
    domains: dict = field(default_factory=dict)    # domain -> name
    unsupported: int = 0

    @property
    def attribution(self) -> str:
        return SOURCES[self.source]["attribution"]


def load(path: str, source: str) -> IndicatorSet:
    if source not in SOURCES:
        raise IndicatorError(f"Unknown indicator source: {source}")
    if not os.path.isfile(path) or os.path.islink(path):
        raise IndicatorError("Indicator file must be a regular file.")
    size = os.path.getsize(path)
    if size > MAX_INDICATOR_FILE:
        raise IndicatorError("Indicator file is larger than 64 MiB.")
    with open(path, "rb") as handle:
        data = handle.read(MAX_INDICATOR_FILE + 1)
    try:
        bundle = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise IndicatorError(f"Indicator file is not valid STIX 2 JSON ({type(exc).__name__}).")
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise IndicatorError("Indicator file is not a STIX 2 bundle.")
    objects = [o for o in bundle["objects"] if isinstance(o, dict)]
    names = {o.get("id"): str(o.get("name", ""))[:200] for o in objects if o.get("type") in ("malware", "campaign", "intrusion-set", "tool")}
    targets = {}
    for rel in objects:
        if rel.get("type") == "relationship" and rel.get("relationship_type") == "indicates":
            targets[rel.get("source_ref")] = names.get(rel.get("target_ref"), "")
    result = IndicatorSet(source=source, path_label=os.path.basename(path),
                          sha256=hashlib.sha256(data).hexdigest(), modified=None)
    dates = []
    for ind in objects:
        if ind.get("type") != "indicator":
            continue
        pattern = ind.get("pattern")
        if not isinstance(pattern, str) or len(pattern) > 10000:
            result.unsupported += 1
            continue
        label = targets.get(ind.get("id")) or str(ind.get("name", ""))[:200] or "unnamed indicator"
        for stamp in (ind.get("modified"), ind.get("created")):
            if isinstance(stamp, str):
                dates.append(stamp[:10])
        terms = TERM_RE.findall(pattern)
        if not terms:
            result.unsupported += 1
        for key, value in terms:
            value = value.replace("\\'", "'").strip().lower()
            if key.lower() == "app:id" and re.fullmatch(r"[a-z0-9_]+(\.[a-z0-9_]+)+", value):
                result.apps[value] = label
            elif key.lower() == "domain-name:value" and re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", value):
                result.domains[value] = label
            else:
                result.unsupported += 1
    result.modified = max(dates) if dates else None
    return result
