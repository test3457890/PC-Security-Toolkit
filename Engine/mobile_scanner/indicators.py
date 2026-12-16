"""Local indicator files (STIX 2 bundles, the format MVT and the community lists use).

Phase 1 never downloads indicators. The owner points the scanner at files they already
have, and the report names each file's source, licence and date so a stale or unknown list
is visible.

Supported STIX pattern subset (anything else is counted as "not applicable"):
  * one or more comparison expressions joined only by OR, each in square brackets or as
    OR-alternatives inside one bracket, e.g.  [app:id = 'a.b'] OR [app:id = 'c.d'];
  * comparisons use only the  =  operator on  app:id  or  domain-name:value.
AND, NOT, other operators (!=, LIKE, MATCHES, IN, ...), qualifiers (WITHIN, REPEATS,
START/STOP, FOLLOWEDBY) and other object types are not interpreted, because reading only
part of such a pattern could change its meaning. Domain indicators match whole domain
names only: indicator evil.com does not match evil.com.example.org.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field

MAX_INDICATOR_FILE = 64 * 1024 * 1024
_CMP = r"\s*[a-z0-9:._-]+\s*=\s*'(?:[^'\\]|\\.)*'\s*"
_BRACKET = r"\[" + _CMP + r"(?:OR" + _CMP + r")*\]"
PATTERN_RE = re.compile(r"\s*" + _BRACKET + r"(?:\s*OR\s*" + _BRACKET + r")*\s*", re.I)
CMP_RE = re.compile(r"([a-z0-9:._-]+)\s*=\s*'((?:[^'\\]|\\.)*)'", re.I)
APP_RE = re.compile(r"[a-z0-9_]+(\.[a-z0-9_]+)+")
DOMAIN_VALUE_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}")
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()/+:-]{0,79}")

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


def _name(value) -> str:
    """Threat names are shown in reports: keep only plain, short names."""
    text = " ".join(str(value or "").split())[:80]
    return text if NAME_RE.fullmatch(text) else ""


def applicable(sets, kinds=("apps", "domains")) -> list:
    """Sets that contain at least one usable indicator of the given kinds."""
    return [s for s in sets if any(getattr(s, k) for k in kinds)]


def domain_matches(domain: str, indicator_domains) -> list:
    """Indicator domains equal to this whole domain name, or of which it is a subdomain.

    Returns (indicator, exact) pairs. Boundaries are whole labels: evil.com matches
    evil.com and a.evil.com, never evil.com.example.org or notevil.com."""
    domain = domain.lower().rstrip(".")
    labels = domain.split(".")
    hits = []
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        if candidate in indicator_domains:
            hits.append((candidate, i == 0))
    return hits


def load(path: str, source: str) -> IndicatorSet:
    if source not in SOURCES:
        raise IndicatorError(f"Unknown indicator source: {source}")
    from .storage import has_reparse_point
    if not os.path.isfile(path) or os.path.islink(path) or has_reparse_point(path):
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
    names = {o.get("id"): _name(o.get("name")) for o in objects if o.get("type") in ("malware", "campaign", "intrusion-set", "tool")}
    targets = {}
    for rel in objects:
        if rel.get("type") == "relationship" and rel.get("relationship_type") == "indicates":
            targets[rel.get("source_ref")] = names.get(rel.get("target_ref"), "")
    result = IndicatorSet(source=source, path_label=f"{SOURCES[source]['name']} file",
                          sha256=hashlib.sha256(data).hexdigest(), modified=None)
    dates = []
    for ind in objects:
        if ind.get("type") != "indicator":
            continue
        pattern = ind.get("pattern")
        if not isinstance(pattern, str) or len(pattern) > 10000:
            result.unsupported += 1
            continue
        label = targets.get(ind.get("id")) or _name(ind.get("name")) or "unnamed indicator"
        for stamp in (ind.get("modified"), ind.get("created")):
            if isinstance(stamp, str):
                dates.append(stamp[:10])
        if ind.get("pattern_type", "stix") != "stix" or not PATTERN_RE.fullmatch(pattern):
            result.unsupported += 1
            continue
        parsed = []
        for key, value in CMP_RE.findall(pattern):
            key, value = key.lower(), value.replace("\\'", "'").strip().lower()
            if key == "app:id" and APP_RE.fullmatch(value) and len(value) <= 255:
                parsed.append(("app", value))
            elif key == "domain-name:value" and DOMAIN_VALUE_RE.fullmatch(value.rstrip(".")) and len(value) <= 253:
                parsed.append(("domain", value.rstrip(".")))
            else:
                parsed = None   # an OR with an unsupported term is not read at all
                break
        if not parsed:
            result.unsupported += 1
            continue
        for kind, value in parsed:
            (result.apps if kind == "app" else result.domains)[value] = label
    result.modified = max(dates) if dates else None
    return result
