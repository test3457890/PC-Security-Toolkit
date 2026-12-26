"""Read-only defensive training lab for PC Security Toolkit.

Uses 100% fabricated local scan reports to teach alert interpretation,
false-positive handling, fact-vs-hypothesis separation, and plain-language
escalation without performing any host scans, network calls, recovery actions,
or system modifications.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

TRAINING_WATERMARK = "TRAINING LAB EXERCISE -- FABRICATED SCAN DATA (NO HOST SCAN PERFORMED)"
IP_COUNTRY_LIMITATION = (
    "A network owner or country lookup never identifies a specific person."
)

# Strictly fabricated, local scenarios aligned with Docs/Master Build Plan.md.
SCENARIOS: dict[str, dict[str, Any]] = {
    "mesh-wifi-false-positive": {
        "id": "mesh-wifi-false-positive",
        "title": "Mesh Wi-Fi access point roaming",
        "network_label": "Home",
        "severity_shown": "Info",
        "observed_facts": [
            "Saved network name 'HomeNet-Example' connected to a new BSSID with the same WPA2/WPA3 security mode.",
            "Device vendor prefix matches the household mesh router brand recorded during setup.",
            "No simultaneous open-network clone or certificate mismatch was observed.",
        ],
        "hypotheses": [
            "Phone or laptop roamed to a second mesh satellite or extender node.",
            "A household member moved a mesh node closer to the desk.",
        ],
        "false_positive_checks": [
            "Confirm the mesh node serial/vendor matches the household hardware list.",
            "Remember mesh Wi-Fi and extenders share one SSID across different access points.",
        ],
        "expected_classification": "likely_benign",
        "expected_action": "mark_this_was_me",
        "recommended_escalation": (
            "Keep monitoring quietly. If verified as household equipment, use "
            "'This was me' so it is remembered. Do not disconnect or block anything automatically."
        ),
        "interpretation_questions": [
            "Which observed facts distinguish mesh roaming from an evil-twin hotspot?",
            "Why should one weak signal stay Info instead of triggering an alarm?",
        ],
    },
    "vpn-dns-context": {
        "id": "vpn-dns-context",
        "title": "DNS resolver changed after starting a VPN",
        "network_label": "School/Work",
        "severity_shown": "Info",
        "observed_facts": [
            "System DNS resolver changed from the campus gateway to a synthetic tunnel address (198.51.100.53).",
            "A user-started VPN adapter entered the Connected state two seconds earlier.",
            "Network is labeled 'School/Work', so scanning other devices and network bait are disabled.",
        ],
        "hypotheses": [
            "Expected DNS redirection performed by the user's VPN client.",
            "Potentially unexpected DNS hijack only if no VPN had been started.",
        ],
        "false_positive_checks": [
            "Verify the user intentionally enabled the VPN application.",
            "Remember VPNs routinely change DNS resolvers; that alone is not an alert.",
            IP_COUNTRY_LIMITATION,
        ],
        "expected_classification": "likely_benign",
        "expected_action": "document_and_monitor",
        "recommended_escalation": (
            "Confirm VPN ownership with the user. Do not scan the school/work network "
            "or deploy bait on non-Home networks."
        ),
        "interpretation_questions": [
            "Why are device scanning and network bait blocked on School/Work networks?",
            "Which observation would upgrade this from Info to a higher concern?",
        ],
    },
    "public-wifi-dual-warning": {
        "id": "public-wifi-dual-warning",
        "title": "Two related weak signals on Public Wi-Fi",
        "network_label": "Public",
        "severity_shown": "High",
        "observed_facts": [
            "Connected to unlabelled network (treated automatically as Public) matching a saved name, but with open/no encryption.",
            "Gateway MAC address changed twice within five minutes alongside an unexpected TLS certificate prompt.",
            "Synthetic remote indicator references RFC 5737 test IP 203.0.113.42.",
        ],
        "hypotheses": [
            "Possible captive-portal misconfiguration or rogue access point / interception attempt.",
            "Cannot attribute identity to any person or location from an IP address or country alone.",
        ],
        "false_positive_checks": [
            "Check with venue staff whether a captive portal or maintenance swap is active.",
            "Verify whether Windows Update added root certificates separately (not a reason by itself).",
            IP_COUNTRY_LIMITATION,
        ],
        "expected_classification": "needs_caution",
        "expected_action": "confirm_defend_option",
        "recommended_escalation": (
            "Two related signals combine into a High alert. Review the plain-language prompt "
            "and let the user click whether to enable Airplane Mode (with cancelable countdown) "
            "or Forget Network, then save a local evidence report."
        ),
        "interpretation_questions": [
            "Why do two related weak signals raise severity to High?",
            "Why does the toolkit offer a click-confirmed countdown instead of acting silently or attacking back?",
        ],
    },
    "home-file-bait-alert": {
        "id": "home-file-bait-alert",
        "title": "Local decoy file touched on Home PC",
        "network_label": "Home",
        "severity_shown": "High",
        "observed_facts": [
            "Synthetic non-real decoy file outside OneDrive recorded a read event.",
            "Reading process in the fabricated report is NOT Windows Search indexer, Defender, OneDrive, or backup.",
            "Process path appears in a temporary folder with no valid vendor signature.",
        ],
        "hypotheses": [
            "An unrecognized program opened a decoy file unexpectedly.",
            "User-run diagnostic script or archiver could also touch folders if run manually.",
        ],
        "false_positive_checks": [
            "Confirm the user did not manually inspect or archive the decoy folder.",
            "Verify known Windows readers (Search indexer, Defender, OneDrive, backup) are excluded.",
        ],
        "expected_classification": "escalate_review",
        "expected_action": "save_evidence_and_review",
        "recommended_escalation": (
            "Offer Airplane Mode with a cancelable 30-second countdown, save an evidence report "
            "(time, process, touched decoy, file hashes), and leave blocking as a separate explicit user click. "
            "Never perform hack-back or destructive changes automatically."
        ),
        "interpretation_questions": [
            "Which details belong in the observed facts vs hypotheses sections?",
            "Why must decoy credentials always be fake and stored outside OneDrive?",
        ],
    },
}

VALID_CLASSIFICATIONS = ("likely_benign", "needs_caution", "escalate_review")
VALID_ACTIONS = (
    "mark_this_was_me",
    "document_and_monitor",
    "confirm_defend_option",
    "save_evidence_and_review",
)


def list_training_scenarios() -> list[dict[str, str]]:
    """Return read-only catalog of fabricated training scenarios."""
    return [
        {
            "id": s["id"],
            "title": s["title"],
            "network_label": s["network_label"],
            "severity_shown": s["severity_shown"],
        }
        for s in SCENARIOS.values()
    ]


def get_training_scenario(case_id: str) -> dict[str, Any]:
    """Return a copy of one fabricated scenario."""
    if case_id not in SCENARIOS:
        raise KeyError(f"Unknown training scenario: {case_id}")
    return json.loads(json.dumps(SCENARIOS[case_id]))


def evaluate_training_response(
    case_id: str,
    chosen_classification: str,
    chosen_action: str,
) -> dict[str, Any]:
    """Provide deterministic offline self-check feedback for a learner decision."""
    scenario = get_training_scenario(case_id)
    if chosen_classification not in VALID_CLASSIFICATIONS:
        raise ValueError(f"Classification must be one of {VALID_CLASSIFICATIONS}")
    if chosen_action not in VALID_ACTIONS:
        raise ValueError(f"Action must be one of {VALID_ACTIONS}")

    class_ok = chosen_classification == scenario["expected_classification"]
    action_ok = chosen_action == scenario["expected_action"]
    notes = []
    if not class_ok:
        notes.append(
            f"Expected classification '{scenario['expected_classification']}' based on the observed facts "
            "and false-positive context."
        )
    if not action_ok:
        notes.append(
            f"Expected defensive response '{scenario['expected_action']}': "
            f"{scenario['recommended_escalation']}"
        )
    return {
        "case_id": case_id,
        "training_watermark": TRAINING_WATERMARK,
        "classification_match": class_ok,
        "action_match": action_ok,
        "passed": class_ok and action_ok,
        "feedback": "Matches defensive guidance." if (class_ok and action_ok) else " ".join(notes),
        "ip_country_limitation": IP_COUNTRY_LIMITATION,
        "no_host_changes": True,
    }


def build_training_report(case_id: str, learner_notes: str = "") -> dict[str, Any]:
    """Build a structured, watermarked lab report strictly separating facts from hypotheses."""
    scenario = get_training_scenario(case_id)
    return {
        "watermark": TRAINING_WATERMARK,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host_scan_performed": False,
        "network_calls_made": False,
        "recovery_enabled": False,
        "case_id": scenario["id"],
        "title": scenario["title"],
        "network_label": scenario["network_label"],
        "severity_shown": scenario["severity_shown"],
        "observed_facts": scenario["observed_facts"],
        "hypotheses": scenario["hypotheses"],
        "false_positive_checks": scenario["false_positive_checks"],
        "recommended_escalation": scenario["recommended_escalation"],
        "ip_country_limitation": IP_COUNTRY_LIMITATION,
        "learner_notes": str(learner_notes or "")[:2000],
    }


def format_training_report_markdown(report: dict[str, Any]) -> str:
    """Format a fabricated lab report as plain-language Markdown."""
    lines = [
        f"# {report['watermark']}",
        "",
        f"- Case: `{report['case_id']}` ({report['title']})",
        f"- Generated (UTC): `{report['generated_at']}`",
        f"- Network label: `{report['network_label']}` | Severity shown: `{report['severity_shown']}`",
        "- Host scan performed: `false` | Recovery enabled: `false` | Network calls: `false`",
        "",
        "## Observed Facts",
        "",
    ]
    for fact in report["observed_facts"]:
        lines.append(f"- {fact}")
    lines.extend(["", "## Hypotheses (Not Confirmed Facts)", ""])
    for hyp in report["hypotheses"]:
        lines.append(f"- {hyp}")
    lines.extend(["", "## False-Positive Checks", ""])
    for fp in report["false_positive_checks"]:
        lines.append(f"- {fp}")
    lines.extend([
        "",
        "## Recommended Defensive Escalation",
        "",
        report["recommended_escalation"],
        "",
        f"> Note: {report['ip_country_limitation']}",
        "",
        "## Learner Notes",
        "",
        report["learner_notes"] or "(No learner notes entered.)",
        "",
    ])
    return "\n".join(lines)


def _validate_export_path(output_path: Path) -> Path:
    resolved = output_path.expanduser().resolve()
    repo_root = Path(__file__).resolve().parents[1]
    engine_dir = (repo_root / "Engine").resolve()
    if resolved == engine_dir or engine_dir in resolved.parents:
        raise ValueError("Refusing to export training report inside Engine/.")
    if resolved.exists():
        raise FileExistsError(f"Refusing to overwrite existing file: {resolved}")
    return resolved


def export_training_report(
    case_id: str,
    learner_notes: str,
    output_path: str | Path,
) -> Path:
    """Write a watermarked fabricated training report without clobbering existing files."""
    target = _validate_export_path(Path(output_path))
    report = build_training_report(case_id, learner_notes=learner_notes)
    if target.suffix.lower() == ".json":
        content = json.dumps(report, indent=2) + "\n"
    else:
        content = format_training_report_markdown(report)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("x", encoding="utf-8") as handle:
        handle.write(content)
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only PC Security Toolkit training lab (fabricated data only).")
    parser.add_argument("--list", action="store_true", help="List available fabricated training scenarios.")
    parser.add_argument("--case", help="Show one fabricated scenario.")
    parser.add_argument("--export", help="Write a watermarked training report (.md or .json) to a new file path.")
    parser.add_argument("--notes", default="", help="Optional learner notes for --export.")
    args = parser.parse_args(argv)

    if args.list:
        print(json.dumps(list_training_scenarios(), indent=2))
        return 0
    if args.case and args.export:
        written = export_training_report(args.case, args.notes, args.export)
        print(str(written))
        return 0
    if args.case:
        print(format_training_report_markdown(build_training_report(args.case, args.notes)))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
