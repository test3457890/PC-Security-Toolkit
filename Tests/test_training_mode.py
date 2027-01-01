"""Unit and static-policy tests for Engine/training_mode.py and Training Library.ps1."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = REPO_ROOT / "Engine" / "training_mode.py"
PS_LIB_PATH = REPO_ROOT / "Engine" / "Training Library.ps1"
PS_TESTS_PATH = REPO_ROOT / "Tests" / "Training Mode Tests.ps1"

_SPEC = importlib.util.spec_from_file_location("pcst_training_mode", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
training_mode = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(training_mode)


class TrainingModeTests(unittest.TestCase):
    def test_catalog_contains_four_scenarios_and_network_labels(self) -> None:
        catalog = training_mode.list_training_scenarios()
        self.assertEqual(len(catalog), 4)
        labels = {item["network_label"] for item in catalog}
        self.assertTrue({"Home", "School/Work", "Public"}.issubset(labels))

    def test_scenarios_separate_facts_hypotheses_and_ip_disclaimer(self) -> None:
        for item in training_mode.list_training_scenarios():
            scenario = training_mode.get_training_scenario(item["id"])
            self.assertGreaterEqual(len(scenario["observed_facts"]), 2)
            self.assertGreaterEqual(len(scenario["hypotheses"]), 1)
            self.assertGreaterEqual(len(scenario["false_positive_checks"]), 1)
            self.assertEqual(scenario["observed_facts"], training_mode.SCENARIOS[item["id"]]["observed_facts"])
            # Ensure callers receive copies rather than mutating global state.
            scenario["observed_facts"].append("mutated")
            self.assertNotIn("mutated", training_mode.SCENARIOS[item["id"]]["observed_facts"])

        for case_id in ("vpn-dns-context", "public-wifi-dual-warning"):
            scenario = training_mode.get_training_scenario(case_id)
            self.assertIn(training_mode.IP_COUNTRY_LIMITATION, scenario["false_positive_checks"])

    def test_evaluate_training_response(self) -> None:
        ok = training_mode.evaluate_training_response(
            "mesh-wifi-false-positive",
            "likely_benign",
            "mark_this_was_me",
        )
        self.assertTrue(ok["passed"])
        self.assertTrue(ok["classification_match"])
        self.assertTrue(ok["action_match"])
        self.assertTrue(ok["no_host_changes"])
        self.assertEqual(ok["training_watermark"], training_mode.TRAINING_WATERMARK)

        bad = training_mode.evaluate_training_response(
            "public-wifi-dual-warning",
            "likely_benign",
            "mark_this_was_me",
        )
        self.assertFalse(bad["passed"])
        self.assertFalse(bad["classification_match"])
        self.assertFalse(bad["action_match"])
        self.assertIn("needs_caution", bad["feedback"])
        self.assertIn("confirm_defend_option", bad["feedback"])

        with self.assertRaises(KeyError):
            training_mode.evaluate_training_response("does-not-exist", "likely_benign", "mark_this_was_me")
        with self.assertRaises(ValueError):
            training_mode.evaluate_training_response("vpn-dns-context", "invalid", "document_and_monitor")
        with self.assertRaises(ValueError):
            training_mode.evaluate_training_response("vpn-dns-context", "likely_benign", "hack_back")

    def test_export_training_report_markdown_json_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            md_path = tmp_dir / "report.md"
            written_md = training_mode.export_training_report(
                "home-file-bait-alert",
                "Checked process path and hashes.",
                md_path,
            )
            self.assertEqual(written_md, md_path.resolve())
            md_text = md_path.read_text(encoding="utf-8")
            self.assertIn(training_mode.TRAINING_WATERMARK, md_text)
            self.assertIn("## Observed Facts", md_text)
            self.assertIn("## Hypotheses (Not Confirmed Facts)", md_text)
            self.assertIn("Host scan performed: `false` | Recovery enabled: `false` | Network calls: `false`", md_text)
            self.assertIn("Checked process path and hashes.", md_text)

            # No-clobber guard.
            with self.assertRaises(FileExistsError):
                training_mode.export_training_report("home-file-bait-alert", "second write", md_path)

            json_path = tmp_dir / "report.json"
            training_mode.export_training_report("vpn-dns-context", "Confirmed VPN active.", json_path)
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["watermark"], training_mode.TRAINING_WATERMARK)
            self.assertFalse(payload["host_scan_performed"])
            self.assertFalse(payload["network_calls_made"])
            self.assertFalse(payload["recovery_enabled"])
            self.assertEqual(payload["ip_country_limitation"], training_mode.IP_COUNTRY_LIMITATION)
            self.assertEqual(payload["learner_notes"], "Confirmed VPN active.")

            # Refuse writes inside Engine/.
            with self.assertRaises(ValueError):
                training_mode.export_training_report(
                    "mesh-wifi-false-positive",
                    "",
                    REPO_ROOT / "Engine" / "should_not_exist.md",
                )

    def test_cli_entrypoints(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = training_mode.main(["--list"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(len(parsed), 4)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = training_mode.main(["--case", "mesh-wifi-false-positive"])
        self.assertEqual(rc, 0)
        self.assertIn(training_mode.TRAINING_WATERMARK, buf.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "cli_report.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = training_mode.main(
                    ["--case", "vpn-dns-context", "--notes", "CLI check", "--export", str(out_file)]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(out_file.is_file())
            self.assertEqual(json.loads(out_file.read_text(encoding="utf-8"))["learner_notes"], "CLI check")

    def test_powershell_training_files_are_ascii_and_non_destructive(self) -> None:
        forbidden_cmdlets = (
            "Invoke-WebRequest",
            "Invoke-RestMethod",
            "Remove-Item",
            "Set-ItemProperty",
            "Stop-Service",
            "Restart-NetAdapter",
        )
        for path in (PS_LIB_PATH, PS_TESTS_PATH):
            text = path.read_text(encoding="utf-8")
            self.assertTrue(
                all(ord(ch) < 128 for ch in text),
                f"Expected ASCII-only PowerShell file: {path}",
            )
            for cmdlet in forbidden_cmdlets:
                self.assertNotIn(cmdlet, text, f"Forbidden cmdlet {cmdlet} found in {path}")


if __name__ == "__main__":
    unittest.main()
