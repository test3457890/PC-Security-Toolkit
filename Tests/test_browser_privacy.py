"""Pure fixtures only; no installed browser, real cookie or Windows setting is accessed."""
import json
from pathlib import Path
import subprocess
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]

class BrowserPrivacyTests(unittest.TestCase):
    def test_rules_and_syntax(self):
        subprocess.run(["node", str(ROOT / "Tests/browser_privacy_rules.cjs")], check=True)
        for name in ["rules.js", "background.js", "review.js"]:
            subprocess.run(["node", "--check", str(ROOT / "Browser Privacy" / name)], check=True)

    def test_ui_workflow(self):
        subprocess.run(["node", str(ROOT / "Tests/browser_privacy_ui.cjs")], check=True)

    def test_minimal_permissions(self):
        manifest = json.loads((ROOT / "Browser Privacy/manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["incognito"], "not_allowed")
        self.assertEqual(set(manifest["permissions"]), {"cookies", "storage", "alarms"})
        self.assertNotIn("host_permissions", manifest)
        self.assertEqual(set(manifest["optional_host_permissions"]), {"http://*/*", "https://*/*"})
        self.assertNotIn("cookies.remove", (ROOT / "Browser Privacy/background.js").read_text(encoding="utf-8"))

    def test_empty_sandbox_profile(self):
        profile = ET.parse(ROOT / "Engine/Isolated Workspace.wsb").getroot()
        settings = {e.tag: e.text for e in profile}
        self.assertEqual(settings, {**dict.fromkeys(
            ["VGpu", "Networking", "AudioInput", "VideoInput", "PrinterRedirection", "ClipboardRedirection"],
            "Disable"), "ProtectedClient": "Enable"})

    def test_guest_does_not_allow_privacy_route(self):
        policy = (ROOT / "Engine/Guest Policy.ps1").read_text(encoding="utf-8")
        self.assertNotIn("/api/privacy-open", policy)
        owner = (ROOT / "Engine/Live Toolkit.html").read_text(encoding="utf-8")
        self.assertIn("/api/privacy-open", owner)
