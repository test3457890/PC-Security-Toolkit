"""Owner Security Review execution with synthetic files in an isolated temp root only.

No Defender scan, schedule registration, VM launch, live malware, or real user file changes.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "Engine/Owner Security Review.ps1"

@unittest.skipUnless(os.name == "nt", "Owner Security Review is Windows PowerShell")
class OwnerReviewRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="PCST owner fixture ")
        self.root = Path(self.temp.name).resolve()
        self.downloads = self.root / "Downloads"
        self.local = self.root / "LocalAppData"
        self.roaming = self.root / "RoamingAppData"
        for folder in (self.downloads, self.local, self.roaming):
            folder.mkdir()
        self.file = self.downloads / "synthetic document.txt"
        self.payload = b"synthetic PC Security Toolkit fixture; not malware"
        self.file.write_bytes(self.payload)
        self.env = dict(os.environ, USERPROFILE=str(self.root), LOCALAPPDATA=str(self.local), APPDATA=str(self.roaming))

    def tearDown(self):
        self.temp.cleanup()

    def invoke(self, commands, *arguments):
        # Only fixtures created above are selected. No execution-policy override.
        return subprocess.run(["powershell.exe", "-NoProfile", "-File", str(SCRIPT), *arguments],
                              input="\n".join(commands) + "\n", env=self.env, text=True,
                              encoding="utf-8", errors="replace", capture_output=True, timeout=60)

    def test_declined_owner_consent_does_not_create_report(self):
        result = self.invoke(["NO"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(list(self.local.iterdir()), [])
        self.assertEqual(self.file.read_bytes(), self.payload)

    def test_persistent_hash_only_case(self):
        result = self.invoke(["YES", "9", str(self.file), "HASH", "Invoice attachment", "", "0"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        records = list((self.local / "PC Security Toolkit Reviews").glob("case-*.json"))
        self.assertEqual(len(records), 1, result.stdout + result.stderr)
        data = json.loads(records[0].read_text(encoding="utf-8"))
        self.assertEqual(data["sha256"], hashlib.sha256(self.payload).hexdigest())
        self.assertEqual(data["sizeBytes"], len(self.payload))
        self.assertEqual(set(data), {"schema", "id", "title", "time", "sha256", "sizeBytes", "note"})
        self.assertEqual((data["schema"], data["title"]), (2, "Invoice attachment"))
        self.assertRegex(data["id"], r"^[0-9a-f]{12}$")
        self.assertNotIn(str(self.file), records[0].read_text(encoding="utf-8"))
        self.assertEqual(self.file.read_bytes(), self.payload)
        # Append-only updates: note, status, manual tool result; invalid status is refused.
        outputs = []
        for answers in (["11", "1", "N", "Arrived as an email attachment."], ["11", "1", "S", "monitoring"],
                        ["11", "1", "S", "deleted"], ["11", "1", "T", "Sigcheck", "Unsigned, no publisher."]):
            update = self.invoke(["YES", *answers, "0"])
            self.assertEqual(update.returncode, 0, update.stdout + update.stderr)
            outputs.append(update.stdout)
        self.assertIn("Unknown status; nothing saved.", outputs[2])
        events = list((self.local / "PC Security Toolkit Reviews").glob("caseevent-*.json"))
        self.assertEqual(len(events), 3)
        shown = self.invoke(["YES", "10", "0"]).stdout
        self.assertIn("[monitoring] " + data["id"], shown)
        self.assertIn("note: Arrived as an email attachment.", shown)
        self.assertIn("manual tool: Sigcheck: Unsigned, no publisher.", shown)
        self.assertEqual(len(list((self.local / "PC Security Toolkit Reviews").glob("case-*.json"))), 1, "case record is immutable")
        self.assertEqual(self.file.read_bytes(), self.payload)

    def test_menu_exits_on_end_of_input(self):
        result = self.invoke(["YES"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_vm_plan_is_printed_not_run(self):
        result = self.invoke(["YES", "12", "0"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Remove-VMNetworkAdapter", result.stdout)
        self.assertIn("the toolkit does not run them", result.stdout)

    def test_disposal_preflight_never_erases_fixture(self):
        result = self.invoke(["YES", "8", str(self.file), "", "0"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Selected file: synthetic document.txt", result.stdout)
        self.assertRegex(result.stdout, r'"eraseEnabled"\s*:\s*false')
        self.assertEqual(self.file.read_bytes(), self.payload)
        self.assertEqual(list(self.local.iterdir()), [])
