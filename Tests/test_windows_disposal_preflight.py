"""Secure-disposal preflight against hostile synthetic files on Windows.

Every fixture lives in a fresh temp folder. The preflight is read-only; each test also
proves the fixture bytes are unchanged afterwards. Safe on any Windows PC.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "Engine/Owner Security Review.ps1"
PAYLOAD = b"synthetic disposal fixture; not personal data"


@unittest.skipUnless(os.name == "nt", "Disposal preflight is Windows PowerShell")
class DisposalPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="PCST disposal ")
        self.root = Path(self.temp.name).resolve()
        self.downloads = self.root / "Downloads"
        self.local = self.root / "LocalAppData"
        for folder in (self.downloads, self.local, self.root / "Roaming"):
            folder.mkdir()
        self.env = dict(os.environ, USERPROFILE=str(self.root), LOCALAPPDATA=str(self.local),
                        APPDATA=str(self.root / "Roaming"))

    def tearDown(self):
        subprocess.run(["attrib", "-r", "-h", "-s", str(self.root / "*"), "/s", "/d"], capture_output=True)
        self.temp.cleanup()

    def preflight(self, path):
        result = subprocess.run(["powershell.exe", "-NoProfile", "-File", str(SCRIPT)],
                                input="\n".join(["YES", "8", str(path), "", "0"]) + "\n", env=self.env,
                                text=True, encoding="utf-8", errors="replace", capture_output=True, timeout=90)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        match = re.search(r"\{[^{}]*\"eraseEnabled\"[^{}]*\}", result.stdout, re.S)
        self.assertIsNotNone(match, result.stdout)
        decision = json.loads(match.group(0))
        self.assertIs(decision["eraseEnabled"], False)
        return decision, result.stdout

    def make(self, name="fixture.txt", folder=None):
        path = (folder or self.downloads) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(PAYLOAD)
        return path

    def assertBlocked(self, path, field):
        decision, out = self.preflight(path)
        self.assertFalse(decision["eligibleForHddMethodReview"], out)
        self.assertIn(field, decision["blockedBy"], out)
        return out

    def test_plain_file_reports_storage_and_stays_disabled(self):
        path = self.make()
        decision, out = self.preflight(path)
        self.assertIn("Storage observed:", out)
        self.assertIn("Recovery limits:", out)
        self.assertEqual(path.read_bytes(), PAYLOAD)

    def test_hard_link_blocked(self):
        path = self.make()
        os.link(path, self.downloads / "second name.txt")
        self.assertBlocked(path, "singleLink")
        self.assertEqual(path.read_bytes(), PAYLOAD)

    def test_alternate_stream_blocked(self):
        path = self.make()
        with open(str(path) + ":hidden", "wb") as stream:
            stream.write(b"stream")
        self.assertBlocked(path, "noAlternateStreams")
        self.assertEqual(path.read_bytes(), PAYLOAD)

    def test_hidden_and_read_only_blocked(self):
        for flag in ("+h", "+r"):
            path = self.make(f"attr{flag[1]}.txt")
            subprocess.run(["attrib", flag, str(path)], check=True)
            self.assertBlocked(path, "safeAttributes")
            subprocess.run(["attrib", "-" + flag[1], str(path)], check=True)
            self.assertEqual(path.read_bytes(), PAYLOAD)

    def test_open_handle_blocked(self):
        path = self.make()
        with open(path, "rb"):
            self.assertBlocked(path, "exclusiveAccess")
        self.assertEqual(path.read_bytes(), PAYLOAD)

    def test_junction_in_path_blocked(self):
        target = self.root / "elsewhere"
        target.mkdir()
        inner = self.make("behind junction.txt", target)
        junction = self.downloads / "link"
        subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(target)], check=True, capture_output=True)
        self.assertBlocked(junction / "behind junction.txt", "regularFile")
        self.assertEqual(inner.read_bytes(), PAYLOAD)

    def test_outside_personal_folders_blocked(self):
        path = self.make("outside.txt", self.root / "Other")
        self.assertBlocked(path, "ownedScope")
        self.assertEqual(path.read_bytes(), PAYLOAD)

    def test_protected_names_blocked(self):
        for path in (self.make("desktop.ini"), self.make("tax.pdf", self.downloads / "OneDrive"),
                     self.make("config", self.downloads / "repo" / ".git")):
            out = self.assertBlocked(path, "notProtected")
            self.assertIn("Protected file", out)
            self.assertEqual(path.read_bytes(), PAYLOAD)

    def test_cancel_and_missing_file(self):
        result = subprocess.run(["powershell.exe", "-NoProfile", "-File", str(SCRIPT)],
                                input="YES\n8\n\n0\n", env=self.env, text=True, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("eraseEnabled", result.stdout)
        self.assertBlocked(self.downloads / "missing.txt", "regularFile")


if __name__ == "__main__":
    unittest.main()
