"""iPhone/iPad backup description-file reader: synthetic backups only.

The method is disabled by default. These tests check that, and exercise the code with the
method enabled only inside the test (as if the owner had approved it).
"""
import builtins
import dataclasses
import hashlib
import json
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "Engine"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import mobile_fixtures as F  # noqa: E402
from mobile_scanner import cli, ios_backup, methods  # noqa: E402
from mobile_scanner import report as R  # noqa: E402

CONSENT = ["YES", "YES", "NO", "I CONSENT"]
KEY = "ios-backup-metadata"


def enabled():
    return mock.patch.dict(methods.METHODS, {KEY: dataclasses.replace(methods.METHODS[KEY], enabled=True)})


def tree_digest(folder):
    h = hashlib.sha256()
    for base, dirs, files in sorted(os.walk(folder)):
        dirs.sort()
        for name in sorted(files):
            p = os.path.join(base, name)
            st = os.stat(p)
            h.update(f"{os.path.relpath(p, folder)}|{st.st_size}|{st.st_mtime_ns}|".encode())
            h.update(Path(p).read_bytes())
    return h.hexdigest()


class IOSBackupTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.lines = []
        self.prompts = []

    def tearDown(self):
        self._tmp.cleanup()

    def ask(self, values):
        it = iter(values)

        def ask(prompt):
            self.prompts.append(prompt)
            return next(it)
        return ask

    def scan(self, folder, indicators=True, consent=CONSENT, out_name="out"):
        out = self.dir / out_name
        argv = ["ios-backup", "--backup", folder, "--output", str(out)]
        if indicators:
            p = self.dir / f"ioc-{out_name}.stix2"
            p.write_text(F.stix_bundle(apps=(F.IOS_SPY_APP,), domains=()))
            argv += ["--stalkerware-indicators", str(p)]
        with enabled():
            code = cli.main(argv, ask=self.ask(consent), out=self.lines.append)
        data = json.loads(F.read_out(out, "report.json")) if F.has_out(out, "report.json") else None
        text = F.read_out(out, "report.txt") if F.has_out(out, "report.txt") else None
        return code, data, text

    def test_metadata_enabled_mvt_disabled(self):
        self.assertTrue(methods.METHODS[KEY].enabled)
        self.assertFalse(methods.METHODS["ios-encrypted-backup-mvt"].enabled)
        self.assertEqual(cli.main(["ios-mvt"], ask=lambda p: self.fail("consent asked"), out=self.lines.append), 3)

    def test_disabling_the_method_blocks_every_ios_command(self):
        folder = F.write_ios_backup(str(self.dir / "b"))
        off = mock.patch.dict(methods.METHODS, {KEY: dataclasses.replace(methods.METHODS[KEY], enabled=False)})
        with off:
            for argv in (["ios-backup", "--backup", folder, "--output", str(self.dir / "o")], ["ios-list", "--root", str(self.dir / "b")]):
                self.assertEqual(cli.main(argv, ask=lambda p: self.fail("consent asked"), out=self.lines.append), 3)
            self.assertEqual(cli.main(["guided"], ask=self.ask(["1"]), out=self.lines.append), 3)
        self.assertFalse((self.dir / "o").exists())

    def test_known_app_on_iphone_6s(self):
        folder = F.write_ios_backup(str(self.dir / "b"), spy=True)
        code, data, text = self.scan(folder)
        self.assertEqual(code, 0, self.lines)
        self.assertEqual(data["overall"], R.KNOWN)
        self.assertEqual(data["device"]["type"], "iphone")
        self.assertIn("iPhone8,1", data["device"]["label"])
        self.assertIn("CC BY 4.0", text)
        self.assertIn("Checks to do on the device yourself", text)
        self.assertIn("VPN & Device Management", text)
        self.assertIn("When you are done (remove or protect the files)", text)
        self.assertIn("Manage Backups", text)
        self.assertIn("BitLocker", text)
        self.assertEqual(data["source_file"]["files_read"], ["Info.plist", "Manifest.plist", "Status.plist"])
        self.assertTrue(data["source_file"]["unchanged"])

    def test_no_match_is_never_clean(self):
        folder = F.write_ios_backup(str(self.dir / "b"))
        code, data, text = self.scan(folder)
        self.assertEqual(data["overall"], R.NONE_KNOWN)
        self.assertIn("iCloud account access", text)
        R.assert_not_overstated(text)

    def test_ipad_and_config_concerns(self):
        folder = F.write_ios_backup(str(self.dir / "b"), product="iPad7,5", encrypted=False, passcode=False)
        code, data, text = self.scan(folder)
        self.assertEqual(data["device"]["type"], "ipad")
        titles = [f["title"] for f in data["findings"] if f["classification"] == R.CONFIG]
        self.assertTrue(any("not encrypted" in t for t in titles))
        self.assertTrue(any("No passcode" in t for t in titles))
        self.assertEqual(data["overall"], R.CONFIG)

    def test_jailbreak_is_suspicious_not_known(self):
        folder = F.write_ios_backup(str(self.dir / "b"), jailbreak=True)
        code, data, text = self.scan(folder)
        self.assertEqual(data["overall"], R.SUSPICIOUS)
        self.assertTrue(any("Jailbreak" in f["title"] for f in data["findings"]))

    def test_incomplete_cases(self):
        cases = [dict(state="uploading"), dict(manifest_apps=False, info_apps=False), dict(skip=("Status.plist",))]
        for i, kw in enumerate(cases):
            folder = F.write_ios_backup(str(self.dir / f"b{i}"), **kw)
            code, data, text = self.scan(folder, out_name=f"o{i}")
            self.assertEqual(data["overall"], R.INCOMPLETE, kw)
        folder = F.write_ios_backup(str(self.dir / "bn"))
        code, data, text = self.scan(folder, indicators=False, out_name="on")
        self.assertEqual(data["overall"], R.INCOMPLETE)

    def test_no_personal_identifiers_in_any_output(self):
        folder = F.write_ios_backup(str(self.dir / "b"), spy=True)
        code, data, text = self.scan(folder)
        console = "\n".join(self.lines)
        log = F.read_out(self.dir / "out", "scan.log")
        self.assertIn("backup_read", log)
        self.assertIn("product_type=iPhone8,1", log)
        self.assertNotRegex(log.lower(), r"pass(code|word)")
        for label, value in F.IOS_PII.items():
            for blob, where in ((text, "txt"), (json.dumps(data), "json"), (console, "console"), (log, "scan.log")):
                self.assertNotIn(value, blob, f"{label} in {where}")

    def test_never_asks_for_a_password_and_needs_none(self):
        folder = F.write_ios_backup(str(self.dir / "b"))
        code, data, text = self.scan(folder)
        self.assertEqual(code, 0)
        for prompt in self.prompts:
            self.assertNotRegex(prompt.lower(), r"password|passcode")
        self.assertNotIn("password supplied", json.dumps(data))

    def test_only_description_files_are_opened_and_backup_is_untouched(self):
        folder = F.write_ios_backup(str(self.dir / "b"), spy=True)
        before = tree_digest(folder)
        opened = []
        real_open = builtins.open

        def spy_open(path, *a, **k):
            opened.append(os.path.abspath(str(path)))
            return real_open(path, *a, **k)
        with mock.patch.object(builtins, "open", spy_open):
            code, data, text = self.scan(folder)
        self.assertEqual(code, 0)
        inside = sorted({os.path.relpath(p, folder) for p in opened if p.startswith(os.path.abspath(folder) + os.sep)})
        self.assertEqual(inside, ["Info.plist", "Manifest.plist", "Status.plist"])
        self.assertEqual(tree_digest(folder), before)

    def test_output_inside_backup_is_refused(self):
        folder = F.write_ios_backup(str(self.dir / "b"))
        with enabled():
            code = cli.main(["ios-backup", "--backup", folder, "--output", os.path.join(folder, "report")],
                            ask=self.ask(CONSENT), out=self.lines.append)
        self.assertEqual(code, 4)

    def test_consent_refusal_reads_nothing(self):
        folder = F.write_ios_backup(str(self.dir / "b"))
        with enabled(), mock.patch.object(ios_backup, "read", side_effect=AssertionError("read before consent")):
            code = cli.main(["ios-backup", "--backup", folder, "--output", str(self.dir / "o")],
                            ask=self.ask(["YES", "no"]), out=self.lines.append)
        self.assertEqual(code, 2)
        self.assertFalse((self.dir / "o").exists())

    def test_hostile_backups(self):
        good = F.write_ios_backup(str(self.dir / "g"))
        bad_dir = self.dir / "bad"
        bad_dir.mkdir()
        (bad_dir / "Info.plist").write_bytes(b"bplist00\xff\xff garbage")
        not_dict = self.dir / "nd"
        not_dict.mkdir()
        import plistlib
        (not_dict / "Manifest.plist").write_bytes(plistlib.dumps(["a", "b"]))
        empty = self.dir / "empty"
        empty.mkdir()
        for folder in (str(bad_dir), str(not_dict), str(empty), os.path.join(good, "Manifest.db")):
            with self.assertRaises(ios_backup.BackupRejected):
                ios_backup.read(folder)
        with mock.patch.object(ios_backup, "MAX_PLIST", 10):
            with self.assertRaises(ios_backup.BackupRejected):
                ios_backup.read(good)
        if os.name != "nt":
            link = self.dir / "link"
            link.symlink_to(good)
            with self.assertRaises(ios_backup.BackupRejected):
                ios_backup.read(str(link))
            g2 = F.write_ios_backup(str(self.dir / "g2"))
            os.replace(os.path.join(g2, "Info.plist"), os.path.join(g2, "real-info"))
            os.symlink(os.path.join(g2, "real-info"), os.path.join(g2, "Info.plist"))
            with self.assertRaises(ios_backup.BackupRejected):
                ios_backup.read(g2)

    def test_list_finds_backups_without_identifiers_in_summary(self):
        root = self.dir / "Backup"
        F.write_ios_backup(str(root))
        (root / "not-a-backup").mkdir()
        with enabled():
            code = cli.main(["ios-list", "--root", str(root)], ask=lambda p, it=iter(CONSENT): next(it), out=self.lines.append)
        self.assertEqual(code, 0)
        listed = [l for l in self.lines if l[:2] == "1."]
        self.assertEqual(len([l for l in self.lines if l[:1].isdigit() and l[1:2] == "."]), 1)
        self.assertIn("iPhone8,1, iOS 15.8.3, backup 2026-12-15, encrypted: yes", listed[0])
        for key in ("device_name", "serial", "imei", "phone"):
            self.assertNotIn(F.IOS_PII[key], "\n".join(self.lines))

    def test_no_network(self):
        folder = F.write_ios_backup(str(self.dir / "b"))

        def blocked(*a, **k):
            raise AssertionError("network")
        with mock.patch.object(socket, "socket", side_effect=blocked), mock.patch.object(socket, "create_connection", side_effect=blocked):
            code, data, text = self.scan(folder)
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
